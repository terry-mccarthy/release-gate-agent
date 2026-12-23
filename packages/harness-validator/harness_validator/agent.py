import logging
import os
from datetime import datetime, timezone
from pathlib import Path

import jsonschema

from harness_gateway.client import GatewayClient, ToolAccessDenied
from harness_validator import checker, classifier
from harness_validator.llm import LLMProvider
from harness_validator.policy import ReleasePolicy, load_policy
from harness_validator.types import AgentState, VALIDATOR_OUTPUT_SCHEMA

logger = logging.getLogger(__name__)

_DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[3] / "policies" / "release_policy.yaml"
_DEFAULT_PROMPT_PATH = Path(__file__).resolve().parents[3] / "prompts" / "risk_classifier.md"


class DeterministicValidatorAgent:
    name = "deterministic_validator"
    allowed_tools = ["run_linter", "coverage_report"]
    memory_namespace = "deterministic_validator"

    def __init__(
        self,
        gateway: GatewayClient,
        llm_provider: LLMProvider,
        policy: ReleasePolicy | None = None,
    ):
        self.gateway = gateway
        self.llm = llm_provider
        if policy is None:
            policy_path = Path(os.environ.get("POLICY_FILE", str(_DEFAULT_POLICY_PATH)))
            policy = load_policy(policy_path)
        self.policy = policy
        prompt_path = Path(os.environ.get("PROMPTS_DIR", str(_DEFAULT_PROMPT_PATH.parent))) / "risk_classifier.md"
        self._system_prompt = prompt_path.read_text()

    async def run(self, state: AgentState) -> AgentState:
        diff_text = state["diff"]
        thread_id = state["thread_id"]
        diff_lines = checker.count_diff_lines(diff_text)
        complexity_score = checker.compute_complexity_score(diff_text)

        checks_run: list[dict] = []
        samples: list[dict] = []
        risk_score = 0
        confidence = 0.0
        risk_profile = "Unknown"
        decision_rule = "auto_approve"

        # Step 1: Prohibited directories check (no tools, no LLM — immediate short-circuit)
        passed, detail = checker.check_prohibited_directories(
            diff_text, self.policy.prohibited_directories
        )
        checks_run.append({"check": "ProhibitedDirectories", "passed": passed, "detail": detail})
        if not passed:
            return self._build_output(
                state, "BLOCK", risk_profile, checks_run, diff_lines,
                risk_score=0, complexity_score=complexity_score, confidence=0.0,
                samples=[], decision_rule="prohibited_directory",
            )

        # Step 1b: Hard exclusions (no tools, no LLM — immediate ESCALATE)
        passed, detail = checker.check_hard_exclusions(
            diff_text, self.policy.hard_exclusions
        )
        checks_run.append({"check": "HardExclusions", "passed": passed, "detail": detail})
        if not passed:
            return self._build_output(
                state, "ESCALATE", risk_profile, checks_run, diff_lines,
                risk_score=0, complexity_score=complexity_score, confidence=0.0,
                samples=[], decision_rule="hard_exclusion", requires_human=True,
            )

        # Step 2: Linter tool call
        try:
            lint_result = await self.gateway.call_tool("run_linter", {"diff_text": diff_text})
        except ToolAccessDenied as e:
            logger.error("tool_access_denied: %s", e)
            return {**state, "error": {"code": "tool_access_denied", "reason": str(e)}}

        # Step 3: LLM risk classification (N-sample self-consistency)
        linter_findings = lint_result.get("warnings", [])
        if checker.is_docs_only_diff(diff_text):
            risk_profile = "Low"
            risk_score = 0
            confidence = 1.0
        else:
            try:
                risk_profile, raw_classification = await classifier.classify_risk(
                    diff_text, linter_findings, self.llm, self._system_prompt,
                    n_samples=self.policy.classifier_samples,
                )
                confidence = raw_classification.get("_confidence", 1.0)
                samples = raw_classification.get("_samples", [raw_classification])
                # Compute risk score from samples (average across valid samples)
                sample_scores = [classifier.compute_risk_score(s) for s in samples
                                 if "data_surface" in s]
                risk_score = round(sum(sample_scores) / len(sample_scores)) if sample_scores else 0
            except RuntimeError as e:
                logger.error("risk classification failed: %s", e)
                return {**state, "error": {"code": "classification_failed", "reason": str(e)}}

        # Step 3b: Confidence gate — low agreement → ESCALATE
        if (
            self.policy.min_confidence > 0
            and confidence < self.policy.min_confidence
        ):
            checks_run.append({
                "check": "ConfidenceGate",
                "passed": False,
                "detail": (
                    f"Classifier confidence {confidence:.2f} is below threshold "
                    f"{self.policy.min_confidence:.2f}; requires human review"
                ),
            })
            return self._build_output(
                state, "ESCALATE", risk_profile, checks_run, diff_lines,
                risk_score=risk_score, complexity_score=complexity_score,
                confidence=confidence, samples=samples,
                decision_rule="escalate_confidence", requires_human=True,
            )

        # Step 4: any profile the policy does not allow → escalate immediately
        if risk_profile not in self.policy.allowed_risk_profiles:
            checks_run.append({
                "check": "AllowedRiskProfiles",
                "passed": False,
                "detail": (
                    f"Risk profile '{risk_profile}' is not in the allowed profiles "
                    f"({', '.join(self.policy.allowed_risk_profiles)}); requires mandatory human review"
                ),
            })
            return self._build_output(
                state, "ESCALATE", risk_profile, checks_run, diff_lines,
                risk_score=risk_score, complexity_score=complexity_score,
                confidence=confidence, samples=samples,
                decision_rule="escalate_risk", requires_human=True,
            )

        # Step 5: Coverage tool call (only for Low/Medium)
        try:
            coverage_result = await self.gateway.call_tool("coverage_report", {"diff_text": diff_text})
        except ToolAccessDenied as e:
            logger.error("tool_access_denied: %s", e)
            return {**state, "error": {"code": "tool_access_denied", "reason": str(e)}}

        # Steps 6-8: Deterministic policy checks
        verdict = "ALLOW"

        passed, detail = checker.check_diff_size(diff_lines, self.policy.maximum_diff_lines)
        checks_run.append({"check": "MaximumDiffLines", "passed": passed, "detail": detail})
        if not passed:
            verdict = "BLOCK"
            decision_rule = "block_diff_size"

        if verdict == "ALLOW":
            passed, detail = checker.check_static_analysis(lint_result)
            checks_run.append({"check": "StaticAnalysisThreshold", "passed": passed, "detail": detail})
            if not passed:
                verdict = "BLOCK"
                decision_rule = "block_static_analysis"

        if verdict == "ALLOW":
            passed, detail = checker.check_test_coverage(
                coverage_result, self.policy.require_test_coverage
            )
            checks_run.append({"check": "RequireTestCoverage", "passed": passed, "detail": detail})
            if not passed:
                verdict = "BLOCK"
                decision_rule = "block_coverage"

        if verdict == "ALLOW":
            checks_run.append({
                "check": "AllowedRiskProfiles",
                "passed": True,
                "detail": f"Risk profile '{risk_profile}' is allowed",
            })

        return self._build_output(
            state, verdict, risk_profile, checks_run, diff_lines,
            risk_score=risk_score, complexity_score=complexity_score,
            confidence=confidence, samples=samples, decision_rule=decision_rule,
        )

    def _build_output(
        self,
        state: AgentState,
        verdict: str,
        risk_profile: str,
        checks: list[dict],
        diff_lines: int,
        *,
        risk_score: int,
        complexity_score: int,
        confidence: float,
        samples: list[dict],
        decision_rule: str,
        requires_human: bool = False,
    ) -> AgentState:
        output = {
            "verdict": verdict,
            "policy_version": self.policy.version,
            "risk_profile": risk_profile,
            "scores": {
                "risk": risk_score,
                "complexity": complexity_score,
                "confidence": round(confidence, 2),
            },
            "samples": samples,
            "decision": {
                "rule": decision_rule,
                "thresholds": {
                    "max_risk": max(
                        classifier._SCORE.get(v, 0)
                        for v in self.policy.allowed_risk_profiles
                    ) if self.policy.allowed_risk_profiles else 0,
                    "min_confidence": self.policy.min_confidence,
                    "max_diff_lines": self.policy.maximum_diff_lines,
                    "min_coverage": self.policy.require_test_coverage,
                },
            },
            "checks": checks,
            "audit": {
                "policy_commit_hash": self.policy.raw_hash,
                "timestamp_iso": datetime.now(timezone.utc).isoformat(),
                "diff_lines": diff_lines,
                "thread_id": state["thread_id"],
            },
        }
        jsonschema.validate(output, VALIDATOR_OUTPUT_SCHEMA)
        return {**state, "agent_output": output, "requires_human_approval": requires_human}
