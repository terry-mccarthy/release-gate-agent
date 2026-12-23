import json
import pytest
from unittest.mock import AsyncMock, call
from uuid import uuid4

import jsonschema

from harness_gateway.client import ToolAccessDenied
from harness_validator.agent import DeterministicValidatorAgent
from harness_validator.llm import LLMResponse
from harness_validator.types import AgentState, VALIDATOR_OUTPUT_SCHEMA

from tests.helpers import (
    CLEAN_DIFF,
    AUTH_DIFF,
    IAM_DIFF,
    GITLAB_CI_DIFF,
    FORCE_DESTROY_DIFF,
    CLEAN_CLASSIFICATION,
    HIGH_RISK_CLASSIFICATION,
    MEDIUM_RISK_CLASSIFICATION,
    make_mock_llm,
)


def make_state(diff: str) -> AgentState:
    return AgentState(
        task="Validate this diff",
        diff=diff,
        thread_id=str(uuid4()),
        agent_output=None,
        requires_human_approval=False,
        error=None,
    )


def make_agent(mock_gateway, mock_llm, release_policy):
    return DeterministicValidatorAgent(
        gateway=mock_gateway,
        llm_provider=mock_llm,
        policy=release_policy,
    )


# --- ALLOW ---

async def test_allow_verdict_clean_diff(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["agent_output"]["verdict"] == "ALLOW"
    assert result["error"] is None


# --- BLOCK: prohibited directory ---

async def test_block_prohibited_directory(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(AUTH_DIFF))
    assert result["agent_output"]["verdict"] == "BLOCK"
    failed = [c for c in result["agent_output"]["checks"] if not c["passed"]]
    assert any("ProhibitedDirectories" == c["check"] for c in failed)


async def test_prohibited_dir_short_circuits_no_linter_no_coverage(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    await agent.run(make_state(AUTH_DIFF))
    # Neither linter nor coverage should be called
    mock_gateway.call_tool.assert_not_called()
    # LLM should not be called either
    llm.chat.assert_not_called()


# --- BLOCK: diff too large ---

async def test_block_diff_too_large(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    big_diff = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    big_diff += "\n".join(f"+line {i}" for i in range(400))
    result = await agent.run(make_state(big_diff))
    assert result["agent_output"]["verdict"] == "BLOCK"
    checks = result["agent_output"]["checks"]
    assert any(c["check"] == "MaximumDiffLines" and not c["passed"] for c in checks)


# --- BLOCK: critical lint ---

async def test_block_critical_lint(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)

    async def linter_returns_critical(tool_name, params):
        if tool_name == "run_linter":
            return {
                "warnings": [{"rule": "injection", "message": "SQL injection risk", "severity": "CRITICAL"}],
                "error_count": 1,
            }
        return {"coverage": 0.91, "lines_covered": 182, "lines_total": 200, "source": "stub"}

    mock_gateway.call_tool.side_effect = linter_returns_critical
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["agent_output"]["verdict"] == "BLOCK"
    checks = result["agent_output"]["checks"]
    assert any(c["check"] == "StaticAnalysisThreshold" and not c["passed"] for c in checks)


# --- BLOCK: low coverage ---

async def test_block_low_coverage(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)

    async def low_coverage(tool_name, params):
        if tool_name == "run_linter":
            return {"warnings": [], "error_count": 0}
        return {"coverage": 0.80, "lines_covered": 160, "lines_total": 200, "source": "stub"}

    mock_gateway.call_tool.side_effect = low_coverage
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["agent_output"]["verdict"] == "BLOCK"
    checks = result["agent_output"]["checks"]
    assert any(c["check"] == "RequireTestCoverage" and not c["passed"] for c in checks)


# --- ESCALATE: high risk ---

PY_DIFF = """\
diff --git a/app.py b/app.py
index abc..def 100644
--- a/app.py
+++ b/app.py
@@ -1 +1,2 @@
 def hello():
+    return "world"
"""


async def test_escalate_high_risk(mock_gateway, release_policy):
    llm = make_mock_llm(HIGH_RISK_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(PY_DIFF))
    assert result["agent_output"]["verdict"] == "ESCALATE"
    assert result["requires_human_approval"] is True
    assert result["agent_output"]["risk_profile"] in ("High", "Severe")


async def test_escalate_does_not_call_coverage(mock_gateway, release_policy):
    llm = make_mock_llm(HIGH_RISK_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    await agent.run(make_state(PY_DIFF))
    called_tools = [c.args[0] for c in mock_gateway.call_tool.call_args_list]
    assert "coverage_report" not in called_tools


# --- Error handling ---

async def test_tool_access_denied_returns_error_state(release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    gw = AsyncMock()
    gw.call_tool.side_effect = ToolAccessDenied("403 Forbidden: run_linter")
    agent = DeterministicValidatorAgent(gateway=gw, llm_provider=llm, policy=release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["error"] is not None
    assert result["error"]["code"] == "tool_access_denied"


# --- Schema + audit ---

async def test_output_validates_against_schema(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    jsonschema.validate(result["agent_output"], VALIDATOR_OUTPUT_SCHEMA)


async def test_docs_only_diff_skips_llm_and_returns_low(mock_gateway, release_policy):
    """A diff touching only docs files should skip the LLM and default to Low risk."""
    llm = make_mock_llm(HIGH_RISK_CLASSIFICATION)  # would escalate if called
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["agent_output"]["verdict"] == "ALLOW"
    assert result["agent_output"]["risk_profile"] == "Low"
    llm.chat.assert_not_called()


async def test_audit_contains_policy_hash(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    audit = result["agent_output"]["audit"]
    assert len(audit["policy_commit_hash"]) == 64  # SHA-256 hex
    assert audit["diff_lines"] >= 0


# --- Phase 0: policy-driven risk profiles, bypass closures ---

from dataclasses import replace


async def test_allowed_risk_profiles_come_from_policy_restrictive(mock_gateway, release_policy):
    """Policy allowing only Low must escalate a Medium change."""
    policy = replace(release_policy, allowed_risk_profiles=["Low"])
    llm = make_mock_llm(MEDIUM_RISK_CLASSIFICATION)
    agent = DeterministicValidatorAgent(gateway=mock_gateway, llm_provider=llm, policy=policy)
    result = await agent.run(make_state(PY_DIFF))
    assert result["agent_output"]["verdict"] == "ESCALATE"
    assert result["requires_human_approval"] is True
    failed = [c["check"] for c in result["agent_output"]["checks"] if not c["passed"]]
    assert "AllowedRiskProfiles" in failed


async def test_allowed_risk_profiles_come_from_policy_permissive(mock_gateway, release_policy):
    """Policy that allows High lets a High change continue to the deterministic checks."""
    policy = replace(release_policy, allowed_risk_profiles=["Low", "Medium", "High"])
    high_only = {
        "data_surface": "high",
        "integration_depth": "low",
        "vulnerability_surface": "none",
        "rationale": "PII touched.",
    }  # total 3 -> High
    llm = make_mock_llm(high_only)
    agent = DeterministicValidatorAgent(gateway=mock_gateway, llm_provider=llm, policy=policy)
    result = await agent.run(make_state(PY_DIFF))
    assert result["agent_output"]["risk_profile"] == "High"
    assert result["agent_output"]["verdict"] == "ALLOW"


REQUIREMENTS_DIFF = """\
diff --git a/requirements.txt b/requirements.txt
index abc..def 100644
--- a/requirements.txt
+++ b/requirements.txt
@@ -1 +1 @@
-requests==2.0.0
+evil-package==1.0.0
"""


async def test_requirements_txt_is_not_treated_as_docs(mock_gateway, release_policy):
    """Dependency manifests must go through the LLM, not the docs-only fast path."""
    llm = make_mock_llm(HIGH_RISK_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(REQUIREMENTS_DIFF))
    llm.chat.assert_called()
    assert result["agent_output"]["verdict"] == "ESCALATE"


RENAME_OUT_OF_AUTH_DIFF = """\
diff --git a/src/auth/login.py b/app/login.py
similarity index 100%
rename from src/auth/login.py
rename to app/login.py
"""


async def test_rename_out_of_prohibited_dir_blocks_without_llm(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(RENAME_OUT_OF_AUTH_DIFF))
    assert result["agent_output"]["verdict"] == "BLOCK"
    mock_gateway.call_tool.assert_not_called()
    llm.chat.assert_not_called()


async def test_lowercase_linter_severity_blocks(mock_gateway, release_policy):
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)

    async def linter_lowercase(tool_name, params):
        if tool_name == "run_linter":
            return {"warnings": [{"rule": "x", "message": "bad", "severity": "high"}], "error_count": 1}
        return {"coverage": 0.95, "lines_covered": 190, "lines_total": 200, "source": "stub"}

    mock_gateway.call_tool.side_effect = linter_lowercase
    result = await agent.run(make_state(PY_DIFF))
    assert result["agent_output"]["verdict"] == "BLOCK"


# --- Hard exclusion tests ---


async def test_hard_exclusion_iam_escalates_without_llm(mock_gateway, release_policy):
    """IAM resource declaration triggers ESCALATE before the LLM runs."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(IAM_DIFF))
    assert result["agent_output"]["verdict"] == "ESCALATE"
    assert result["agent_output"]["decision"]["rule"] == "hard_exclusion"
    assert result["requires_human_approval"] is True
    mock_gateway.call_tool.assert_not_called()
    llm.chat.assert_not_called()


async def test_hard_exclusion_gitlab_ci_escalates_without_llm(mock_gateway, release_policy):
    """.gitlab-ci.yml changes trigger ESCALATE before the LLM runs."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(GITLAB_CI_DIFF))
    assert result["agent_output"]["verdict"] == "ESCALATE"
    assert result["agent_output"]["decision"]["rule"] == "hard_exclusion"
    assert result["requires_human_approval"] is True
    mock_gateway.call_tool.assert_not_called()
    llm.chat.assert_not_called()


async def test_hard_exclusion_force_destroy_escalates_without_llm(mock_gateway, release_policy):
    """force_destroy=true in added lines triggers ESCALATE before the LLM runs."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(FORCE_DESTROY_DIFF))
    assert result["agent_output"]["verdict"] == "ESCALATE"
    assert result["agent_output"]["decision"]["rule"] == "hard_exclusion"
    mock_gateway.call_tool.assert_not_called()
    llm.chat.assert_not_called()


async def test_hard_exclusion_check_appears_in_checks_list(mock_gateway, release_policy):
    """The HardExclusions check should appear in the checks list."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(IAM_DIFF))
    checks = result["agent_output"]["checks"]
    he_checks = [c for c in checks if c["check"] == "HardExclusions"]
    assert len(he_checks) == 1
    assert he_checks[0]["passed"] is False
    assert "google_service_account" in he_checks[0]["detail"]


async def test_clean_diff_passes_hard_exclusions(mock_gateway, release_policy):
    """A clean diff should pass the hard exclusion check and continue the pipeline."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    assert result["agent_output"]["verdict"] == "ALLOW"
    checks = result["agent_output"]["checks"]
    he_checks = [c for c in checks if c["check"] == "HardExclusions"]
    assert len(he_checks) == 1
    assert he_checks[0]["passed"] is True


# --- Confidence gate tests ---


async def test_output_has_scores_and_decision(mock_gateway, release_policy):
    """The output contract includes scores, samples, and decision."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(CLEAN_DIFF))
    out = result["agent_output"]
    assert "scores" in out
    assert out["scores"]["risk"] == 0
    assert out["scores"]["complexity"] >= 0
    assert out["scores"]["confidence"] >= 0.0
    assert "decision" in out
    assert out["decision"]["rule"] == "auto_approve"
    assert "thresholds" in out["decision"]
    assert "samples" in out


async def test_complexity_score_increases_with_diff_size(mock_gateway, release_policy):
    """Larger diffs should produce higher complexity scores."""
    llm = make_mock_llm(CLEAN_CLASSIFICATION)
    agent = make_agent(mock_gateway, llm, release_policy)
    small_result = await agent.run(make_state(CLEAN_DIFF))
    big_diff = "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
    big_diff += "@@ -1,10 +1,200 @@\n"
    big_diff += "\n".join(f"+line {i}" for i in range(200))
    big_result = await agent.run(make_state(big_diff))
    assert big_result["agent_output"]["scores"]["complexity"] > small_result["agent_output"]["scores"]["complexity"]


async def test_low_confidence_escalates(mock_gateway, release_policy):
    """When classifier confidence is below min_confidence, verdict is ESCALATE."""
    # Policy has min_confidence=0.6, classifier_samples=5
    # Make LLM return inconsistent results across the 5 concurrent samples
    _LOW = json.dumps(CLEAN_CLASSIFICATION)
    _MED = json.dumps(MEDIUM_RISK_CLASSIFICATION)
    llm = AsyncMock()
    # 5 samples run concurrently; with 2 Low + 3 Medium, majority=Medium, confidence=0.6
    # That's at the threshold (0.6 >= 0.6), so it passes. Let's make it 2+2+1 for 0.4
    _HIGH_CLASS = json.dumps({
        "data_surface": "high", "integration_depth": "high",
        "vulnerability_surface": "none", "rationale": "PII + auth",
    })
    llm.chat.side_effect = [
        LLMResponse(content=_LOW),
        LLMResponse(content=_MED),
        LLMResponse(content=_HIGH_CLASS),
        LLMResponse(content=_LOW),
        LLMResponse(content=_MED),
    ]
    agent = make_agent(mock_gateway, llm, release_policy)
    result = await agent.run(make_state(PY_DIFF))
    # Confidence = 2/5 = 0.4 for the most common profile (tied at 2 each)
    # With any_high_vector, profile gets upgraded to High → not in allowed_risk_profiles → ESCALATE
    # But the confidence gate fires first if confidence < 0.6
    assert result["agent_output"]["verdict"] == "ESCALATE"
