import hashlib
import yaml
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class HardExclusions:
    """Patterns that force ESCALATE before the LLM runs."""
    iam_resource_prefixes: list[str] = field(default_factory=list)
    network_resource_prefixes: list[str] = field(default_factory=list)
    stateful_resource_prefixes: list[str] = field(default_factory=list)
    escalate_file_patterns: list[str] = field(default_factory=list)
    dangerous_content_patterns: list[str] = field(default_factory=list)

    @property
    def all_resource_prefixes(self) -> dict[str, list[str]]:
        """Return all resource prefixes grouped by category."""
        return {
            "iam": self.iam_resource_prefixes,
            "network": self.network_resource_prefixes,
            "stateful": self.stateful_resource_prefixes,
        }


@dataclass
class ReleasePolicy:
    version: str
    allowed_risk_profiles: list[str]
    maximum_diff_lines: int
    require_test_coverage: float   # e.g. 0.90
    prohibited_directories: list[str]
    static_analysis_threshold: str
    hard_exclusions: HardExclusions
    classifier_samples: int        # N for self-consistency (1 = single-shot)
    min_confidence: float          # below this → ESCALATE
    raw_hash: str                  # SHA-256 of raw YAML bytes


def load_policy(path: Path) -> ReleasePolicy:
    raw = path.read_bytes()
    content_hash = hashlib.sha256(raw).hexdigest()
    data = yaml.safe_load(raw)

    # Parse ">= 90%" → 0.90
    coverage_str = str(data["RequireTestCoverage"])
    coverage_val = float(
        coverage_str.replace(">=", "").replace(">", "").replace("%", "").strip()
    ) / 100.0

    he_data = data.get("HardExclusions", {})
    hard_exclusions = HardExclusions(
        iam_resource_prefixes=list(he_data.get("iam_resource_prefixes", [])),
        network_resource_prefixes=list(he_data.get("network_resource_prefixes", [])),
        stateful_resource_prefixes=list(he_data.get("stateful_resource_prefixes", [])),
        escalate_file_patterns=list(he_data.get("escalate_file_patterns", [])),
        dangerous_content_patterns=list(he_data.get("dangerous_content_patterns", [])),
    )

    return ReleasePolicy(
        version=data.get("version", "unknown"),
        allowed_risk_profiles=list(data["AllowedRiskProfiles"]),
        maximum_diff_lines=int(data["MaximumDiffLines"]),
        require_test_coverage=coverage_val,
        prohibited_directories=list(data["ProhibitedDirectories"]),
        static_analysis_threshold=str(data["StaticAnalysisThreshold"]),
        hard_exclusions=hard_exclusions,
        classifier_samples=int(data.get("ClassifierSamples", 1)),
        min_confidence=float(data.get("MinConfidence", 0.0)),
        raw_hash=content_hash,
    )
