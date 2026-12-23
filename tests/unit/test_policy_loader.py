import hashlib
import pytest
import yaml
from pathlib import Path
from harness_validator.policy import load_policy, ReleasePolicy

REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_PATH = REPO_ROOT / "policies" / "release_policy.yaml"


def test_load_valid_policy():
    policy = load_policy(POLICY_PATH)
    assert isinstance(policy, ReleasePolicy)
    assert policy.maximum_diff_lines == 350
    assert "Low" in policy.allowed_risk_profiles
    assert "Medium" in policy.allowed_risk_profiles
    assert len(policy.prohibited_directories) >= 1


def test_coverage_threshold_parsed(tmp_path):
    f = tmp_path / "policy.yaml"
    f.write_text("""
version: "Test Policy"
AllowedRiskProfiles: [Low]
MaximumDiffLines: 100
RequireTestCoverage: ">= 90%"
ProhibitedDirectories: ["/src/auth"]
StaticAnalysisThreshold: "Zero Critical"
""")
    policy = load_policy(f)
    assert abs(policy.require_test_coverage - 0.90) < 1e-9


def test_raw_hash_changes_on_edit(tmp_path):
    f = tmp_path / "policy.yaml"
    f.write_text("""
version: "v1"
AllowedRiskProfiles: [Low]
MaximumDiffLines: 100
RequireTestCoverage: ">= 90%"
ProhibitedDirectories: ["/src/auth"]
StaticAnalysisThreshold: "Zero Critical"
""")
    hash1 = load_policy(f).raw_hash

    f.write_text("""
version: "v2"
AllowedRiskProfiles: [Low, Medium]
MaximumDiffLines: 200
RequireTestCoverage: ">= 90%"
ProhibitedDirectories: ["/src/auth"]
StaticAnalysisThreshold: "Zero Critical"
""")
    hash2 = load_policy(f).raw_hash

    assert hash1 != hash2


def test_missing_required_key_raises(tmp_path):
    f = tmp_path / "bad_policy.yaml"
    f.write_text("version: bad\n")
    with pytest.raises(KeyError):
        load_policy(f)


def test_prohibited_directories_as_list(tmp_path):
    f = tmp_path / "policy.yaml"
    f.write_text("""
version: "v1"
AllowedRiskProfiles: [Low]
MaximumDiffLines: 100
RequireTestCoverage: ">= 80%"
ProhibitedDirectories:
  - "/src/auth"
  - "/src/billing"
  - "/kubernetes/iam"
StaticAnalysisThreshold: "Zero Critical"
""")
    policy = load_policy(f)
    assert len(policy.prohibited_directories) == 3
    assert "/src/billing" in policy.prohibited_directories


def test_policy_version_preserved():
    policy = load_policy(POLICY_PATH)
    assert "Release Agent Policy" in policy.version


def test_hard_exclusions_loaded_from_policy():
    policy = load_policy(POLICY_PATH)
    he = policy.hard_exclusions
    assert len(he.iam_resource_prefixes) >= 1
    assert "google_service_account" in he.iam_resource_prefixes
    assert len(he.network_resource_prefixes) >= 1
    assert len(he.stateful_resource_prefixes) >= 1
    assert ".gitlab-ci.yml" in he.escalate_file_patterns
    assert len(he.dangerous_content_patterns) >= 1


def test_hard_exclusions_default_when_missing(tmp_path):
    """Policy without HardExclusions section should load with empty defaults."""
    f = tmp_path / "policy.yaml"
    f.write_text("""
version: "v1"
AllowedRiskProfiles: [Low]
MaximumDiffLines: 100
RequireTestCoverage: ">= 90%"
ProhibitedDirectories: ["/src/auth"]
StaticAnalysisThreshold: "Zero Critical"
""")
    policy = load_policy(f)
    assert policy.hard_exclusions.iam_resource_prefixes == []
    assert policy.hard_exclusions.escalate_file_patterns == []


def test_hard_exclusions_all_resource_prefixes():
    policy = load_policy(POLICY_PATH)
    all_prefixes = policy.hard_exclusions.all_resource_prefixes
    assert "iam" in all_prefixes
    assert "network" in all_prefixes
    assert "stateful" in all_prefixes
