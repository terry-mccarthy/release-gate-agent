import pytest
from harness_validator.checker import (
    check_hard_exclusions,
    check_prohibited_directories,
    check_diff_size,
    check_static_analysis,
    check_test_coverage,
    compute_complexity_score,
    count_diff_lines,
    count_files,
    count_hunks,
    is_docs_only_diff,
    touched_paths,
    unique_extensions,
)
from harness_validator.policy import HardExclusions

PROHIBITED = ["/src/auth", "/src/billing", "/kubernetes/iam"]

# --- count_diff_lines ---

def test_count_diff_lines_basic():
    diff = "+added line\n-removed line\n context line\n"
    assert count_diff_lines(diff) == 2


def test_count_diff_lines_excludes_headers():
    diff = "--- a/file.py\n+++ b/file.py\n+added\n-removed\n"
    assert count_diff_lines(diff) == 2


def test_count_diff_lines_empty():
    assert count_diff_lines("") == 0


# --- check_prohibited_directories ---

def test_prohibited_dir_exact_match_blocks():
    diff = "--- a/src/auth/login.py\n+++ b/src/auth/login.py\n+foo\n"
    passed, detail = check_prohibited_directories(diff, PROHIBITED)
    assert not passed
    assert "src/auth" in detail


def test_prohibited_dir_subpath_blocks():
    diff = "--- a/src/auth/oauth/flow.py\n+++ b/src/auth/oauth/flow.py\n+foo\n"
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert not passed


def test_prohibited_dir_similar_prefix_passes():
    # /src/authorize is NOT the same as /src/auth
    diff = "--- a/src/authorize/middleware.py\n+++ b/src/authorize/middleware.py\n+foo\n"
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert passed


def test_prohibited_dir_clean_diff_passes():
    diff = "--- a/app/utils.py\n+++ b/app/utils.py\n+foo\n"
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert passed


def test_prohibited_dir_multiple_files_one_blocked():
    diff = (
        "--- a/app/utils.py\n+++ b/app/utils.py\n+foo\n"
        "--- a/src/billing/invoice.py\n+++ b/src/billing/invoice.py\n+bar\n"
    )
    passed, detail = check_prohibited_directories(diff, PROHIBITED)
    assert not passed
    assert "billing" in detail


# --- check_diff_size ---

def test_diff_size_at_limit_passes():
    passed, detail = check_diff_size(350, 350)
    assert passed
    assert "350" in detail


def test_diff_size_one_over_blocks():
    passed, detail = check_diff_size(351, 350)
    assert not passed
    assert "351" in detail


def test_diff_size_well_under_passes():
    passed, _ = check_diff_size(10, 350)
    assert passed


# --- check_static_analysis ---

def test_static_analysis_critical_blocks():
    result = {"warnings": [{"rule": "injection", "message": "SQL injection", "severity": "CRITICAL"}]}
    passed, detail = check_static_analysis(result)
    assert not passed
    assert "SQL injection" in detail


def test_static_analysis_high_blocks():
    result = {"warnings": [{"rule": "xss", "message": "XSS risk", "severity": "HIGH"}]}
    passed, _ = check_static_analysis(result)
    assert not passed


def test_static_analysis_warning_only_passes():
    result = {"warnings": [{"rule": "style", "message": "line too long", "severity": "WARNING"}]}
    passed, _ = check_static_analysis(result)
    assert passed


def test_static_analysis_empty_passes():
    passed, detail = check_static_analysis({"warnings": [], "error_count": 0})
    assert passed
    assert "Zero" in detail


# --- check_test_coverage ---

def test_coverage_at_threshold_passes():
    result = {"coverage": 0.90, "lines_covered": 180, "lines_total": 200}
    passed, detail = check_test_coverage(result, 0.90)
    assert passed
    assert "90.0%" in detail


def test_coverage_below_threshold_blocks():
    result = {"coverage": 0.899, "lines_covered": 179, "lines_total": 200}
    passed, detail = check_test_coverage(result, 0.90)
    assert not passed
    assert "89.9%" in detail


def test_coverage_well_above_passes():
    result = {"coverage": 0.95, "lines_covered": 190, "lines_total": 200}
    passed, _ = check_test_coverage(result, 0.90)
    assert passed


# --- is_docs_only_diff ---

def test_docs_only_md():
    diff = "--- a/README.md\n+++ b/README.md\n+foo\n"
    assert is_docs_only_diff(diff)


def test_docs_only_rst():
    diff = "--- a/docs/guide.rst\n+++ b/docs/guide.rst\n+foo\n"
    assert is_docs_only_diff(diff)


def test_docs_only_multiple_doc_files():
    diff = "--- a/README.md\n+++ b/README.md\n+foo\n--- a/CHANGELOG.md\n+++ b/CHANGELOG.md\n+bar\n"
    assert is_docs_only_diff(diff)


def test_docs_only_false_for_py():
    diff = "--- a/app.py\n+++ b/app.py\n+foo\n"
    assert not is_docs_only_diff(diff)


def test_docs_only_mixed_doc_and_code():
    diff = "--- a/README.md\n+++ b/README.md\n+foo\n--- a/app.py\n+++ b/app.py\n+bar\n"
    assert not is_docs_only_diff(diff)


def test_docs_only_empty_diff():
    assert not is_docs_only_diff("")


def test_docs_only_no_touched_files():
    diff = " context line\n another context line\n"
    assert not is_docs_only_diff(diff)


# --- count_diff_lines: hunk-aware (phase 0) ---

def test_count_diff_lines_counts_removed_sql_comment():
    """A removed line '-- note' is rendered '--- note'; it must still be counted."""
    diff = (
        "diff --git a/q.sql b/q.sql\n"
        "--- a/q.sql\n"
        "+++ b/q.sql\n"
        "@@ -1,3 +1,2 @@\n"
        " SELECT 1;\n"
        "--- note\n"
        " SELECT 2;\n"
    )
    assert count_diff_lines(diff) == 1


def test_count_diff_lines_counts_added_plusplus_line():
    diff = (
        "diff --git a/a.py b/a.py\n"
        "--- a/a.py\n"
        "+++ b/a.py\n"
        "@@ -1 +1,2 @@\n"
        " x = 1\n"
        "+++counter\n"
    )
    assert count_diff_lines(diff) == 1


def test_count_diff_lines_multiple_files_and_hunks():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -1,2 +1,2 @@\n-old\n+new\n same\n"
        "diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n"
        "@@ -1 +1,2 @@\n same\n+added\n"
    )
    assert count_diff_lines(diff) == 3


def test_count_diff_lines_ignores_no_newline_marker():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
        "@@ -1 +1 @@\n-old\n\\ No newline at end of file\n+new\n"
    )
    assert count_diff_lines(diff) == 2


# --- touched_paths / prohibited directories: renames, binaries, mode changes ---

def test_touched_paths_includes_rename_source_and_dest():
    diff = (
        "diff --git a/src/auth/old.py b/app/new.py\n"
        "similarity index 100%\n"
        "rename from src/auth/old.py\n"
        "rename to app/new.py\n"
    )
    assert touched_paths(diff) == {"src/auth/old.py", "app/new.py"}


def test_prohibited_dir_pure_rename_out_of_prohibited_blocks():
    diff = (
        "diff --git a/src/auth/old.py b/app/new.py\n"
        "similarity index 100%\n"
        "rename from src/auth/old.py\n"
        "rename to app/new.py\n"
    )
    passed, detail = check_prohibited_directories(diff, PROHIBITED)
    assert not passed
    assert "src/auth/old.py" in detail


def test_prohibited_dir_binary_file_blocks():
    diff = (
        "diff --git a/src/billing/logo.png b/src/billing/logo.png\n"
        "index abc..def 100644\n"
        "Binary files a/src/billing/logo.png and b/src/billing/logo.png differ\n"
    )
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert not passed


def test_prohibited_dir_mode_change_blocks():
    diff = (
        "diff --git a/kubernetes/iam/role.yaml b/kubernetes/iam/role.yaml\n"
        "old mode 100644\n"
        "new mode 100755\n"
    )
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert not passed


def test_prohibited_dir_deleted_file_blocks():
    diff = (
        "diff --git a/src/auth/x.py b/src/auth/x.py\n"
        "deleted file mode 100644\n"
        "--- a/src/auth/x.py\n"
        "+++ /dev/null\n"
        "@@ -1 +0,0 @@\n"
        "-x\n"
    )
    passed, _ = check_prohibited_directories(diff, PROHIBITED)
    assert not passed


def test_touched_paths_ignores_dev_null():
    diff = "--- /dev/null\n+++ b/app/new.py\n+x\n"
    assert touched_paths(diff) == {"app/new.py"}


# --- static analysis severity is case-insensitive ---

@pytest.mark.parametrize("severity", ["critical", "High", " HIGH ", "Critical"])
def test_static_analysis_severity_case_insensitive(severity):
    result = {"warnings": [{"rule": "r", "message": "bad", "severity": severity}]}
    passed, _ = check_static_analysis(result)
    assert not passed


def test_static_analysis_missing_severity_passes():
    passed, _ = check_static_analysis({"warnings": [{"rule": "r", "message": "m"}]})
    assert passed


# --- docs-only: dependency manifests and non-doc sides are not docs ---

def test_docs_only_false_for_requirements_txt():
    diff = "--- a/requirements.txt\n+++ b/requirements.txt\n-foo==1\n+foo==2\n"
    assert not is_docs_only_diff(diff)


def test_docs_only_false_for_plain_txt():
    diff = "--- a/notes.txt\n+++ b/notes.txt\n+foo\n"
    assert not is_docs_only_diff(diff)


def test_docs_only_false_when_binary_non_doc_accompanies_doc():
    diff = (
        "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n+foo\n"
        "diff --git a/bin/tool b/bin/tool\nBinary files a/bin/tool and b/bin/tool differ\n"
    )
    assert not is_docs_only_diff(diff)


def test_docs_only_false_when_renamed_from_code_to_doc():
    diff = (
        "diff --git a/app.py b/README.md\n"
        "similarity index 100%\nrename from app.py\nrename to README.md\n"
    )
    assert not is_docs_only_diff(diff)


# --- check_hard_exclusions ---

_HE = HardExclusions(
    iam_resource_prefixes=[
        "google_service_account",
        "google_project_iam_",
        "google_service_account_iam_",
        "google_iam_workload_identity_pool",
        "aws_iam_",
    ],
    network_resource_prefixes=[
        "google_compute_firewall",
        "google_compute_network",
    ],
    stateful_resource_prefixes=[
        "google_sql_database_instance",
        "google_storage_bucket",
    ],
    escalate_file_patterns=[
        ".gitlab-ci.yml",
        "CODEOWNERS",
    ],
    dangerous_content_patterns=[
        r"force_destroy\s*=\s*true",
        r"prevent_destroy\s*=\s*false",
        r"deletion_protection\s*=\s*false",
    ],
)


def test_hard_exclusion_no_triggers():
    diff = (
        "diff --git a/main.tf b/main.tf\n--- a/main.tf\n+++ b/main.tf\n"
        "@@ -1,3 +1,3 @@\n-old\n+new\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert passed
    assert "No hard exclusions" in detail


def test_hard_exclusion_iam_service_account():
    diff = (
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -0,0 +1,5 @@\n+resource "google_service_account" "deployer" {\n'
        '+  account_id = "deployer"\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "iam:google_service_account" in detail


def test_hard_exclusion_iam_wif_provider():
    diff = (
        "diff --git a/wif.tf b/wif.tf\n--- /dev/null\n+++ b/wif.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_iam_workload_identity_pool" "pool" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "iam:google_iam_workload_identity_pool" in detail


def test_hard_exclusion_iam_member():
    diff = (
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_service_account_iam_member" "binding" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "iam:google_service_account_iam_member" in detail


def test_hard_exclusion_aws_iam():
    diff = (
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "aws_iam_role" "lambda" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "iam:aws_iam_role" in detail


def test_hard_exclusion_network_firewall():
    diff = (
        "diff --git a/net.tf b/net.tf\n--- a/net.tf\n+++ b/net.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_compute_firewall" "allow" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "network:google_compute_firewall" in detail


def test_hard_exclusion_stateful_sql():
    diff = (
        "diff --git a/db.tf b/db.tf\n--- a/db.tf\n+++ b/db.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_sql_database_instance" "primary" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "stateful:google_sql_database_instance" in detail


def test_hard_exclusion_gitlab_ci_file():
    diff = (
        "diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml\n"
        "--- a/.gitlab-ci.yml\n+++ b/.gitlab-ci.yml\n"
        "@@ -1,3 +1,3 @@\n-old\n+new\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert ".gitlab-ci.yml" in detail


def test_hard_exclusion_codeowners():
    diff = (
        "diff --git a/CODEOWNERS b/CODEOWNERS\n"
        "--- a/CODEOWNERS\n+++ b/CODEOWNERS\n"
        "@@ -1,2 +1,2 @@\n-* @old\n+* @new\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "CODEOWNERS" in detail


def test_hard_exclusion_force_destroy():
    diff = (
        "diff --git a/bucket.tf b/bucket.tf\n--- a/bucket.tf\n+++ b/bucket.tf\n"
        '@@ -1,3 +1,4 @@\n resource "google_storage_bucket" "data" {\n'
        "+  force_destroy = true\n }\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "dangerous_pattern" in detail


def test_hard_exclusion_prevent_destroy_false():
    diff = (
        "diff --git a/db.tf b/db.tf\n--- a/db.tf\n+++ b/db.tf\n"
        "@@ -1,3 +1,4 @@\n lifecycle {\n+  prevent_destroy = false\n }\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "dangerous_pattern" in detail


def test_hard_exclusion_deletion_protection_false():
    diff = (
        "diff --git a/db.tf b/db.tf\n--- a/db.tf\n+++ b/db.tf\n"
        "@@ -1,3 +1,4 @@\n+  deletion_protection = false\n"
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert "dangerous_pattern" in detail


def test_hard_exclusion_resource_in_removed_line_does_not_trigger():
    """Resource types in removed lines (prefixed with -) should not fire."""
    diff = (
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -1,3 +1,1 @@\n-resource "google_service_account" "old" {\n-}\n+# removed\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert passed


def test_hard_exclusion_multiple_triggers():
    """Multiple exclusions in one diff are all reported."""
    diff = (
        "diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml\n"
        "--- a/.gitlab-ci.yml\n+++ b/.gitlab-ci.yml\n"
        "@@ -1,2 +1,2 @@\n-old\n+new\n"
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_service_account" "sa" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert not passed
    assert ".gitlab-ci.yml" in detail
    assert "iam:google_service_account" in detail


def test_hard_exclusion_safe_resource_type():
    """A resource type not in any exclusion list passes."""
    diff = (
        "diff --git a/dns.tf b/dns.tf\n--- a/dns.tf\n+++ b/dns.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_project_service" "api" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, _HE)
    assert passed


def test_hard_exclusion_empty_exclusions():
    """With no exclusion patterns, everything passes."""
    diff = (
        "diff --git a/iam.tf b/iam.tf\n--- a/iam.tf\n+++ b/iam.tf\n"
        '@@ -0,0 +1,3 @@\n+resource "google_service_account" "sa" {\n+}\n'
    )
    passed, detail = check_hard_exclusions(diff, HardExclusions())
    assert passed


# --- compute_complexity_score ---

def test_complexity_empty_diff():
    assert compute_complexity_score("") == 0


def test_complexity_small_diff():
    diff = "diff --git a/f.py b/f.py\n--- a/f.py\n+++ b/f.py\n@@ -1,2 +1,3 @@\n+one line\n"
    score = compute_complexity_score(diff)
    assert 0 < score < 20


def test_complexity_large_diff():
    diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,10 +1,400 @@\n"
    diff += "\n".join(f"+line {i}" for i in range(400))
    score = compute_complexity_score(diff)
    assert score >= 40


def test_complexity_many_files():
    parts = []
    for i in range(12):
        parts.append(f"diff --git a/f{i}.py b/f{i}.py\n--- a/f{i}.py\n+++ b/f{i}.py\n@@ -1,2 +1,3 @@\n+x\n")
    score = compute_complexity_score("\n".join(parts))
    assert score >= 25


def test_complexity_capped_at_100():
    parts = []
    for i in range(20):
        parts.append(f"diff --git a/f{i}.py b/f{i}.py\n--- a/f{i}.py\n+++ b/f{i}.py\n")
        for h in range(5):
            parts.append(f"@@ -{h*10+1},10 +{h*10+1},30 @@\n" + "\n".join(f"+line{j}" for j in range(30)))
    score = compute_complexity_score("\n".join(parts))
    assert score <= 100


# --- count_hunks / count_files / unique_extensions ---

def test_count_hunks():
    diff = (
        "diff --git a/f.py b/f.py\n--- a/f.py\n+++ b/f.py\n"
        "@@ -1,3 +1,4 @@\n+a\n@@ -10,3 +11,4 @@\n+b\n"
    )
    assert count_hunks(diff) == 2


def test_count_files():
    diff = (
        "diff --git a/a.py b/a.py\n+x\n"
        "diff --git a/b.tf b/b.tf\n+y\n"
    )
    assert count_files(diff) == 2


def test_unique_extensions():
    diff = (
        "diff --git a/a.py b/a.py\n+x\n"
        "diff --git a/b.tf b/b.tf\n+y\n"
        "diff --git a/c.py b/c.py\n+z\n"
    )
    assert unique_extensions(diff) == {".py", ".tf"}
