import re
from pathlib import Path

_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
_GIT_HEADER_RE = re.compile(r'^diff --git "?a/(.+?)"? "?b/(.+?)"?$')
_MINUS_HEADER_RE = re.compile(r'^--- "?a/(.+?)"?$')
_PLUS_HEADER_RE = re.compile(r'^\+\+\+ "?b/(.+?)"?$')
_RENAME_RE = re.compile(r'^(?:rename|copy) (?:from|to) "?(.+?)"?$')


def count_diff_lines(diff_text: str) -> int:
    """Count added + removed lines.

    Hunk headers (``@@ -a,b +c,d @@``) are used to tell file headers apart from
    content, so a removed line such as ``-- sql comment`` (shown as ``--- sql comment``)
    is counted. Diffs without hunk headers fall back to treating a ``---``/``+++``
    pair as a file header.
    """
    lines = diff_text.splitlines()
    count = 0
    old_left = new_left = 0
    i = 0
    while i < len(lines):
        line = lines[i]

        if line.startswith("diff --git "):
            old_left = new_left = 0

        if old_left > 0 or new_left > 0:
            if line.startswith("+"):
                count += 1
                new_left -= 1
            elif line.startswith("-"):
                count += 1
                old_left -= 1
            elif line.startswith("\\"):
                pass  # "\ No newline at end of file"
            else:
                old_left -= 1
                new_left -= 1
            i += 1
            continue

        hunk = _HUNK_RE.match(line)
        if hunk:
            old_left = int(hunk.group(1)) if hunk.group(1) is not None else 1
            new_left = int(hunk.group(2)) if hunk.group(2) is not None else 1
            i += 1
            continue

        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            i += 2
            continue
        if line.startswith("+++") or line.startswith("---"):
            i += 1
            continue
        if line.startswith("+") or line.startswith("-"):
            count += 1
        i += 1
    return count


def touched_paths(diff_text: str) -> set[str]:
    """Return every file path a diff touches, including both sides of renames and copies.

    Reads ``diff --git`` headers (so binary files, pure renames and mode changes are
    seen), ``---``/``+++`` headers and ``rename``/``copy`` lines. ``/dev/null`` is ignored.
    """
    paths: set[str] = set()
    for line in diff_text.splitlines():
        m = _GIT_HEADER_RE.match(line)
        if m:
            paths.update(m.groups())
        for regex in (_MINUS_HEADER_RE, _PLUS_HEADER_RE, _RENAME_RE):
            m = regex.match(line)
            if m:
                paths.add(m.group(1))
    paths.discard("/dev/null")
    return {p for p in paths if p}


def count_hunks(diff_text: str) -> int:
    """Count the number of diff hunks (``@@ ... @@`` lines)."""
    return sum(1 for line in diff_text.splitlines() if _HUNK_RE.match(line))


def count_files(diff_text: str) -> int:
    """Count the number of files in the diff (``diff --git`` headers)."""
    return sum(1 for line in diff_text.splitlines() if line.startswith("diff --git "))


def unique_extensions(diff_text: str) -> set[str]:
    """Return unique file extensions touched by the diff."""
    return {Path(p).suffix.lower() for p in touched_paths(diff_text) if Path(p).suffix}


def compute_complexity_score(diff_text: str) -> int:
    """Compute a 0-100 complexity score from diff structural metrics.

    Heuristic components (each capped to contribute a max portion):
    - Lines changed:  0-40 points  (350+ lines → 40)
    - Files touched:  0-25 points  (10+ files → 25)
    - Hunks:          0-20 points  (15+ hunks → 20)
    - Extension spread: 0-15 points (5+ extensions → 15)
    """
    lines = count_diff_lines(diff_text)
    files = count_files(diff_text)
    hunks = count_hunks(diff_text)
    extensions = len(unique_extensions(diff_text))

    line_score = min(40, int(40 * min(lines / 350, 1.0)))
    file_score = min(25, int(25 * min(files / 10, 1.0)))
    hunk_score = min(20, int(20 * min(hunks / 15, 1.0)))
    ext_score = min(15, int(15 * min(extensions / 5, 1.0)))

    return min(100, line_score + file_score + hunk_score + ext_score)


def check_prohibited_directories(
    diff_text: str,
    prohibited: list[str],
) -> tuple[bool, str]:
    """Block if any touched file path (including rename sources) is under a prohibited directory."""
    touched = []
    for path in sorted(touched_paths(diff_text)):
        norm = path.lstrip("/")
        for d in prohibited:
            d_norm = d.lstrip("/")
            # Match exact path or path under that directory
            if norm == d_norm or norm.startswith(d_norm + "/"):
                touched.append(path)
                break
    if touched:
        return False, f"Touches prohibited directories: {', '.join(touched)}"
    return True, "No prohibited directories touched"


def check_diff_size(diff_lines: int, maximum: int) -> tuple[bool, str]:
    if diff_lines > maximum:
        return False, f"Diff is {diff_lines} lines, exceeds limit of {maximum}"
    return True, f"Diff is {diff_lines} lines (limit: {maximum})"


_BLOCKING_SEVERITIES = {"CRITICAL", "HIGH"}


def check_static_analysis(linter_result: dict) -> tuple[bool, str]:
    """Block on any CRITICAL or HIGH severity linter finding (case-insensitive)."""
    warnings = linter_result.get("warnings", [])
    blockers = [
        w for w in warnings
        if str(w.get("severity", "")).strip().upper() in _BLOCKING_SEVERITIES
    ]
    if blockers:
        msgs = "; ".join(
            w.get("message", w.get("rule", "unknown")) for w in blockers
        )
        return False, f"Static analysis blockers: {msgs}"
    return True, "Zero Critical, Zero High vulnerabilities"


# ".txt" is deliberately absent: requirements.txt / constraints.txt change dependencies.
_DOC_EXTENSIONS = {".md", ".rst", ".adoc", ".org"}


def is_docs_only_diff(diff_text: str) -> bool:
    """Return True only if every touched file (both sides of renames) is a documentation file."""
    paths = touched_paths(diff_text)
    if not paths:
        return False
    return all(Path(p).suffix.lower() in _DOC_EXTENSIONS for p in paths)


def check_test_coverage(
    coverage_result: dict,
    threshold: float,
) -> tuple[bool, str]:
    """Block if coverage is below threshold. coverage_result: {"coverage": 0.91, ...}"""
    coverage = float(coverage_result.get("coverage", 0.0))
    pct = round(coverage * 100, 1)
    threshold_pct = round(threshold * 100, 1)
    if coverage < threshold:
        return False, f"Coverage is {pct}%, below threshold of {threshold_pct}%"
    return True, f"Coverage is {pct}% (threshold: {threshold_pct}%)"


# ---------------------------------------------------------------------------
# Hard exclusions — deterministic ESCALATE before the LLM runs
# ---------------------------------------------------------------------------

_RESOURCE_DECL_RE = re.compile(r'resource\s+"([^"]+)"')


def _added_lines(diff_text: str) -> list[str]:
    """Return lines starting with '+' (excluding '+++ b/...' headers)."""
    out = []
    for line in diff_text.splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            out.append(line[1:])  # strip leading '+'
    return out


def check_hard_exclusions(
    diff_text: str,
    hard_exclusions: "HardExclusions",
) -> tuple[bool, str]:
    """Check for patterns that must always escalate to a human.

    Returns (passed, detail).  ``passed=False`` means a hard exclusion fired.
    Checks (in order):
      1. CI/CD and approval-rule file paths
      2. Terraform resource type prefixes (IAM, network, stateful)
      3. Dangerous HCL content patterns (force_destroy, etc.)
    """
    from harness_validator.policy import HardExclusions  # avoid circular at module level

    triggers: list[str] = []

    # --- 1. Escalate file patterns (path-based) ---
    paths = touched_paths(diff_text)
    for path in sorted(paths):
        basename = Path(path).name
        for pattern in hard_exclusions.escalate_file_patterns:
            if basename == pattern or path.endswith(pattern):
                triggers.append(f"file:{path} (matches {pattern})")

    # --- 2. Terraform resource types in added lines ---
    added = _added_lines(diff_text)
    matched_resources: dict[str, str] = {}  # resource_type → category

    for line in added:
        for m in _RESOURCE_DECL_RE.finditer(line):
            resource_type = m.group(1)
            for category, prefixes in hard_exclusions.all_resource_prefixes.items():
                for prefix in prefixes:
                    if resource_type == prefix or resource_type.startswith(prefix):
                        matched_resources[resource_type] = category

    for resource_type, category in sorted(matched_resources.items()):
        triggers.append(f"{category}:{resource_type}")

    # --- 3. Dangerous content patterns in added lines ---
    compiled_patterns = []
    for pat in hard_exclusions.dangerous_content_patterns:
        try:
            compiled_patterns.append((pat, re.compile(pat)))
        except re.error:
            continue

    for line in added:
        for pat_str, pat_re in compiled_patterns:
            if pat_re.search(line):
                triggers.append(f"dangerous_pattern:{pat_str}")
                compiled_patterns.remove((pat_str, pat_re))
                break

    if triggers:
        return False, f"Hard exclusion(s): {'; '.join(triggers)}"
    return True, "No hard exclusions triggered"
