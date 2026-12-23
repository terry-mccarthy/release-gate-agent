"""Tests for the replay CLI report computation logic."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from replay import compute_report, wilson_ci


def _make_result(verdict="ALLOW", risk=10, complexity=20, confidence=1.0, rule="auto_approve"):
    return {
        "mr_iid": 1,
        "verdict": {
            "verdict": verdict,
            "scores": {"risk": risk, "complexity": complexity, "confidence": confidence},
            "decision": {"rule": rule},
        },
    }


def test_compute_report_empty():
    report = compute_report([])
    assert report["total"] == 0


def test_compute_report_all_allow():
    results = [_make_result() for _ in range(10)]
    report = compute_report(results)
    assert report["total_mrs"] == 10
    assert report["verdicts"]["ALLOW"] == 10
    assert report["allow_rate"] == 1.0


def test_compute_report_mixed():
    results = [
        _make_result("ALLOW", risk=0, complexity=5, confidence=1.0, rule="auto_approve"),
        _make_result("ALLOW", risk=10, complexity=15, confidence=0.8, rule="auto_approve"),
        _make_result("ESCALATE", risk=50, complexity=30, confidence=0.4, rule="escalate_confidence"),
        _make_result("ESCALATE", risk=66, complexity=40, confidence=1.0, rule="hard_exclusion"),
        _make_result("BLOCK", risk=0, complexity=80, confidence=1.0, rule="block_diff_size"),
    ]
    report = compute_report(results)
    assert report["total_mrs"] == 5
    assert report["verdicts"]["ALLOW"] == 2
    assert report["verdicts"]["ESCALATE"] == 2
    assert report["verdicts"]["BLOCK"] == 1
    assert report["allow_rate"] == 0.4
    assert report["decision_rules"]["auto_approve"] == 2
    assert report["decision_rules"]["hard_exclusion"] == 1
    assert report["risk_score"]["mean"] > 0
    assert report["complexity_score"]["max"] == 80
    assert report["confidence"]["min"] == 0.4


def test_wilson_ci_zero():
    lo, hi = wilson_ci(0, 0)
    assert lo == 0.0
    assert hi == 1.0


def test_wilson_ci_all_success():
    lo, hi = wilson_ci(100, 100)
    assert lo > 0.95
    assert hi <= 1.0


def test_wilson_ci_half():
    lo, hi = wilson_ci(50, 100)
    assert 0.3 < lo < 0.5
    assert 0.5 < hi < 0.7
