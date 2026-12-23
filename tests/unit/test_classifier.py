import json
import pytest
from unittest.mock import AsyncMock

from harness_validator.classifier import (
    _clean_raw,
    map_to_risk_profile,
    classify_risk,
    classify_risk_n,
    ClassificationResult,
    MAX_CLASSIFY_ATTEMPTS,
)
from harness_validator.llm import LLMResponse


# --- _clean_raw ---

def test_clean_raw_passthrough():
    raw = '{"data_surface": "none"}'
    assert _clean_raw(raw) == raw


def test_clean_raw_strips_think_tags():
    raw = "<think>I should reason step by step</think>{\"data_surface\": \"none\"}"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


def test_clean_raw_strips_markdown_fence():
    raw = "```json\n{\"data_surface\": \"none\"}\n```"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


def test_clean_raw_strips_markdown_fence_no_lang():
    raw = "```\n{\"data_surface\": \"none\"}\n```"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


def test_clean_raw_strips_think_and_fence():
    raw = "<think>reason</think>```\n{\"data_surface\": \"none\"}\n```"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


def test_clean_raw_unclosed_fence():
    raw = "```\n{\"data_surface\": \"none\"}"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


def test_clean_raw_multiline_think():
    raw = "<think>\nmulti\nline\n</think>{\"data_surface\": \"none\"}"
    assert _clean_raw(raw) == '{"data_surface": "none"}'


# --- map_to_risk_profile ---

def test_map_low_all_none():
    c = {"data_surface": "none", "integration_depth": "none", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "Low"


def test_map_medium_lowest():
    c = {"data_surface": "low", "integration_depth": "none", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "Medium"


def test_map_medium_via_low_plus_low():
    c = {"data_surface": "low", "integration_depth": "low", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "Medium"


def test_map_medium_via_separate_vector():
    c = {"data_surface": "low", "integration_depth": "none", "vulnerability_surface": "low"}
    assert map_to_risk_profile(c) == "Medium"


def test_map_medium_total_two_high_only():
    c = {"data_surface": "high", "integration_depth": "none", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "Medium"


def test_map_high_exact():
    c = {"data_surface": "high", "integration_depth": "low", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "High"


def test_map_high_via_three_lows():
    c = {"data_surface": "low", "integration_depth": "low", "vulnerability_surface": "low"}
    assert map_to_risk_profile(c) == "High"


def test_map_severe_two_high():
    c = {"data_surface": "high", "integration_depth": "high", "vulnerability_surface": "none"}
    assert map_to_risk_profile(c) == "Severe"


def test_map_severe_all_high():
    c = {"data_surface": "high", "integration_depth": "high", "vulnerability_surface": "high"}
    assert map_to_risk_profile(c) == "Severe"


# --- classify_risk ---

def _mock_llm(content: str) -> AsyncMock:
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content=content)
    return llm


async def test_classify_happy_path():
    classification = {
        "data_surface": "none",
        "integration_depth": "none",
        "vulnerability_surface": "none",
        "rationale": "clean",
    }
    llm = _mock_llm(json.dumps(classification))
    profile, parsed = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert parsed == classification


async def test_classify_includes_linter_findings():
    classification = {
        "data_surface": "none", "integration_depth": "none",
        "vulnerability_surface": "none", "rationale": "ok",
    }
    llm = _mock_llm(json.dumps(classification))
    findings = [{"rule": "injection", "severity": "HIGH", "message": "SQL injection risk"}]
    await classify_risk("diff", findings, llm, "system prompt")
    msg = llm.chat.call_args[1]["messages"][1]["content"]
    assert "SQL injection" in msg
    assert "No findings" not in msg


async def test_classify_no_findings():
    classification = {
        "data_surface": "none", "integration_depth": "none",
        "vulnerability_surface": "none", "rationale": "ok",
    }
    llm = _mock_llm(json.dumps(classification))
    await classify_risk("diff", [], llm, "system prompt")
    msg = llm.chat.call_args[1]["messages"][1]["content"]
    assert "No findings" in msg


async def test_classify_retry_on_json_decode_error():
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content="not json"),
        LLMResponse(content=json.dumps({
            "data_surface": "none", "integration_depth": "none",
            "vulnerability_surface": "none", "rationale": "ok",
        })),
    ]
    profile, parsed = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert llm.chat.call_count == 2


async def test_classify_retry_on_schema_error():
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content=json.dumps({
            "data_surface": "invalid", "integration_depth": "none",
            "vulnerability_surface": "none", "rationale": "bad",
        })),
        LLMResponse(content=json.dumps({
            "data_surface": "none", "integration_depth": "none",
            "vulnerability_surface": "none", "rationale": "ok",
        })),
    ]
    profile, parsed = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert llm.chat.call_count == 2


async def test_classify_retry_on_missing_required_field():
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content=json.dumps({"data_surface": "none"})),
        LLMResponse(content=json.dumps({
            "data_surface": "none", "integration_depth": "none",
            "vulnerability_surface": "none", "rationale": "ok",
        })),
    ]
    profile, parsed = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert llm.chat.call_count == 2


async def test_classify_exhausted_raises():
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content="not json")
    with pytest.raises(RuntimeError, match=f"Risk classification failed after {MAX_CLASSIFY_ATTEMPTS} attempts"):
        await classify_risk("diff", [], llm, "system prompt")
    assert llm.chat.call_count == MAX_CLASSIFY_ATTEMPTS


async def test_classify_multiple_retries_then_succeed():
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content="bad1"),
        LLMResponse(content="bad2"),
        LLMResponse(content=json.dumps({
            "data_surface": "none", "integration_depth": "none",
            "vulnerability_surface": "none", "rationale": "ok",
        })),
    ]
    profile, parsed = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert llm.chat.call_count == 3


# --- N-sample self-consistency ---

_LOW = json.dumps({
    "data_surface": "none", "integration_depth": "none",
    "vulnerability_surface": "none", "rationale": "clean",
})
_MEDIUM = json.dumps({
    "data_surface": "low", "integration_depth": "none",
    "vulnerability_surface": "none", "rationale": "touches data",
})
_HIGH = json.dumps({
    "data_surface": "high", "integration_depth": "none",
    "vulnerability_surface": "none", "rationale": "PII",
})


async def test_n_sample_unanimous_low():
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content=_LOW)
    messages = [{"role": "system", "content": "prompt"}, {"role": "user", "content": "diff"}]
    result = await classify_risk_n(messages, llm, n_samples=5)
    assert result.risk_profile == "Low"
    assert result.confidence == 1.0
    assert result.any_high_vector is False
    assert len(result.samples) == 5


async def test_n_sample_majority_medium():
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content=_MEDIUM),
        LLMResponse(content=_MEDIUM),
        LLMResponse(content=_MEDIUM),
        LLMResponse(content=_LOW),
        LLMResponse(content=_LOW),
    ]
    messages = [{"role": "system", "content": "prompt"}, {"role": "user", "content": "diff"}]
    result = await classify_risk_n(messages, llm, n_samples=5)
    assert result.risk_profile == "Medium"
    assert result.confidence == pytest.approx(0.6)
    assert result.profile_counts == {"Medium": 3, "Low": 2}


async def test_n_sample_conservative_upgrade_on_high_vector():
    """If any sample returns high on any vector, profile is at least High."""
    llm = AsyncMock()
    llm.chat.side_effect = [
        LLMResponse(content=_LOW),
        LLMResponse(content=_LOW),
        LLMResponse(content=_LOW),
        LLMResponse(content=_LOW),
        LLMResponse(content=_HIGH),  # one sample says high
    ]
    messages = [{"role": "system", "content": "prompt"}, {"role": "user", "content": "diff"}]
    result = await classify_risk_n(messages, llm, n_samples=5)
    assert result.risk_profile == "High"  # upgraded from Low majority
    assert result.any_high_vector is True
    assert result.confidence == pytest.approx(0.8)  # 4/5 said Low


async def test_n_sample_all_fail_raises():
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content="not json")
    messages = [{"role": "system", "content": "prompt"}, {"role": "user", "content": "diff"}]
    with pytest.raises(RuntimeError, match="All .* samples failed"):
        await classify_risk_n(messages, llm, n_samples=3)


async def test_n_sample_partial_failure_still_aggregates():
    """Some samples fail but enough succeed to produce a result."""
    call_count = 0
    async def side_effect(messages):
        nonlocal call_count
        call_count += 1
        if call_count <= 3:
            return LLMResponse(content="not json")
        return LLMResponse(content=_LOW)
    llm = AsyncMock()
    llm.chat.side_effect = side_effect
    messages = [{"role": "system", "content": "prompt"}, {"role": "user", "content": "diff"}]
    # 5 samples: first 3 fail (after 3 retries each = 9 calls), last 2 succeed
    # Actually, asyncio.gather runs them concurrently, so the side_effect
    # ordering depends on scheduling. Let's use a deterministic approach.
    llm.chat.side_effect = [
        # Sample 1: fails all 3 retries
        LLMResponse(content="bad"), LLMResponse(content="bad"), LLMResponse(content="bad"),
        # Sample 2: succeeds on first try
        LLMResponse(content=_LOW),
        # Sample 3: succeeds on first try
        LLMResponse(content=_LOW),
    ]
    result = await classify_risk_n(messages, llm, n_samples=3)
    assert result.risk_profile == "Low"
    assert len(result.samples) == 2


async def test_classify_risk_with_n_samples():
    """classify_risk() with n_samples > 1 returns aggregated result."""
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content=_LOW)
    profile, data = await classify_risk("diff", [], llm, "system prompt", n_samples=3)
    assert profile == "Low"
    assert data["_confidence"] == 1.0
    assert len(data["_samples"]) == 3


async def test_classify_risk_backward_compat_single_sample():
    """classify_risk() with n_samples=1 (default) returns plain dict."""
    llm = AsyncMock()
    llm.chat.return_value = LLMResponse(content=_LOW)
    profile, data = await classify_risk("diff", [], llm, "system prompt")
    assert profile == "Low"
    assert "data_surface" in data
    assert "_samples" not in data  # single-shot doesn't wrap


# --- compute_risk_score ---

from harness_validator.classifier import compute_risk_score


def test_risk_score_all_none():
    assert compute_risk_score({"data_surface": "none", "integration_depth": "none", "vulnerability_surface": "none"}) == 0


def test_risk_score_one_low():
    assert compute_risk_score({"data_surface": "low", "integration_depth": "none", "vulnerability_surface": "none"}) == 17


def test_risk_score_one_high():
    assert compute_risk_score({"data_surface": "high", "integration_depth": "none", "vulnerability_surface": "none"}) == 33


def test_risk_score_all_high():
    assert compute_risk_score({"data_surface": "high", "integration_depth": "high", "vulnerability_surface": "high"}) == 99


def test_risk_score_mixed():
    assert compute_risk_score({"data_surface": "high", "integration_depth": "low", "vulnerability_surface": "none"}) == 50
