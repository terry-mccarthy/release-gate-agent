import asyncio
import json
import logging
import re
from collections import Counter
from dataclasses import dataclass, field

import jsonschema

from harness_validator.llm import LLMProvider
from harness_validator.types import RISK_CLASSIFICATION_SCHEMA

logger = logging.getLogger(__name__)

MAX_CLASSIFY_ATTEMPTS = 3
DEFAULT_N_SAMPLES = 5

_THINK_RE = re.compile(r"<think>.*?</think>", re.DOTALL)

_SCORE = {"none": 0, "low": 1, "high": 2}


@dataclass
class ClassificationResult:
    """Aggregated result of N-sample risk classification."""
    risk_profile: str
    confidence: float                       # agreement fraction (0.2 – 1.0 for N=5)
    samples: list[dict] = field(default_factory=list)
    profile_counts: dict[str, int] = field(default_factory=dict)
    any_high_vector: bool = False           # conservative: any sample returned "high"


def _clean_raw(raw: str) -> str:
    raw = _THINK_RE.sub("", raw).strip()
    if raw.startswith("```"):
        raw = raw.split("\n", 1)[-1]
        raw = raw[: raw.rfind("```")].strip() if "```" in raw else raw
    return raw


def compute_risk_score(classification: dict) -> int:
    """Map the three-vector classification to a 0-100 risk score.

    Each vector: none=0, low=17, high=33.  Sum → 0-99, capped at 100.
    This gives: all-none=0, one-low=17, two-low=34, one-high=33,
    high+low=50, two-high=66, all-high=99.
    """
    _VEC_SCORE = {"none": 0, "low": 17, "high": 33}
    total = (
        _VEC_SCORE.get(classification.get("data_surface", "none"), 0)
        + _VEC_SCORE.get(classification.get("integration_depth", "none"), 0)
        + _VEC_SCORE.get(classification.get("vulnerability_surface", "none"), 0)
    )
    return min(100, total)


def map_to_risk_profile(classification: dict) -> str:
    """Map the three-vector classification to a risk profile string."""
    total = (
        _SCORE[classification["data_surface"]]
        + _SCORE[classification["integration_depth"]]
        + _SCORE[classification["vulnerability_surface"]]
    )
    if total == 0:
        return "Low"
    elif total <= 2:
        return "Medium"
    elif total <= 3:
        return "High"
    else:
        return "Severe"


async def _single_classify(
    messages: list[dict[str, str]],
    llm: LLMProvider,
) -> dict | None:
    """Run a single classification attempt with retries. Returns parsed dict or None."""
    msgs = list(messages)
    for attempt in range(MAX_CLASSIFY_ATTEMPTS):
        response = await llm.chat(messages=msgs)
        raw = _clean_raw(response.content)
        logger.debug("classify attempt %d response:\n%s", attempt + 1, raw)
        try:
            parsed = json.loads(raw)
            jsonschema.validate(parsed, RISK_CLASSIFICATION_SCHEMA)
            return parsed
        except (json.JSONDecodeError, jsonschema.ValidationError) as e:
            logger.warning("classify attempt %d invalid: %s", attempt + 1, e)
            msgs.append({"role": "assistant", "content": raw})
            msgs.append({
                "role": "user",
                "content": f"Your previous response was invalid: {e}\nReturn raw JSON only.",
            })
    return None


async def classify_risk(
    diff_text: str,
    linter_findings: list[dict],
    llm: LLMProvider,
    system_prompt: str,
    n_samples: int = 1,
) -> tuple[str, dict]:
    """Return (risk_profile, raw_classification_dict).

    When ``n_samples == 1`` (the default for backward compatibility), behaves
    exactly as before.  When ``n_samples > 1``, runs N independent
    classifications concurrently and returns the conservative aggregate.
    """
    findings_summary = (
        json.dumps(linter_findings, indent=2) if linter_findings else "No findings."
    )
    user_message = f"""Code diff to classify:

{diff_text}

Linter findings:
{findings_summary}

Return your risk classification as raw JSON only."""

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_message},
    ]

    if n_samples <= 1:
        parsed = await _single_classify(messages, llm)
        if parsed is None:
            raise RuntimeError(
                f"Risk classification failed after {MAX_CLASSIFY_ATTEMPTS} attempts"
            )
        return map_to_risk_profile(parsed), parsed

    result = await classify_risk_n(messages, llm, n_samples)
    # Return the aggregated profile and a synthetic dict for backward compat
    aggregate_dict = {
        "data_surface": "none",
        "integration_depth": "none",
        "vulnerability_surface": "none",
        "rationale": (
            f"N={n_samples} samples, confidence={result.confidence:.2f}, "
            f"profiles={dict(result.profile_counts)}"
        ),
        "_samples": result.samples,
        "_confidence": result.confidence,
        "_any_high_vector": result.any_high_vector,
        "_profile_counts": result.profile_counts,
    }
    return result.risk_profile, aggregate_dict


async def classify_risk_n(
    messages: list[dict[str, str]],
    llm: LLMProvider,
    n_samples: int = DEFAULT_N_SAMPLES,
) -> ClassificationResult:
    """Run N independent classifications and aggregate conservatively.

    Aggregation rules (from SPEC.md):
    - Confidence = fraction of samples agreeing on the majority profile.
    - Conservative: if ANY sample returns ``high`` on any vector, the
      aggregate profile is at least ``High`` regardless of the majority.
    - The final profile is the maximum of (majority profile, conservative floor).
    """
    tasks = [_single_classify(messages, llm) for _ in range(n_samples)]
    raw_results = await asyncio.gather(*tasks)

    samples = [r for r in raw_results if r is not None]
    if not samples:
        raise RuntimeError(
            f"All {n_samples} classification samples failed after retries"
        )

    profiles = [map_to_risk_profile(s) for s in samples]
    profile_counts = dict(Counter(profiles))

    # Majority profile
    majority_profile = max(profile_counts, key=lambda p: profile_counts[p])
    confidence = profile_counts[majority_profile] / len(samples)

    # Conservative aggregation: any sample with a "high" vector
    _PROFILE_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Severe": 3}
    any_high_vector = any(
        s.get("data_surface") == "high"
        or s.get("integration_depth") == "high"
        or s.get("vulnerability_surface") == "high"
        for s in samples
    )

    final_profile = majority_profile
    if any_high_vector and _PROFILE_ORDER.get(final_profile, 0) < _PROFILE_ORDER["High"]:
        final_profile = "High"
        logger.info(
            "conservative_upgrade: majority=%s upgraded to High (sample had high vector)",
            majority_profile,
        )

    return ClassificationResult(
        risk_profile=final_profile,
        confidence=confidence,
        samples=samples,
        profile_counts=profile_counts,
        any_high_vector=any_high_vector,
    )
