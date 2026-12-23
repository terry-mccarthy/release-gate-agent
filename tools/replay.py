#!/usr/bin/env python3
"""replay — shadow-mode batch scorer for historical MRs.

Fetches merged MRs from a GitLab project, runs each diff through the
release gate agent, and writes a JSON report with calibration data.

Usage:
    python tools/replay.py \
        --gitlab-url https://twgit.mytw.io \
        --project-id 13 \
        --token "$GITLAB_TOKEN" \
        --limit 100 \
        --validator-url http://localhost:8090 \
        --output reports/replay_gcp_projects.json

Requires either:
  - A running validator stack (--validator-url), or
  - Local-only mode (--local) which runs the agent in-process
"""
import argparse
import asyncio
import json
import math
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx


async def fetch_merged_mrs(
    gitlab_url: str,
    project_id: str,
    token: str,
    limit: int = 100,
    per_page: int = 20,
) -> list[dict]:
    """Fetch merged MRs from GitLab, most recent first."""
    mrs: list[dict] = []
    page = 1
    async with httpx.AsyncClient(timeout=30.0) as client:
        while len(mrs) < limit:
            url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests"
            params = {
                "state": "merged",
                "order_by": "updated_at",
                "sort": "desc",
                "per_page": min(per_page, limit - len(mrs)),
                "page": page,
            }
            headers = {"PRIVATE-TOKEN": token}
            resp = await client.get(url, params=params, headers=headers)
            resp.raise_for_status()
            batch = resp.json()
            if not batch:
                break
            mrs.extend(batch)
            page += 1
    return mrs[:limit]


async def fetch_mr_diff(
    gitlab_url: str,
    project_id: str,
    mr_iid: int,
    token: str,
) -> str:
    """Fetch a unified diff for a single MR."""
    async with httpx.AsyncClient(timeout=30.0) as client:
        url = f"{gitlab_url}/api/v4/projects/{project_id}/merge_requests/{mr_iid}/changes"
        headers = {"PRIVATE-TOKEN": token}
        resp = await client.get(url, headers=headers)
        resp.raise_for_status()
        data = resp.json()

    changes = data.get("changes", [])
    parts = []
    for c in changes:
        old_path = c.get("old_path", "")
        new_path = c.get("new_path", "")
        diff_text = c.get("diff", "")
        if c.get("new_file"):
            parts.append(f"diff --git a/{new_path} b/{new_path}")
            parts.append(f"new file mode 100644")
            parts.append(f"--- /dev/null")
            parts.append(f"+++ b/{new_path}")
        elif c.get("deleted_file"):
            parts.append(f"diff --git a/{old_path} b/{old_path}")
            parts.append(f"deleted file mode 100644")
            parts.append(f"--- a/{old_path}")
            parts.append(f"+++ /dev/null")
        elif c.get("renamed_file"):
            parts.append(f"diff --git a/{old_path} b/{new_path}")
            parts.append(f"rename from {old_path}")
            parts.append(f"rename to {new_path}")
            parts.append(f"--- a/{old_path}")
            parts.append(f"+++ b/{new_path}")
        else:
            parts.append(f"diff --git a/{old_path} b/{new_path}")
            parts.append(f"--- a/{old_path}")
            parts.append(f"+++ b/{new_path}")
        if diff_text:
            parts.append(diff_text.rstrip())
    return "\n".join(parts)


async def run_via_stack(
    validator_url: str,
    diff_text: str,
    client_id: str = "deterministic-validator",
    client_secret: str = "validator-secret",
) -> dict:
    """Send a diff to the running governance stack and return the verdict."""
    async with httpx.AsyncClient(timeout=300.0) as client:
        token_resp = await client.post(
            f"{validator_url}/oauth/token",
            data={
                "grant_type": "client_credentials",
                "client_id": client_id,
                "client_secret": client_secret,
            },
        )
        token_resp.raise_for_status()
        token = token_resp.json()["access_token"]

        resp = await client.post(
            f"{validator_url}/api/v0/tools/invoke",
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            json={
                "name": "validator_server__validate_diff",
                "diff_text": diff_text,
            },
        )
        resp.raise_for_status()
        data = resp.json()
        text = data["content"][0]["text"]
        return json.loads(text)


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Wilson score confidence interval for a proportion."""
    if total == 0:
        return 0.0, 1.0
    p_hat = successes / total
    denom = 1 + z**2 / total
    centre = (p_hat + z**2 / (2 * total)) / denom
    spread = z * math.sqrt((p_hat * (1 - p_hat) + z**2 / (4 * total)) / total) / denom
    return max(0.0, centre - spread), min(1.0, centre + spread)


def compute_report(results: list[dict]) -> dict:
    """Compute calibration statistics from replay results."""
    total = len(results)
    if total == 0:
        return {"total": 0}

    verdicts = {"ALLOW": 0, "BLOCK": 0, "ESCALATE": 0}
    rules = {}
    risk_scores = []
    complexity_scores = []
    confidences = []

    for r in results:
        v = r.get("verdict", {})
        verdict = v.get("verdict", "UNKNOWN")
        verdicts[verdict] = verdicts.get(verdict, 0) + 1

        rule = v.get("decision", {}).get("rule", "unknown")
        rules[rule] = rules.get(rule, 0) + 1

        scores = v.get("scores", {})
        if "risk" in scores:
            risk_scores.append(scores["risk"])
        if "complexity" in scores:
            complexity_scores.append(scores["complexity"])
        if "confidence" in scores:
            confidences.append(scores["confidence"])

    allow_count = verdicts.get("ALLOW", 0)
    allow_rate = allow_count / total if total > 0 else 0.0
    allow_ci_lo, allow_ci_hi = wilson_ci(allow_count, total)

    return {
        "total_mrs": total,
        "verdicts": verdicts,
        "decision_rules": rules,
        "allow_rate": round(allow_rate, 4),
        "allow_rate_ci_95": [round(allow_ci_lo, 4), round(allow_ci_hi, 4)],
        "risk_score": {
            "mean": round(sum(risk_scores) / len(risk_scores), 1) if risk_scores else None,
            "max": max(risk_scores) if risk_scores else None,
            "min": min(risk_scores) if risk_scores else None,
        },
        "complexity_score": {
            "mean": round(sum(complexity_scores) / len(complexity_scores), 1) if complexity_scores else None,
            "max": max(complexity_scores) if complexity_scores else None,
            "min": min(complexity_scores) if complexity_scores else None,
        },
        "confidence": {
            "mean": round(sum(confidences) / len(confidences), 2) if confidences else None,
            "min": round(min(confidences), 2) if confidences else None,
        },
    }


async def main():
    parser = argparse.ArgumentParser(description="Replay historical MRs through the release gate")
    parser.add_argument("--gitlab-url", required=True, help="GitLab instance URL")
    parser.add_argument("--project-id", required=True, help="GitLab project ID or URL-encoded path")
    parser.add_argument("--token", required=True, help="GitLab private token")
    parser.add_argument("--limit", type=int, default=100, help="Number of MRs to replay")
    parser.add_argument("--validator-url", default="http://localhost:8090", help="Governance stack URL")
    parser.add_argument("--output", default="reports/replay_report.json", help="Output report path")
    parser.add_argument("--n-samples", type=int, default=None, help="Override policy ClassifierSamples (1 for fast mode)")
    args = parser.parse_args()

    print(f"Fetching up to {args.limit} merged MRs from {args.gitlab_url} project {args.project_id}...")
    mrs = await fetch_merged_mrs(args.gitlab_url, args.project_id, args.token, args.limit)
    print(f"Fetched {len(mrs)} merged MRs")

    results = []
    for i, mr in enumerate(mrs):
        iid = mr["iid"]
        title = mr.get("title", "")
        author = mr.get("author", {}).get("username", "unknown")
        print(f"[{i+1}/{len(mrs)}] !{iid} by {author}: {title[:60]}...", end=" ", flush=True)

        start = time.monotonic()
        try:
            diff = await fetch_mr_diff(args.gitlab_url, args.project_id, iid, args.token)
            if not diff.strip():
                print("SKIP (empty diff)")
                continue

            verdict = await run_via_stack(args.validator_url, diff)
            elapsed = round(time.monotonic() - start, 1)

            result = {
                "mr_iid": iid,
                "title": title,
                "author": author,
                "web_url": mr.get("web_url", ""),
                "merged_at": mr.get("merged_at", ""),
                "verdict": verdict,
                "elapsed_s": elapsed,
            }
            results.append(result)
            v = verdict.get("verdict", "?")
            risk = verdict.get("scores", {}).get("risk", "?")
            complexity = verdict.get("scores", {}).get("complexity", "?")
            conf = verdict.get("scores", {}).get("confidence", "?")
            rule = verdict.get("decision", {}).get("rule", "?")
            print(f"{v} risk={risk} complexity={complexity} conf={conf} rule={rule} ({elapsed}s)")

        except Exception as e:
            elapsed = round(time.monotonic() - start, 1)
            print(f"ERROR: {e} ({elapsed}s)")
            results.append({
                "mr_iid": iid,
                "title": title,
                "author": author,
                "error": str(e),
                "elapsed_s": elapsed,
            })

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "gitlab_url": args.gitlab_url,
        "project_id": args.project_id,
        "total_fetched": len(mrs),
        "total_scored": len([r for r in results if "verdict" in r]),
        "total_errors": len([r for r in results if "error" in r]),
        "calibration": compute_report(results),
        "results": results,
    }

    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, indent=2))
    print(f"\nReport written to {output_path}")

    cal = report["calibration"]
    print(f"\n{'='*60}")
    print(f"CALIBRATION SUMMARY ({cal['total_mrs']} MRs)")
    print(f"{'='*60}")
    print(f"Verdicts:    {cal['verdicts']}")
    print(f"Rules:       {cal['decision_rules']}")
    print(f"Allow rate:  {cal['allow_rate']:.1%} (95% CI: {cal['allow_rate_ci_95']})")
    if cal['risk_score']['mean'] is not None:
        print(f"Risk score:  mean={cal['risk_score']['mean']}, range=[{cal['risk_score']['min']}, {cal['risk_score']['max']}]")
    if cal['complexity_score']['mean'] is not None:
        print(f"Complexity:  mean={cal['complexity_score']['mean']}, range=[{cal['complexity_score']['min']}, {cal['complexity_score']['max']}]")
    if cal['confidence']['mean'] is not None:
        print(f"Confidence:  mean={cal['confidence']['mean']}, min={cal['confidence']['min']}")


if __name__ == "__main__":
    asyncio.run(main())
