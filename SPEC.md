# SPEC: Risk and Complexity Score with Confidence (Agent Reviewer)

Status: Draft v0.2
Owner: Terry McCarthy
Source: Slack #platform-team thread, Mike Henriques' reply (2026-12-20) on a scored, agent-reviewed SDLC.
Research: [AI SDLC Code Review Solutions](https://docs.google.com/document/d/1XH_PdhWgFueYzZGP7fDHCqtuS8h4PqOX-b3Zq2eCLcw) — industry practices and assessment of the GitLab proposal.

## 1. Problem

Every change needs a human approval in GitLab, regardless of how small or safe it is. Agents raise change volume faster than people can review it, so approvals are the bottleneck. As Terry put it in the thread, the stated goal should be to move more changes toward needing fewer human approvals.

Mike's model, which most teams running a full AI SDLC use:

1. Each change gets a **complexity and risk score** with a **confidence**.
2. If confidence is over a threshold **X**, no human approval is needed and deployment is automated.
3. The approver is a **separate agent reviewer account** in GitLab. It is independent of the agent that wrote the change. All existing GitLab checks stay in place.
4. The reviewer agent has context on impact, security compliance and test plans.

### Industry context

The research doc surveys Meta (RADAR), PyTorch (GreenLight), OpenAI, Intercom, Imprint, Uber (uReview), Cloudflare, Atlassian (HULA/Rovo), DoorDash (DashBench), Ramp, Vercel and GitHub. The common pattern across all of them is a **layered, risk-gated funnel**: deterministic checks first, then risk scoring, then narrow auto-approve lanes widened as revert and incident data holds. No published implementation relies on an LLM confidence score alone — hard exclusions, static policy and historical trust gates always sit ahead of the model (Meta RADAR; CXO.dev; port.io). This principle governs the design below.

## 2. Current state (this repo)

The repo is a deterministic release gate (`DeterministicValidatorAgent`):

- It outputs `ALLOW`, `BLOCK` or `ESCALATE` and a categorical risk profile (`Low`, `Medium`, `High`, `Severe`).
- The profile comes from one LLM call scoring 3 vectors (data surface, integration depth, vulnerability surface), summed in `classifier.map_to_risk_profile`.
- Linter and coverage are stub MCP servers.
- It takes only raw diff text and has no GitLab integration.

Gaps against Mike's model:

| Needed | Today |
|---|---|
| Numeric risk and complexity score | Categorical band only. No complexity measure. |
| Confidence | None. One sample, so no uncertainty signal. |
| Configurable threshold X | Hardcoded `("High", "Severe")` in `agent.py`. `AllowedRiskProfiles` is loaded but ignored. |
| Real checks | Stubs. |
| Context (MR, ticket, test plan) | Diff only. |
| Reviewer identity in GitLab | None. |

## 3. Scope

### Decisions made

| Topic | Decision |
|---|---|
| First deliverable | Proof of concept in this repo: **shadow mode** scoring of historical MRs. No GitLab approvals are posted. |
| First target repos | IaC repos (see Confluence "Proposal: Standard IaC Repo and Pipeline Pattern for AI-Assisted Delivery"). |
| Score shape | Two scores, **risk** (0-100) and **complexity** (0-100), plus **confidence** (0-1). |
| Confidence method | **Self-consistency**: N independent LLM runs, with confidence as agreement (see section 4.3 for limitations). |
| Always human-reviewed | Changes touching hard exclusions: prohibited paths, stateful resource destruction, IAM/network boundary changes (see section 4.4). Additionally, any path involved in a revert within the lookback window is ejected from auto-approve. |
| Samples per MR | N = 5 (confidence takes values 0.2 to 1.0). |
| False-approve target | At most 1% on historical replay before moving from shadow to advisory. |
| Replay size | About 100 merged MRs from one IaC repo for the PoC. |
| Scoring format | Defined in this repo. No external prototype to align with. |
| Reviewer identity (later phase) | Dedicated GitLab **service account** with a project access token, as an eligible approver. |
| Deployment | Out of scope. Existing pipelines deploy after merge. Feature flags and rollback are a later phase. |
| LLM provider | **Undecided**, see open question O1. The PoC defaults to local Ollama so no code leaves the network. |

### Non-goals (this spec)

- Posting approvals or merging in GitLab.
- Feature-flag enforcement or auto-rollback (`background.md` describes these; they come later).
- Replacing GitLab pipeline checks. The score is additional to them.

## 4. Design

### 4.1 Output contract

`validate_diff` returns the existing fields plus:

```json
{
  "verdict": "ALLOW | BLOCK | ESCALATE",
  "scores": {
    "risk": 0-100,
    "complexity": 0-100,
    "confidence": 0.0-1.0
  },
  "risk_profile": "Low | Medium | High | Severe",
  "samples": [{"data_surface": "...", "integration_depth": "...",
               "vulnerability_surface": "...", "rationale": "..."}],
  "decision": {"rule": "auto_approve | escalate_risk | escalate_confidence | hard_exclusion | ...",
               "thresholds": {"max_risk": 0, "max_complexity": 0, "min_confidence": 0.0}},
  "checks": ["..."],
  "audit": {"policy_commit_hash": "...", "head_sha": "...", "model": "...",
            "n_samples": 0, "prompt_hash": "..."}
}
```

`risk_profile` stays as a derived band so existing consumers keep working. `verdict` for a would-be approval stays `ALLOW`. In shadow mode it is interpreted as "would auto-approve".

### 4.2 Complexity score (deterministic, no LLM)

Computed from the diff (and, where available, the Terraform plan JSON — see section 4.8) and policy weights, so it is auditable and repeatable:

- Lines changed, files changed, hunks, and distinct top-level directories.
- Whether dependency manifests, lockfiles, CI config or Terraform backends and providers are touched.
- IaC-specific terms: count of resources added, changed or destroyed. Prefer plan JSON (`resource_changes[]`) when available; fall back to parsing HCL in the diff.
- Weights and caps live in `release_policy.yaml`. The score is clamped to 0-100.

### 4.3 Risk score (LLM, N samples)

- Run the classifier N times (default 5, configurable) with the same prompt at a non-zero temperature.
- Each run returns per-vector levels `none | low | high`. For IaC, add vectors for privilege change, blast radius and destructive or state-affecting operations. The vector set is chosen per repo profile in the policy.
- Risk = weighted mean of per-vector levels across samples, scaled 0-100.
- **Confidence** = fraction of samples that agree with the modal band. With N=5 this is 0.2 to 1.0.
- **Conservative aggregation:** if any sample returns `high` on any vector, the verdict cannot be `ALLOW`, whatever the mean says. Disagreement can only move a change towards human review.

**Limitation — correlated blind spots.** Self-consistency (N runs of the same model) detects stochastic variation but not systematic model failures. Workday Engineering found that even across distinct model families, models recognised genuine uncertainty only 25% of the time, answering confidently regardless (ref 18 in the research doc). Therefore:

- Confidence is **necessary but not sufficient** for auto-approval. The deterministic gates in section 4.4 (hard exclusions, static policy, historical trust) are the actual safety net. The LLM score can only narrow the auto-approve lane, never widen it past the deterministic gates.
- Future work may add cross-model disagreement (a second model family as a dissent check) once a single-model baseline is calibrated.

### 4.4 Decision rule

The rule is a layered funnel. Each layer is independent: earlier layers cannot be overridden by a later score.

**Layer 1 — Hard exclusions (deterministic, no LLM, immediate BLOCK/ESCALATE):**

1. **Prohibited paths** touched: auth, billing, IAM, secrets, prod network (policy-defined).
2. **Stateful resource destruction:** diff or plan contains `destroy`, `# forces replacement`, `lifecycle` block removal, or deletes a resource with `prevent_destroy`. IaC-specific; parsed deterministically from the plan JSON or diff.
3. **IAM and network boundary changes:** any modification to IAM roles/policies, security groups, firewall rules, CIDR ranges, or service account bindings. Detected by resource type in the plan JSON, or by path pattern in the diff.
4. **Approval-rule or pipeline-config changes:** modifications to `.gitlab-ci.yml`, `CODEOWNERS`, or approval-rule configuration files.

**Layer 2 — Deterministic checks:**

5. Required checks fail (static analysis, `terraform validate`, `tflint`, policy scanner): `BLOCK`.
6. Scoring failed, diff too large for context, or LLM errors: `ESCALATE` (fail closed).

**Layer 3 — Score and confidence gate:**

7. `risk <= max_risk` and `complexity <= max_complexity` and `confidence >= X` and no sample `high`: `ALLOW`.
8. Otherwise: `ESCALATE`, with `decision.rule` stating which condition failed.

**Layer 4 — Historical trust gate:**

9. Even if Layer 3 would `ALLOW`, any file path that was involved in a revert within the lookback window (default 30 days, configurable) forces `ESCALATE`. Reverted paths are **ejected from auto-approve** until the window expires.

`max_risk`, `max_complexity`, `X`, `N` and the lookback window are policy values. The policy hash is recorded per decision.

### 4.5 Required deterministic checks for IaC

Coverage does not fit Terraform. Replace `RequireTestCoverage` with a per-profile set of required checks: `terraform validate`, `tflint`, a policy scanner (for example checkov or conftest over `tfplan.json`), a clean `plan`, and no resource destruction unless allowed. The exact tools are open question O3.

### 4.6 Context inputs

Beyond the diff, the scorer receives: MR title and description, linked Jira key and summary, changed file paths, target environment, and (where available) the Terraform plan JSON. All of these are **untrusted input**, handled as in section 6.

### 4.7 Reviewer identity (phase 4, out of PoC scope, recorded here to constrain the design)

- A GitLab service account (created via `POST /groups/:id/service_accounts`; does not consume a paid seat) with a scoped `api` project access token, added as an eligible approver through approval rules.
- It must not be the MR author. Agents that open MRs as the engineer satisfy this.
- A score applies to one `head_sha` only.
- The token can approve. It cannot merge, push or edit approval rules.
- A CI job or webhook calls the validator, posts the scores as an MR note, and approves on `ALLOW`.

**GitLab Duo caveat:** GitLab's native Duo reviewer approval does not count toward required approvals (ref 16 in the research doc). Only a custom service account calling the approval API satisfies a generic MR approval rule. This is an explicit, documented policy decision, not a workaround.

### 4.8 Terraform plan JSON as input

Where the IaC pipeline produces a speculative plan artifact (`terraform plan -out=tfplan.binary` → `terraform show -json > tfplan.json`), the scorer should consume it directly. This provides:

- Exact `resource_changes[]` with action types (`create`, `update`, `delete`, `replace`), enabling deterministic detection of stateful destruction and IAM/network changes by resource type.
- `configuration.provider_config` for detecting backend and provider changes.
- A locked plan artifact so apply matches review verbatim.

When plan JSON is not available (for example in repos that have not adopted the standard pipeline pattern), the scorer falls back to parsing the diff.

## 5. Evaluation (what makes X defensible)

Replay the scorer over the last N merged MRs in the target IaC repos and join against outcomes.

Outcome labels ("bad" change):
- Reverted by a later MR.
- Followed by a fix or hotfix MR touching the same files within 7 days.
- Post-merge pipeline or apply failure.
- Reviewer requested changes on a substantive (non-style) comment.

Metrics:
- **Coverage:** share of MRs that would auto-approve.
- **False-approve rate:** share of would-auto-approve MRs labelled bad. Proposed target: at most 1%, to be agreed (O5).
- **Calibration:** observed bad rate by confidence bucket.
- **Stability:** score variance across repeated runs on the same MR.
- **Threshold sweep:** a curve of coverage against false-approve rate, used to choose X, `max_risk` and `max_complexity`.

A tool in this repo (`replay` CLI) pulls MRs from GitLab, runs the agent in shadow mode and writes a CSV or JSON report.

**Statistical note:** a 1% false-approve rate cannot be shown with high confidence from 100 MRs. The replay report must state the confidence interval (e.g. Wilson). Phase 4 needs a larger sample.

## 6. Security and safety requirements

- The diff, MR text and plan JSON are attacker-controllable, so prompt injection is possible. Mitigations: schema-validated output, the conservative aggregation in 4.3, deterministic checks that the LLM cannot override, and hard exclusions that run before and independently of the LLM.
- Fail closed: any scoring error, timeout, oversized diff or schema failure results in `ESCALATE`.
- Every decision records the model, prompt hash, samples, policy hash and `head_sha`.
- Prompts, rules files and model versions are inside change-management scope (SOC 2 guidance for AI agents; SEC Chief Accountant December 2026 statement). They must be versioned in Git, tested against fixed evaluation sets and continuously monitored.
- The reviewer token (phase 4) has least privilege and is stored in the existing secrets repo, not in this repo.
- Remove default secrets (`validator-secret`, `dev-jwt-secret-change-in-prod`, Dolt `root`) from defaults. Require them to be set.

## 7. GitLab project hardening prerequisites (phase 3-4)

Before the reviewer bot posts approvals or auto-approves, the target GitLab project must have all of the following enabled. These address concrete bypass vectors documented in the Qonto approval-bypass research (ref 13 in the research doc):

| Setting | Rationale |
|---|---|
| **Signed commits required** | Prevents committer email spoofing, which can bypass author-based approval rules. |
| **Prevent approval by author** | The MR author (the coding agent's identity) cannot approve their own MR. |
| **Prevent approvals by users who add commits** | A user (or bot) that pushes a commit to an existing MR cannot then approve it. Closes the "push to someone else's MR and approve" bypass. |
| **Remove all approvals when commits are added** | Every push re-triggers scoring. A score applies to exactly one `head_sha`. |
| **Prevent editing approval rules in MRs** | MR authors cannot weaken approval requirements per-MR. |
| **Approval-rule and pipeline-config changes are a hard exclusion** | Changes to `.gitlab-ci.yml`, `CODEOWNERS` or approval-rule files always escalate to a human (section 4.4, item 4). |

These are **prerequisites**, not recommendations. Phase 3 (advisory bot) can proceed with these enabled. Phase 4 (auto-approve) must not proceed without them.

## 8. Phases

| Phase | Content | Exit criteria |
|---|---|---|
| 0. Fix known gaps | **Done.** Honour `AllowedRiskProfiles`. Close the `.txt` docs-only bypass (`requirements.txt`). Handle renames, binary diffs and mode changes in path checks. Fix `---` line counting (hunk-aware). Make severity matching case-insensitive. Persist the final verdict to a new Dolt `verdict_log` table. Live-tested against real GitLab MRs. | 130 tests passing. Verdicts persisted to Dolt. |
| 0.5. Instrument baseline | Measure current review latency (time to first review, median/P90 MR cycle time), MR size and files touched, deployment rework rate, reverts and escaped incidents in the target IaC repos. This is the "before" picture. | A baseline report exists with at least 4 weeks of data. |
| 1. Scoring | **Done.** Hard exclusions (IAM/network/stateful resource types, CI config files, dangerous HCL patterns). N=5 self-consistency classifier with conservative aggregation and confidence gate. Numeric risk (0-100) and complexity (0-100) scores. Full SPEC output contract (scores, samples, decision with rule and thresholds). Policy-driven thresholds (ClassifierSamples, MinConfidence). OpenAI-compatible LLM provider for llama.cpp/LM Studio. Remaining: historical trust gate, plan JSON input. | 183 tests passing. Output validates against schema. Live-tested against `devops/gcp-projects` MRs. |
| 2. Shadow replay | `replay` CLI over historical MRs, outcome labelling, report with calibration, threshold sweep and confidence interval. | A report exists, and a proposed X with measured false-approve rate and CI. |
| 3. Advisory bot | Service account posts scores as MR notes. Humans still approve. GitLab hardening prerequisites (section 7) verified. Weekly calibration loop begins. | Agreement between bot and human on a sample of live MRs. Precision and recall measured independently of developer acceptance. |
| 3.5. Auditor sign-off | Confirm SOC 2 control wording and evidence trail with security, compliance and audit. Document the auto-approve lane as a pre-authorised Standard Change. | Written sign-off from compliance lead and auditor. |
| 4. Narrow auto-approve | Bot approves for an allow-listed change class only (e.g. grouped non-major dependency patches, non-destructive IaC in non-prod). Weekly calibration loop: review agent decisions, eject reverted paths, convert escapes into deterministic rules. | Decision recorded separately, after phase 3 data. Revert and incident rate bounded. |

Phase 0 note: the MCPJungle response shape for `validate_diff` was not verified against a running stack. `_extract_verdict` searches the payload recursively, so it tolerates a few shapes, but `make stack-up` plus the integration test should confirm a `verdict_log` row appears.

## 9. Ongoing calibration (phase 4+)

Once auto-approve is live, run a **weekly calibration loop** (Meta runs RADAR calibration on a similar cadence):

1. Review all agent approvals, blocks and any reverts from the past week.
2. Any reverted path is **automatically ejected** from the auto-approve lane for the lookback window (section 4.4, layer 4).
3. Whenever a defect escapes (a "bad" change that was auto-approved), **add a deterministic test or policy rule upstream** rather than shutting down the lane or relying solely on prompt tweaks. This converts model failures into hard gates over time.
4. Re-run the threshold sweep monthly to check calibration drift.

The goal is a ratchet: the deterministic layer grows monotonically as the system learns from escapes. The LLM lane can only narrow or stay the same, never widen past the deterministic gates.

## 10. Acceptance criteria (PoC = phases 0-2)

- Given a diff, the validator returns risk, complexity and confidence, and the decision cites the rule that fired.
- Changing a threshold in the policy changes the verdict without code changes.
- A diff touching a hard exclusion (prohibited path, stateful destroy, IAM/network change, approval-rule change) is never `ALLOW`, with no LLM call made.
- Any LLM failure or oversized diff produces `ESCALATE` with a reason.
- If any of the N samples returns `high`, the verdict is not `ALLOW`.
- A replay over at least 100 historical IaC MRs produces coverage, false-approve and calibration figures with confidence intervals.
- No GitLab write operations exist in the PoC code path.

## 11. Open questions

| # | Question | Needed by |
|---|---|---|
| O1 | Which LLM provider is approved for T&W source code (local Ollama, Gemini, or Claude through an approved endpoint)? | Phase 1 |
| O2 | ~~Always-human scope~~ **Resolved (v0.1):** prohibited paths only. **Updated (v0.2):** expanded to hard exclusions covering stateful destroy, IAM/network changes and approval-rule changes, per industry practice. Production Terraform that does not hit a hard exclusion can still auto-approve on score. | Resolved |
| O3 | Which IaC checks are already in the standard pipeline pattern (validate, tflint, checkov, plan)? Can the scorer consume their artefacts, including the plan JSON? | Phase 1 |
| O4 | What are the real prohibited paths and hard-exclusion resource types for the IaC repos? The current list (`/src/auth` etc.) is a placeholder. For IaC this should include provider blocks, backend config, IAM resource types and stateful resources. | Phase 1 |
| O5 | ~~Acceptable false-approve rate~~ **Resolved:** at most 1% (to be confirmed with Mike and the platform team before phase 3). | Resolved |
| O6 | Which IaC repo is used for the ~100-MR replay? Is the GitLab API rate limit enough? A 1% target cannot be shown statistically with 100 MRs, so the report states the confidence interval and phase 3/4 need more data. | Phase 2 |
| O7 | Who owns the policy file and approves changes to X? Who is the compliance lead who signs off on phase 3.5? | Phase 3 |
| O8 | ~~Existing prototype~~ **Resolved:** none. The output contract is defined here. | Resolved |
| O9 | Should the first narrow auto-approve lane (phase 4) be grouped dependency patches (strongest industry precedent, per Renovate/Dependabot data) or non-destructive IaC in non-prod? | Phase 4 |
| O10 | Does the team want cross-model disagreement (a second model family as a dissent check) for higher-confidence scoring, or is single-model self-consistency sufficient for the PoC? | Phase 1 |
