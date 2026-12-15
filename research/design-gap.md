# Design Gap Analysis

Inspection of current standards and tooling reveals seven concrete semantic gaps when software systems (deterministic automation or AI agents) execute consequential actions across enterprise boundaries.

## Gap 1: Hint-Only Tool Metadata Without Provenance Separation
- **Observed state:** MCP exposes four boolean hints (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`); OpenAPI exposes HTTP methods (`GET`, `POST`, `DELETE`). Both are advisory and frequently inaccurate in practice.
- **Concrete failure:** Downstream gateways either ignore metadata entirely or treat unverified declarations as security facts, allowing malicious or buggy tool metadata to understate risk (e.g., `destructiveHint: false` on a `DELETE` or state-wiping endpoint).
- **Required semantic:** Explicit provenance tiers (`DECLARED`, `INFERRED`, `OBSERVED`, `VERIFIED`) attached to every semantic assertion, forbidding silent elevation from lower to higher tiers.

## Gap 2: Single-Action Evaluation Blindness (Composition Escalation)
- **Observed state:** IAM, OPA/Cedar call-site checks, and MCP approval prompts evaluate actions one tool call at a time.
- **Concrete failure:** Individual actions pass policy independently while their composition violates security or financial invariants:
  - `read_customer` (read-only, safe) + `export_customer` (internal file/dataset) + `send_external_email` (communication) = cross-boundary PII exfiltration.
  - `increase_credit_limit` + `approve_order` + `release_inventory` = unbounded financial exposure bypassing single-step thresholds.
  - `scale_infrastructure` + `run_db_migration` + `change_dns` = correlated availability and irreversibility escalation.
- **Required semantic:** A typed Consequence Graph and deterministic Composition Engine that derives transitive effects, data-flow escalation, resource/budget/authority conflicts, and aggregate reversibility across ordered or concurrent action plans.

## Gap 3: Conflation of Rollback, Reversal, and Compensation
- **Observed state:** Systems treat `destructive` as a binary boolean or assume any failed workflow can "roll back."
- **Concrete failure:** Database transactions can roll back (`R2`), whereas issuing a bank transfer, publishing to an external webhook, or deleting an unbacked key is externally irreversible (`R6`) or requires financial/legal compensation (`R3`).
- **Required semantic:** A graduated reversibility model (`R0`–`R6`) that distinguishes `rollback`, `reversal`, `compensation`, and `reconciliation`, and computes plan-level reversibility escalation.

## Gap 4: Binary Success/Failure Assumption on Network Indeterminacy
- **Observed state:** Many callers and agent runtimes treat an HTTP timeout or connection reset as `FAILED` and automatically retry or abort.
- **Concrete failure:** If the downstream provider committed the mutation before the response was lost, retrying causes duplicate charges or duplicate mutations (`Stripe` idempotency problem).
- **Required semantic:** Explicit outcome states (`NOT_ATTEMPTED`, `PENDING`, `EXECUTING`, `SUCCEEDED`, `FAILED`, `PARTIAL`, `INDETERMINATE`, `EFFECT_CONFIRMED`, `EFFECT_REJECTED`), structured idempotency contracts (`safe_retry`, `unsafe_retry`, `conditional_retry`, `unknown_retry`), and mandatory reconciliation requirements for `INDETERMINATE` states.

## Gap 5: State and Policy Drift (TOCTOU)
- **Observed state:** Authorization tokens and approval decisions are often evaluated at plan time without binding to target resource versions or policy versions.
- **Concrete failure:** Between approval and execution, resource state or policy rules change (TOCTOU), causing stale authorization to execute against a mutated resource.
- **Required semantic:** Explicit freshness metadata (`resource_version`, `policy_version`, `etag`, `lease`, `freshness_window`) yielding deterministic `REVALIDATION_REQUIRED` states when versions diverge.

## Gap 6: Scalar Risk Scores Instead of Multi-Dimensional Blast Radius & Budgets
- **Observed state:** Many guardrails collapse risk into a single label (`low`/`medium`/`high`) or arbitrary score (`0..100`).
- **Concrete failure:** A scalar score hides whether a change risks losing money, leaking PII across a trust boundary, or taking down a multi-region service.
- **Required semantic:** Independent blast-radius dimensions (`resources`, `users`, `regions`, `services`, `data_volume`, `financial_exposure`, `availability_impact`, `security_exposure`, `external_parties`, `irreversibility`) paired with quantitative consequence budgets (`money`, `messages`, `records_modified`, `destructive_actions`, `data_egress_mb`, `high_risk_operations`).

## Gap 7: Execution Response Mistaken for State Verification
- **Observed state:** Callers equate HTTP `200 OK` or tool return output with successful, invariant-preserving state transition.
- **Concrete failure:** Silent partial failures, asynchronous eventual consistency, or spoofed tool responses go undetected, leaving no auditable proof of what actually changed.
- **Required semantic:** Separation of `Observation` and `Outcome` from `Verification`, recorded in a content-addressed, portable `Receipt` capturing `predicted_effects`, `execution_evidence`, `observed_effects`, `verification_result`, and `prediction_delta`.
