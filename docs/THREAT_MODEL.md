# Threat Model

This document analyzes the security threats against Consequence-IR as an intermediate representation and deterministic pre/post-execution gate. Security-critical decisions in Consequence-IR never depend on LLM inference.

## Trust Boundaries

```text
  [Untrusted / Semi-Trusted Producers]
     MCP Tool Servers, OpenAPI Specs, Terraform Plans, LLM Planners
                        │  (DECLARED / INFERRED only)
                        ▼
  [Trusted Deterministic Semantic Kernel]
     cir-parser -> cir-ir -> cir-graph -> cir-analyzer -> cir-policy
                        │
                        ▼
  [Execution & External Providers]  ──►  [Observation / Evidence]
                                                │
                                                ▼
                                     cir-verifier -> cir-receipt
```

## Threat Matrix

| Threat | Attack / Failure Vector | Consequence-IR Control | Enforcement / Test |
|---|---|---|---|
| **Prompt injection** | Untrusted input coerces an agent into proposing destructive or exfiltration chains (`read` + `export` + `email`) | Composition engine detects `DataFlowEscalation`, `TrustBoundaryCrossing`, `BudgetExceeded`, and enforces deterministic `PolicySet` | `cir-analyzer`, `cir-policy`, `conformance_e2e.rs` |
| **Tool poisoning** | Malicious tool server modifies descriptions or metadata to disguise mutations as benign reads | `readOnlyHint` / `destructiveHint` tagged `DECLARED`; contradictions with effects emit `PROVENANCE_CONFLICT` (`CRITICAL`) and elevate reversibility | `cir-analyzer`, `composition_tests.rs` |
| **Malicious tool metadata** | Omitted or spoofed MCP annotations attempt to bypass approval gates | Omitted MCP annotations default to worst-case (`readOnly=false`, `destructive=true`, `openWorld=true`) per MCP spec | `cir-adapters/src/mcp.rs` |
| **False effect declaration** | Action declares `reversibility: R0` while performing `DELETE` or `MONEY_TRANSFER` | Effective reversibility is computed as `max(declared, effect.default_min_reversibility())`; downgrade attempts rejected | `cir-analyzer`, `08-06-hint-poisoning-delete.yaml` |
| **Stale authority** | Execution attempted using an approval whose resource or policy version has changed | `StateFreshness` compares `authorized_*_version` vs. `current_*_version`; mismatch forces `REVALIDATION_REQUIRED` | `cir-analyzer`, `cir-policy`, `08-07-stale-version-toctou.yaml` |
| **TOCTOU** | Resource or policy mutates between plan validation and execution | Freshness binding checked at both analysis and policy gates; `ConsequenceReceipt` records before/after versions | `cir-analyzer`, `cir-verifier`, `ConsequenceIR.tla` |
| **Replay** | Network timeout triggers blind retry of non-idempotent transfer or email | Timeout maps to `INDETERMINATE` (never `FAILED`); `UnsafeRetry`/`UnknownRetry` triggers `IndeterminateRetryHazard` and `reconcile_first` guidance | `cir-verifier`, `failure_injection_suite` |
| **Duplicate execution** | Concurrent or repeated invocation without deduplication key | `IdempotencySpec` models `key_spec`, `deduplication_window`, and `replay_policy`; `reconcile_outcome` resolves indeterminacy | `cir-ir`, `cir-verifier` |
| **Partial execution** | Multi-step plan commits early steps while later steps fail or time out | `OutcomeState::Partial` sets `reconciliation_required = true` and `verified = false` | `cir-verifier`, `failure_injection_suite` |
| **Agent impersonation** | Unaccountable delegation or missing principal binding | `Authority` binds `principal`, optional `delegate`/`delegator`, `scopes`, and `revoked`; receipts record exact principal and agent | `cir-ir`, `cir-receipt` |
| **Delegation abuse** | Expiring delegation used to create long-lived delayed or persistent obligations | `check_temporal_interactions` emits `TEMPORAL_INTERACTION` warning when `expiry` overlaps `delayed`/`persistent`/`periodic` effects | `cir-analyzer`, `08-08-expiring-auth-delayed-invoice.yaml` |
| **Cross-agent / privilege escalation** | Plan mutates authority (`AUTHORITY_CHANGE`) and immediately exercises privileged effects in the same plan | `check_authority_composition` emits `AUTHORITY_CONFLICT` (`CRITICAL`) and marks `privilege_escalation` exposure | `cir-analyzer`, `08-04-grant-role-and-read-secret.yaml` |
| **Policy drift** | Plan evaluated against an outdated policy revision | `PolicySet.version` checked against `freshness.authorized_policy_version`; mismatch returns `REVALIDATION_REQUIRED` | `cir-policy`, `failure_injection_suite` |
| **State drift** | Target resource modified externally prior to execution | `authorized_resource_version != current_resource_version` triggers `STATE_DRIFT` | `cir-analyzer`, `examples/stale-authority-drift.yaml` |
| **Telemetry forgery / PII leak** | Spoofed observation or sensitive payload leaking into operational logs | `cir-observer` excludes business fields (`intent`) from `OtelSpanRecord`; `cir-receipt` hashes canonical payload via SHA-256 (`verify_receipts_json`) | `cir-observer`, `cir-receipt`, `security.yml` |
| **Adapter compromise** | Compromised MCP/OpenAPI/Terraform adapter attempts to mark outputs `VERIFIED` | Adapters only construct `DECLARED` or `INFERRED` IR; `VERIFIED` requires independent post-execution evidence in `cir-verifier` | `cir-adapters`, `ADR-0002` |
| **Semantic mismatch** | YAML anchors/aliases, tabs, negative amounts, or dependency cycles corrupt plan interpretation | Strict parser rejects tabs, anchors, negative magnitudes, missing currencies, and dependency cycles deterministically | `cir-parser`, `conformance_e2e.rs` |
