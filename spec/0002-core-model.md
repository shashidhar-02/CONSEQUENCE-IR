# Consequence-IR Specification 0002: Core Semantic Model

- **Spec Version:** `0.1.0-draft`
- **Schema Version:** `0.1`

## 1. Core Semantic Primitives

The V0.1 kernel defines the following minimal primitive set:

| Primitive | Semantic Role |
|---|---|
| `Principal` | Accountable human, service identity, or organization root |
| `Authority` | Scoped capability binding (`principal`, `delegate`, `delegator`, `action`, `resource`, `constraints`, `expiry`, `revocation`, `approval`) |
| `Resource` | Addressable target object or boundary-bearing asset (e.g., `db://orders`, `customer://cust_42`, `ext://smtp`) |
| `State` | Versioned snapshot or condition of a resource (`resource_version`, `etag`, `policy_version`) |
| `Action` | Bounded operation proposed against one or more targets with preconditions, direct effects, idempotency, and reversibility |
| `Effect` | Direct atomic mutation or interaction caused by executing an action (defined in `0003-effect-model.md`) |
| `Consequence` | Downstream state change, obligation, exposure, or boundary crossing derived from effects or action compositions |
| `Precondition` | Required state or freshness condition prior to execution |
| `Postcondition` | Expected state assertion after execution |
| `Invariant` | Property that MUST hold across pre- and post-execution states |
| `Budget` | Quantitative cap across consequence dimensions (`money`, `messages`, `records_modified`, `destructive_actions`, `data_egress_mb`, `high_risk_operations`) |
| `Constraint` | Deterministic boundary rule (e.g., forbidden trust-boundary crossing, max reversibility tier) |
| `Policy` | External or deterministic evaluation ruleset applied to the analyzed IR |
| `Plan` | Ordered or partially ordered set of actions analyzed together as a unit |
| `Observation` | Raw runtime output, provider reference, or OpenTelemetry-linked event recorded during/after execution |
| `Outcome` | Execution state classification (distinct from verification) |
| `Evidence` | Supporting artifact (before/after state, provider confirmation, log digest) |
| `Receipt` | Content-addressed portable audit record binding authority, predicted effects, observations, and verification |

## 2. Semantic Separations

Consequence-IR prohibits collapsing these seven concepts:

1. **Intent:** Why an actor wants a change (`"Refund customer and notify them"`).
2. **Action:** Concrete operation (`create_refund(order_id, amount)`).
3. **Effect:** Direct atomic operation (`FINANCIAL_TRANSFER`, `DATA_UPDATE`).
4. **Consequence:** Derived downstream result (merchant balance decreases, cash exposure shifts, accounting entry required, customer notified).
5. **Observation:** Provider/runtime report (`"provider_ref: txn_18321"`).
6. **Outcome:** Execution lifecycle state (`SUCCEEDED`, `INDETERMINATE`, etc.).
7. **Verification:** Proof that before/after state and evidence satisfy postconditions and invariants.

An action MAY be `executed = true` (`Outcome::SUCCEEDED`) and `verified = false` until evidence confirms postconditions.

## 3. Provenance Model

Every effect, reversibility claim, blast-radius estimate, or state assertion MUST carry a provenance tag:

| Level | Rank | Meaning | Allowed Sources |
|---|---|---|---|
| `DECLARED` | 1 | Asserted by tool author, manifest, or MCP annotation | YAML action spec, MCP `ToolAnnotations` |
| `INFERRED` | 2 | Derived deterministically by static analyzer or adapter | Composition engine, OpenAPI HTTP verb heuristic, Terraform diff |
| `OBSERVED` | 3 | Reported by runtime execution or telemetry | Provider HTTP response, OTel span event, DB row count |
| `VERIFIED` | 4 | Cross-checked against independent state/evidence and invariants | Post-execution verifier comparing before/after state & provider ledger |

**Monotonicity Rule:** An implementation MUST NEVER silently promote `DECLARED` or `INFERRED` to `OBSERVED` or `VERIFIED`. When `DECLARED` contradicts `INFERRED` (e.g., `DECLARED destructive=false` alongside `DELETE` effect), the analyzer MUST retain both and emit a `PROVENANCE_CONFLICT` diagnostic.

## 4. Reversibility Tiers

Every action and composed plan carries a reversibility tier from `R0` to `R6`:

| Tier | Classification | Definition | Recovery Mechanism |
|---|---|---|---|
| `R0` | Observational | No state mutation | None required |
| `R1` | Trivially reversible | Instant toggle/revert with negligible cost | Direct revert (e.g., feature flag) |
| `R2` | Reversible | State can be cleanly restored to prior snapshot | Rollback (e.g., DB transaction, config revert) |
| `R3` | Compensatable | Cannot un-execute, but equivalent corrective action exists | Compensation (e.g., credit memo / refund) |
| `R4` | Difficult / costly to reverse | High latency, downtime, or manual cleanup required | Coordinated recovery / reconciliation |
| `R5` | Practically irreversible | Data/state loss or structural mutation not practically restorable | Rebuild from backup / disaster recovery |
| `R6` | Externally irreversible | External trust boundary crossed or external party notified | None (disclosure/shipment/external transfer cannot be unsent) |

Implementations MUST distinguish **rollback** (`R1`–`R2`), **reversal**, **compensation** (`R3`), and **reconciliation** (resolving state discrepancy).

## 5. Idempotency and Unknown Outcomes

### Idempotency Semantics
Each action declares an idempotency contract:
- `mode`: `safe_retry` | `unsafe_retry` | `conditional_retry` | `unknown_retry`
- `key_spec`: Optional idempotency-key field or derivation rule
- `deduplication_window`: Duration for which provider deduplicates keys
- `operation_identity`: Deterministic canonical operation key
- `replay_policy`: `return_cached` | `reject_duplicate` | `reconcile_first` | `forbidden`

### Outcome States
```text
NOT_ATTEMPTED
PENDING
EXECUTING
SUCCEEDED
FAILED
PARTIAL
INDETERMINATE
EFFECT_CONFIRMED
EFFECT_REJECTED
```
- A transport timeout or dropped connection MUST map to `INDETERMINATE`, NEVER `FAILED`.
- Any action transitioning to `INDETERMINATE` with `mode != safe_retry` MUST require reconciliation (`EFFECT_CONFIRMED` or `EFFECT_REJECTED`) before retry or compensation.

## 6. State Freshness and Authority

- **Exact-Action Binding:** `Authority` binds `(principal, delegate, action_id, resource_pattern, constraints, expiry)`. Coarse scopes (e.g., `"billing:admin"`) MUST NOT implicitly grant unbounded financial or destructive authority.
- **Freshness Binding:** Authorizations and plans capture `state_version` (`resource_version`, `etag`, `sequence`, `lease`, `freshness_window`) and `policy_version`. If `current_version != authorized_version` or `now > expiry`, evaluation MUST return `REVALIDATION_REQUIRED`.

## 7. Multi-Dimensional Blast Radius

Blast radius MUST be exposed as distinct dimensions rather than a single integer:
- `resources` (count and class of affected targets)
- `users` (estimated affected accounts/identities)
- `regions` (affected deployment/geo regions)
- `services` (affected logical services)
- `data_volume` (records / bytes touched or egressed)
- `financial_exposure` (amount + currency)
- `availability_impact` (`none` | `degraded` | `partial_outage` | `full_outage`)
- `security_exposure` (`none` | `credential_scope` | `privilege_elevation` | `boundary_crossing`)
- `external_parties` (count/class of external recipients or vendors)
- `irreversibility` (`R0`–`R6`)

## 8. Consequence Receipt

A portable `Receipt` binds:
- `action_id`, `plan_id`, `action_hash` (SHA-256 over canonical IR)
- `principal`, `agent` (optional delegate), `authority`
- `state_version`, `policy_version`
- `predicted_effects` (with provenance)
- `execution_evidence`, `observed_effects`
- `outcome`, `verification_result` (`verified: bool`, invariant checks, `prediction_delta`)
- `provider_reference`, `otel_trace_id`, `otel_span_id`
- `timestamp`, `cryptographic_digest`
