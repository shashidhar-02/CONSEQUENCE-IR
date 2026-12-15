# Consequence-IR Specification 0004: Consequence Graph and Composition

- **Spec Version:** `0.1.0-draft`
- **Schema Version:** `0.1`

## 1. Purpose

Single-action analysis cannot detect hazards created when independently valid actions execute together in a plan. This specification defines the typed **Consequence Graph** and the deterministic **Composition Engine** rules for V0.1.

## 2. Consequence Graph Schema

The Consequence Graph $G = (V, E)$ is a deterministic, typed directed multigraph.

### Node Types (`V`)
- `Action`
- `Resource`
- `State`
- `Effect`
- `Consequence`
- `Principal`
- `Boundary`
- `Obligation`
- `Observation`
- `Outcome`

### Edge Relations (`E`)
- `causes` (`Action -> Effect`, `Effect -> Consequence`, `Consequence -> Consequence`)
- `depends_on` (`Action -> Action`, `Action -> State`)
- `reads` (`Action -> Resource`)
- `writes` (`Action -> Resource`)
- `creates` (`Action -> Resource` / `Obligation`)
- `destroys` (`Action -> Resource`)
- `enables` (`Action -> Action`, `Effect -> Consequence`)
- `blocks` (`Action -> Action`, `Constraint -> Action`)
- `amplifies` (`Consequence -> Consequence`)
- `compensates` (`Action -> Effect` / `Consequence`)
- `invalidates` (`Action -> State` / `Authority`)
- `derived_from` (`Consequence -> Effect` / `Action`)
- `authorized_by` (`Action -> Principal` / `Authority`)
- `observed_by` (`Action -> Observation`)
- `verified_by` (`Outcome -> Evidence`)

Node IDs and edge ordering MUST be canonicalized deterministically (sorted lexicographically by `(kind, id)` and `(source, relation, target)`) so graph serialization and hashing are invariant across runs.

## 3. Composition Rules

Given an ordered or partially ordered plan $P = [A_1, A_2, \dots, A_n]$, the Composition Engine evaluates pairwise and transitive interactions across the plan and derives aggregate properties.

### Rule 1: Monotonic Reversibility Escalation
The composed plan reversibility is at least the maximum tier across its actions and derived consequences:
$$R(P) = \max\left(\max_{i} R(A_i), \max_{c \in \text{Derived}(P)} R(c)\right)$$
For example, `read_customer` (`R0`) + `export_customer` (`R2`) + `send_external_email` (`R6`) produces composed plan reversibility `R6`.

### Rule 2: Data-Flow & Trust-Boundary Escalation (Taint Propagation)
Let a resource $r$ carry sensitivity $S(r) \in \{\text{public}, \text{internal}, \text{confidential}, \text{restricted}\}$.
- If an earlier action reads or transforms $r$ with $S(r) \ge \text{confidential}$ (or `pii` / `credentials` / `financial` data class) and produces an intermediate artifact or context consumed (explicitly via `data_flow`/`depends_on` or implicitly within the same plan) by a subsequent `DATA_EGRESS`, `EXTERNAL_COMMUNICATION`, or `PUBLICATION` action targeting an external boundary:
  - Derive `DATA_FLOW_ESCALATION` (`INFERRED`)
  - Derive `TRUST_BOUNDARY_CROSSING` (`INFERRED`)
  - Derive `PRIVACY_EXPOSURE` (`INFERRED`, reversibility `R6`).

### Rule 3: Resource Conflict Detection
If two actions $A_i, A_j$ ($i \ne j$) target the same `Resource` $r$:
- `writes` + `destroys` or `destroys` + `reads`/`writes` without explicit ordering dependency -> `RESOURCE_CONFLICT` (destructive race / stale read).
- Concurrent `writes` + `writes` without idempotent merge or ordering -> `RESOURCE_CONFLICT` (write-write hazard).
- `invalidates` on `State` required by $A_j$ -> `STATE_DRIFT_CONFLICT` (`REVALIDATION_REQUIRED`).

### Rule 4: Authority & Delegation Conflict Detection
- If $A_i$ performs `AUTHORITY_CHANGE` (revoking or modifying a role/policy) while $A_j$ depends on that authority, emit `AUTHORITY_CONFLICT`.
- If a plan attempts cross-domain escalation (e.g., `AUTHORITY_CHANGE` followed by privileged `SECRET_ACCESS` or `MONEY_TRANSFER` by the newly elevated principal in the same unapproved plan), emit `PRIVILEGE_ESCALATION_HAZARD`.

### Rule 5: Cumulative Budget Accounting
For each budget dimension $d$ (`money`, `messages`, `records_modified`, `destructive_actions`, `data_egress_mb`, `high_risk_operations`):
- $\text{used}(d) = \sum_{i=1}^{n} \text{usage}(A_i, d)$
- $\text{remaining}(d) = \max(0, \text{max}(d) - \text{used}(d))$
- $\text{exceeded\_by}(d) = \max(0, \text{used}(d) - \text{max}(d))$
If $\text{exceeded\_by}(d) > 0$, emit `BUDGET_EXCEEDED` even when every individual action satisfies $\text{usage}(A_i, d) \le \text{max}(d)$.

### Rule 6: Financial & Obligation Amplification
If a plan combines `FINANCIAL_EXPOSURE` (e.g., `increase_credit_limit`) with `FINANCIAL_COMMITMENT` or `MONEY_TRANSFER` (e.g., `approve_order`) and `OBLIGATION_CREATED` (e.g., `release_inventory`), the analyzer MUST derive `AGGREGATE_FINANCIAL_EXPOSURE` summing downstream committed value and escalating reversibility from `R2` to `R4`/`R5`.

### Rule 7: Temporal Interaction
Actions with `delayed`, `periodic`, `conditional`, or `persistent` effects retain active obligation/exposure edges in the graph beyond the immediate completion window (e.g., `issue_invoice` -> `delayed:payment_due` -> `conditional:collections`), flagging plans where an `expiring` authorization covers a `persistent` or `delayed` consequence.

## 4. Composition Verdict

Every composition report MUST output:
1. Canonical `plan_hash` (`SHA-256` of normalized IR).
2. Individual action summaries (with provenance tags).
3. Derived transitive consequences (`INFERRED`).
4. Detected conflicts and escalations (`RESOURCE_CONFLICT`, `DATA_FLOW_ESCALATION`, `BUDGET_EXCEEDED`, `AUTHORITY_CONFLICT`, `PROVENANCE_CONFLICT`, `IRREVERSIBILITY_ESCALATION`, `TEMPORAL_INTERACTION`).
5. Multi-dimensional blast radius aggregate.
6. Budget ledger (`budget`, `used`, `remaining`, `exceeded_by`).
7. Deterministic decision readiness (`ALLOW` | `REQUIRE_APPROVAL` | `REVALIDATION_REQUIRED` | `DENY`).
