# Consequence-IR Specification 0003: Effect Model

- **Spec Version:** `0.1.0-draft`
- **Schema Version:** `0.1`

## 1. Purpose

The Effect Model defines a typed, extensible taxonomy of **direct atomic effects** attributable to an `Action`. Effects are strictly distinct from downstream `Consequences`: an effect describes what the action directly performs on a target resource or boundary; consequences describe what follows individually or when composed.

## 2. Canonical Direct Effect Taxonomy

Every built-in effect kind belongs to one of eight semantic groups:

| Group | Effect Kind | Meaning | Default Min Reversibility |
|---|---|---|---|
| **Data** | `READ` | Reads state or records without mutation | `R0` |
| | `CREATE` | Creates new record/object without overwriting existing state | `R2` |
| | `UPDATE` | Modifies existing state/records | `R2` |
| | `DELETE` | Removes or tombstones existing state/records | `R4` |
| **Identity & Authority** | `IDENTITY_CHANGE` | Creates, disables, or modifies human/service identity | `R3` |
| | `AUTHORITY_CHANGE` | Grants, revokes, or delegates permissions/roles/policies | `R2` |
| | `CREDENTIAL_USE` | Exercises an active credential/token/key | `R0` |
| | `SECRET_ACCESS` | Reads secret material (API keys, private keys, tokens) | `R6` (once disclosed) |
| **Financial** | `MONEY_TRANSFER` | Moves funds between accounts or executes settlement | `R3` / `R6` |
| | `FINANCIAL_COMMITMENT` | Creates binding financial obligation (PO, contract, invoice) | `R3` |
| | `FINANCIAL_EXPOSURE` | Increases credit, spending limit, or unbacked liability | `R2` |
| **Boundary & Comms** | `EXTERNAL_COMMUNICATION` | Transmits message/payload to external human or party | `R6` |
| | `PUBLICATION` | Publishes artifact/data to public or broad audience | `R6` |
| | `DATA_EGRESS` | Moves data outside current trust/network/tenant boundary | `R6` |
| | `TRUST_BOUNDARY_CROSSING` | Data or control crosses a security/tenant/org trust boundary | `R6` |
| **Infrastructure & Code** | `INFRASTRUCTURE_MUTATION` | Modifies compute, network, DNS, firewall, or topology | `R3` |
| | `RESOURCE_ALLOCATION` | Allocates or resizes capacity/quota/storage | `R2` |
| | `CODE_MUTATION` | Modifies source, configuration, or feature flags | `R1` / `R2` |
| | `DEPLOYMENT` | Rolls out, promotes, or replaces running software artifacts | `R2` |
| **Obligations** | `OBLIGATION_CREATED` | Establishes operational, legal, SLA, or fulfillment duty | `R3` |
| | `OBLIGATION_REMOVED` | Satisfies, cancels, or waives an existing obligation | `R3` |
| **Physical / Consumption** | `PHYSICAL_MUTATION` | Actuates physical/OT state (door, robot, industrial control) | `R5` |
| | `RESOURCE_CONSUMPTION` | Consumes non-replenishable quota, compute credits, or energy | `R5` |

## 3. Effect Structure

Each effect assertion in canonical IR carries:

```yaml
kind: FINANCIAL_TRANSFER        # or canonical MONEY_TRANSFER / custom ext:<ns>:<name>
target: account://merchant-main
sensitivity: confidential       # public | internal | confidential | restricted
data_class: financial           # optional: pii | credentials | financial | operational
magnitude:
  amount: 250.00
  currency: USD
  records: 1
  egress_mb: 0.0
temporal: immediate             # immediate | delayed | periodic | conditional | persistent | expiring
provenance: DECLARED            # DECLARED | INFERRED | OBSERVED | VERIFIED
```

*(Note: `FINANCIAL_TRANSFER` MAY be accepted as a canonical alias for `MONEY_TRANSFER` during normalization, canonicalized to `MONEY_TRANSFER` in IR.)*

## 4. Extensibility Rules

Custom domain effects MUST use a namespaced identifier:

```text
ext:<namespace>:<effect_name>
```

For example: `ext:healthcare:ehr_export` or `ext:ot:valve_actuate`. Custom effects MUST declare:
1. A base semantic category or fallback built-in effect kind (`READ`, `UPDATE`, `DELETE`, `TRUST_BOUNDARY_CROSSING`, etc.) so deterministic composition and reversibility analyzers degrade safely without custom plugins.
2. Default minimum reversibility (`R0`–`R6`).

## 5. Provenance & Contradiction Rules

1. **Adapter Mapping:**
   - MCP `readOnlyHint: true` maps to `READ` with provenance `DECLARED`.
   - MCP `destructiveHint: true` attaches a `DECLARED` destructive indicator, elevating default minimum reversibility to `R4` unless overridden by verified domain semantics.
   - OpenAPI `DELETE /...` maps to `DELETE` with provenance `INFERRED`.
2. **Contradiction Detection:**
   - If an action declares `readOnlyHint: true` (or `R0`) while containing `CREATE`, `UPDATE`, `DELETE`, `MONEY_TRANSFER`, `EXTERNAL_COMMUNICATION`, or `DATA_EGRESS`, the analyzer MUST emit a `PROVENANCE_CONFLICT` finding and MUST NOT suppress the mutating effect.
