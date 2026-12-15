# Consequence-IR Specification 0001: Overview

- **Spec Version:** `0.1.0-draft`
- **Status:** Draft

## 1. Purpose

Consequence-IR is an open semantic intermediate representation for describing:

1. What an individual action can directly effect and transitively cause.
2. How consequences compose, conflict, and escalate across multi-action plans.
3. What authority, budgets, freshness invariants, and reversibility bounds are required before execution.
4. What observations and evidence verify the resulting state after execution.

Consequence-IR separates **intent**, **action**, **direct effect**, **consequence**, **observation**, **outcome**, and **verification** into distinct semantic layers:

```text
Intent
  │
  ▼
Action ──► Direct Effect(s) ──► Consequence Graph (transitive & composed)
                                      │
                                      ├──► Policy / Budget / Freshness Gate
                                      ▼
                                  Execution ──► Observation ──► Outcome
                                                    │              │
                                                    └──────┬───────┘
                                                           ▼
                                               Verification & Receipt
```

## 2. Design Invariants

1. **Deterministic Core:** Given identical canonical IR inputs, policy constraints, and state snapshots, analysis and graph derivation MUST produce identical outputs across runs and platforms.
2. **Provenance Preservation:** Every semantic assertion carries one of four ordered provenance levels (`DECLARED`, `INFERRED`, `OBSERVED`, `VERIFIED`). Higher provenance MUST NOT be synthesized silently from lower provenance.
3. **Hint Is Not Guarantee:** External descriptors (MCP `ToolAnnotations`, OpenAPI HTTP methods) enter as `DECLARED` or `INFERRED` metadata. A tool cannot attenuate its security posture or expand its authority by declaring benign hints.
4. **Indeterminacy Is First-Class:** Network timeouts and lost responses MUST NOT be coerced into `FAILED`; they map to `INDETERMINATE` and require idempotency/reconciliation semantics.
5. **Multi-Dimensional Impact:** Blast radius and reversibility are structured vectors and graduated tiers (`R0`–`R6`), never collapsed into a single arbitrary scalar score.

## 3. Versioning Axes

Implementations MUST track four independent version identifiers:

| Axis | Meaning |
|---|---|
| `spec_version` | Semantic rules and normative behavior (`0.1.0-draft`) |
| `schema_version` | Wire/YAML/JSON structural schema (`0.1`) |
| `implementation_version` | Compiler/analyzer binary version |
| `adapter_version` | Boundary translator version (e.g., MCP, OpenAPI) |

## 4. Specification Documents

- `0001-overview.md`: Scope, invariants, and versioning.
- `0002-core-model.md`: Core primitives, provenance, authority, reversibility, idempotency, state freshness, outcomes, and receipts.
- `0003-effect-model.md`: Canonical direct-effect taxonomy and extensibility rules.
- `0004-composition.md`: Consequence Graph structure, multi-action composition rules, conflict/escalation detection, and budget accounting.
