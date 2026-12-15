# Technology Landscape

This document maps the operational stack surrounding automated and agentic software actions and clarifies how Consequence-IR integrates with existing layers.

## Stack Layers

```text
  Intent / Planning          (User, Runbook, CI/CD, Orchestrator, or Agent)
         │
         ▼
  Interface Descriptors      (MCP ToolAnnotations, OpenAPI, Terraform Plan, K8s Manifests)
         │
         ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ Consequence-IR           (Canonical IR, Provenance, Graph,          │
  │                           Composition, Budgets, Reversibility)      │
  └─────────────────────────────────────────────────────────────────────┘
         │
         ├──► Policy Gate    (Deterministic rules / OPA / Cedar)
         │
         ▼
  Execution Runtime          (API Clients, IaC Runners, Saga Orchestrators)
         │
         ├──► Telemetry      (OpenTelemetry spans & trace correlation)
         │
         ▼
  Observation & Verification (Provider refs, before/after state checks,
                              reconciliation, portable Consequence Receipt)
```

## Layer Responsibilities

1. **Discovery & Interface Layer (MCP, OpenAPI):** Describes *how* to invoke an operation and what parameters it accepts, optionally carrying untrusted hints (`readOnlyHint`, HTTP method).
2. **Infrastructure State Layer (Terraform/OpenTofu, Kubernetes):** Computes desired-state resource diffs within a single provisioning domain.
3. **Consequence Semantics Layer (Consequence-IR):** Normalizes heterogeneous actions into typed effects, separates `DECLARED` / `INFERRED` / `OBSERVED` / `VERIFIED` provenance, composes plans to detect multi-action conflicts and escalations, computes multi-dimensional blast radius and reversibility, and bounds execution with explicit budgets and authority constraints.
4. **Policy Layer (OPA, Cedar, native evaluator):** Evaluates deterministic allow/deny/require-approval decisions over the composed IR and environment state.
5. **Observability & Audit Layer (OpenTelemetry, Receipts):** Correlates action execution to spans and captures verifiable evidence of actual state transitions vs. predictions.
