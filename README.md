# Consequence-IR

Software increasingly acts on the world.

Agents call APIs.
Automation changes infrastructure.
Systems move money.
Workflows create obligations.
Machines manipulate physical state.

Existing interfaces describe capabilities, permissions, inputs, and execution.

They do not provide a common semantic representation of what actions can cause when those actions compose.

**Consequence-IR defines that semantic layer.**

```text
Action
 ↓
Consequence-IR
 ↓
composition
 ↓
policy
 ↓
verification
 ↓
execution
 ↓
observation
 ↓
receipt
```

## Overview

Consequence-IR is an open semantic intermediate representation for describing what actions can cause, how consequences compose across systems, what controls are required before execution, and what evidence establishes what actually happened.

The semantic core operates offline and deterministically without an LLM, cloud credentials, external SaaS services, or a database, and has zero external crate dependencies.

## Differentiation

| System | Primary concern |
|---|---|
| MCP | Tool interoperability |
| OpenAPI | API description |
| OPA/policy systems | Policy evaluation |
| IAM/capability systems | Authorization |
| OpenTelemetry | Observability |
| Kubernetes | Desired resource state |
| Terraform/OpenTofu | Infrastructure state |
| Effect systems | Program effects |
| World models | State/model of a domain |
| Consequence-IR | **Semantic representation of consequential actions and their composition** |

Consequence-IR integrates with these systems rather than replacing them.

## Repository Layout

- [research/](research/) — Standards survey, prior art, technology landscape, competitor overlap, enterprise scenarios, and design gap analysis.
- [docs/adr/](docs/adr/) — Architectural Decision Records (`0001`–`0003`).
- [spec/](spec/) — Core specifications (`0001`–`0004`), [JSON Schema](spec/schema/consequence-ir-v0.1.schema.json), and the 80-scenario synthetic enterprise [action-catalog/](spec/action-catalog/).
- [formal/](formal/) — TLA+ formal state-machine specification ([ConsequenceIR.tla](formal/ConsequenceIR.tla)).
- [crates/](crates/) — Modular zero-dependency Rust workspace:
  - `cir-ir` — Core semantic types, provenance (`DECLARED`..`VERIFIED`), reversibility (`R0`–`R6`), direct effect taxonomy, runbooks, lifecycle states, canonical JSON, and FIPS 180-4 SHA-256.
  - `cir-parser` — Deterministic YAML 1.2 subset & RFC 8259 JSON parser, schema validator, and cycle detector.
  - `cir-graph` — Typed Consequence Graph (`Action`, `Effect`, `Consequence`, `Resource`, `Principal`, `Boundary`, `Obligation`), BFS impact traversal, DOT & JSON export.
  - `cir-analyzer` — Composition engine (data-flow escalation, trust-boundary crossings, resource/authority conflicts, financial amplification, TOCTOU state drift, provenance contradictions, indeterminate retry hazards, multi-dimensional blast radius, and budget accounting).
  - `cir-policy` — Deterministic decoupled policy evaluator.
  - `cir-verifier` — Post-execution verification (`executed != verified`), indeterminate timeout reconciliation (`INDETERMINATE -> EFFECT_CONFIRMED | EFFECT_REJECTED`), and prediction-vs-actual deltas.
  - `cir-receipt` — Portable, tamper-evident `ConsequenceReceipt` builder and SHA-256 digest verifier.
  - `cir-observer` — OpenTelemetry `gen_ai.*` / `cir.*` span emitter excluding PII/business payloads.
  - `cir-adapters` — Provisional boundary translators for MCP `ToolAnnotations`, OpenAPI 3.x, and Terraform/OpenTofu plan JSON.
  - `cir-cli` — Unified offline `cir` CLI and conformance tests.
- [examples/](examples/) and [benchmarks/enterprise/](benchmarks/enterprise/) — End-to-end plans, policies, observations, adapter payloads, and failure-injection fixtures.
- [.github/workflows/](.github/workflows/) — CI, security/supply-chain invariant checks, and tagged release workflows.

## Quick Start (Offline CLI)

Run the full test and conformance suite:

```bash
cargo test --workspace
```

Run the V0.1 60-second deterministic offline demo:

```bash
cargo run -p cir-cli -- demo
```

Common offline workflows:

```bash
cir validate examples/customer-refund.yaml
cir analyze examples/data-exfiltration-chain.yaml
cir graph examples/data-exfiltration-chain.yaml --format dot
cir policy examples/customer-refund.yaml --policy benchmarks/enterprise/policy-strict.yaml
cir verify examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml
cir receipt examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml > receipt.json
cir verify-receipt receipt.json
cir observe examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml
cir adapt --from mcp benchmarks/enterprise/mcp-tools.json
cir adapt --from openapi benchmarks/enterprise/openapi-billing.json
cir adapt --from terraform benchmarks/enterprise/terraform-plan.json
cir catalog-check spec/action-catalog
```
