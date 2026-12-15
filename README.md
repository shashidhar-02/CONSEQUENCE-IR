# Consequence-IR

[![CI](https://github.com/shashidhar-02/CONSEQUENCE-IR/actions/workflows/ci.yml/badge.svg)](https://github.com/shashidhar-02/CONSEQUENCE-IR/actions/workflows/ci.yml)
[![Security](https://github.com/shashidhar-02/CONSEQUENCE-IR/actions/workflows/security.yml/badge.svg)](https://github.com/shashidhar-02/CONSEQUENCE-IR/actions/workflows/security.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Spec: v0.1.0-draft](https://img.shields.io/badge/Spec-v0.1.0--draft-informational.svg)](spec/0001-overview.md)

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
Intent ──► Action ──► Consequence-IR ──► Consequence Graph ──► Composition & Policy
                                                                       │
Receipt ◄── Verification ◄── Outcome ◄── Observation ◄── Execution ◄───┘
```

---

## Core Design Guarantees

Consequence-IR is built as a **pure, offline, deterministic semantic kernel** with zero external crate dependencies (`external_dependencies = 0`) and `unsafe_code = "forbid"`:

- **No LLM / Network / SaaS in the Trusted Kernel:** `cir validate`, `cir analyze`, `cir graph`, `cir policy`, `cir verify`, and `cir receipt` run offline with deterministic, content-addressed SHA-256 outputs.
- **Provenance Monotonicity (`DECLARED < INFERRED < OBSERVED < VERIFIED`):** Untrusted tool hints (MCP `ToolAnnotations`, OpenAPI HTTP methods) cannot suppress statically inferred hazards (`PROVENANCE_CONFLICT`).
- **Composition Over Single-Action Checks:** Detects multi-step exfiltration chains (`read` + `export` + `external_email`), financial/obligation amplification (`increase_credit_limit` + `approve_order` + `release_inventory`), resource races, authority escalation, and cumulative budget breaches.
- **Indeterminacy & Verification Separation:** Network timeouts map to `INDETERMINATE` (never coerced to `FAILED`), and `executed = true` (`SUCCEEDED`) never implies `verified = true` without postconditions, version transitions, and independent evidence.
- **Multi-Dimensional Impact:** Exposes 10 independent blast-radius dimensions and graduated reversibility tiers (`R0`–`R6`) instead of collapsing risk to a single scalar number.

---

## How Consequence-IR Fits the Ecosystem

Consequence-IR integrates with existing standards and infrastructure rather than replacing them:

| System | Primary Concern | Relationship to Consequence-IR |
|---|---|---|
| **MCP** | Tool interoperability | `cir-adapters` maps `ToolAnnotations` as `DECLARED` hints (`hint != guarantee`) |
| **OpenAPI** | HTTP API contract | `cir-adapters` infers provisional `INFERRED` operation effects |
| **OPA / Cedar** | Policy evaluation | Evaluates deterministic rules over Consequence-IR graphs & budgets (`cir-policy`) |
| **IAM / OCap** | Authorization | Bound into `Principal`, `Authority`, scope, delegation, and freshness checks |
| **OpenTelemetry** | Distributed telemetry | `cir-observer` correlates `gen_ai.*` & `cir.*` spans without leaking business/PII data |
| **Kubernetes / Terraform** | Desired resource state | `cir-adapters` ingests `terraform show -json` plans read-only (`INFERRED`) |
| **Effect Systems** | Program effects | Inspires typed effect separation across cross-system operational boundaries |
| **Consequence-IR** | **Consequential action semantics & composition** | **Canonical IR, graph, composition engine, verification states, and receipts** |

---

## Quick Start

### 1. Build, Lint, and Test Offline

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
```

### 2. Run the 60-Second Deterministic Demo

Runs customer support refund analysis, composed data-exfiltration detection, post-execution observation verification, and tamper-evident receipt issuance without any LLM or network access:

```bash
cargo run -p cir-cli -- demo
```

### 3. CLI Workflows

```bash
# Validate schema, DAG acyclicity, and canonical SHA-256 hash
cir validate examples/customer-refund.yaml

# Analyze composed hazards, blast radius, reversibility, and budget ledger
cir analyze examples/data-exfiltration-chain.yaml

# Export typed Consequence Graph (Graphviz DOT or canonical JSON)
cir graph examples/data-exfiltration-chain.yaml --format dot

# Evaluate an external declarative PolicySet
cir policy examples/customer-refund.yaml --policy benchmarks/enterprise/policy-strict.yaml

# Verify runtime observations (separates execution from postcondition/evidence proof)
cir verify examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml

# Issue and verify a portable SHA-256 Consequence Receipt
cir receipt examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml --policy-version 1 > receipt.json
cir verify-receipt receipt.json

# Emit OpenTelemetry-aligned operational spans (excluding PII/intent payloads)
cir observe examples/customer-refund.yaml --observation benchmarks/enterprise/refund-observation.yaml

# Adapt external MCP, OpenAPI, or Terraform plan descriptors into provisional IR
cir adapt --from mcp benchmarks/enterprise/mcp-tools.json
cir adapt --from openapi benchmarks/enterprise/openapi-billing.json
cir adapt --from terraform benchmarks/enterprise/terraform-plan.json

# Validate and analyze all 80 synthetic enterprise scenarios
cir catalog-check spec/action-catalog
```

---

## Workspace Architecture

| Crate | Responsibility |
|---|---|
| [cir-ir](crates/cir-ir/) | Canonical semantic IR, provenance, reversibility (`R0`–`R6`), effect taxonomy, runbooks, lifecycle states, canonical JSON, FIPS 180-4 SHA-256 |
| [cir-parser](crates/cir-parser/) | Deterministic YAML 1.2 subset & RFC 8259 JSON parser, schema validator, and cycle detector |
| [cir-graph](crates/cir-graph/) | Typed `ConsequenceGraph`, canonical node/edge ordering, BFS impact traversal, DOT & JSON export |
| [cir-analyzer](crates/cir-analyzer/) | Composition engine, conflict/escalation detection, TOCTOU freshness checks, blast radius, budget ledger |
| [cir-policy](crates/cir-policy/) | Decoupled declarative `PolicySet` evaluator (`ALLOW`, `REQUIRE_APPROVAL`, `REVALIDATION_REQUIRED`, `DENY`) |
| [cir-verifier](crates/cir-verifier/) | Post-execution verification levels, `INDETERMINATE` timeout reconciliation, prediction-vs-actual deltas |
| [cir-receipt](crates/cir-receipt/) | Portable `ConsequenceReceipt` builder and cryptographic SHA-256 integrity verifier |
| [cir-observer](crates/cir-observer/) | OpenTelemetry `gen_ai.*` / `cir.*` telemetry emitter separating operational spans from business payloads |
| [cir-adapters](crates/cir-adapters/) | Provenance-quarantined boundary translators for MCP, OpenAPI, and Terraform plan JSON |
| [cir-cli](crates/cir-cli/) | Unified offline `cir` binary and end-to-end conformance test suite |

---

## Documentation, Formalism, and Governance

- **Specifications:** [Overview](spec/0001-overview.md) · [Core Model](spec/0002-core-model.md) · [Effect Model](spec/0003-effect-model.md) · [Composition](spec/0004-composition.md) · [JSON Schema v0.1](spec/schema/consequence-ir-v0.1.schema.json)
- **Formal Verification:** [TLA+ State-Machine Invariants](formal/ConsequenceIR.tla)
- **Architecture & Threat Model:** [ADRs](docs/adr/) · [Threat Model](docs/THREAT_MODEL.md) · [RFC Template](docs/rfc/0000-template.md)
- **Research & Scenarios:** [Standards Survey](research/standards.md) · [Design Gap](research/design-gap.md) · [80-Scenario Action Catalog](spec/action-catalog/README.md) · [Enterprise Benchmarks](benchmarks/enterprise/README.md)
- **Community & Security:** [Contributing](CONTRIBUTING.md) · [Governance](GOVERNANCE.md) · [Security Policy](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Support](SUPPORT.md) · [Changelog](CHANGELOG.md)
