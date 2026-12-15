# ADR-0001: Core Architecture and Deterministic Semantic Kernel

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Consequence-IR sits between intent/tool descriptors (MCP, OpenAPI, Terraform, Kubernetes, runbooks) and policy/execution/verification runtimes. Enterprise environments require pre-execution analysis of action compositions, explicit tracking of unprovenanced hints vs. verified state, deterministic policy evaluation, and portable audit receipts.

To serve as an infrastructure-grade intermediate representation independent of any specific LLM, SaaS platform, or execution engine, the core architecture must run completely offline with predictable memory, latency, and serialization behavior.

## Decision

Adopt a **modular monolith** architecture built around a **pure, deterministic semantic kernel** with thin boundary adapters:

1. **Pure Semantic Kernel (`ir`, `schema`, `parser`, `graph`, `algebra`, `analyzer`, `receipt`):**
   - Zero network access, zero model inference, zero database dependency, zero background daemons.
   - Canonical normalization and content-addressed hashing (`SHA-256` over canonical JSON/IR encoding) so identical semantic inputs yield byte-identical hashes and reports across machines.
   - Explicit versioning separated across four independent axes: `spec_version`, `schema_version`, `implementation_version`, and `adapter_version`.
2. **Policy Decoupling (`policy`):**
   - The semantic kernel computes the Consequence Graph, transitive effects, conflicts, blast-radius dimensions, reversibility bounds, and budget consumption.
   - Policy evaluation is a separate deterministic pass consuming the analyzed IR and environment constraints (enabling external engines such as OPA/Rego or AWS Cedar alongside a minimal built-in evaluator).
3. **Provenance-Preserving Boundary Adapters (`adapters/`):**
   - External formats (MCP `ToolAnnotations`, OpenAPI 3.x, Terraform/OpenTofu plan JSON, Kubernetes manifests) translate into provisional IR nodes tagged `DECLARED` or `INFERRED`.
   - Adapters must never emit `OBSERVED` or `VERIFIED` assertions.
4. **Minimal Dependency Footprint:**
   - Core kernel relies on standard library primitives and minimal, auditable parsing/serialization libraries. No ORM, message broker, container orchestrator, or async runtime is permitted in the kernel.

## Alternatives

1. **Microservice / Sidecar Control Plane:**
   - Separate services for parsing, graph analysis, policy evaluation, and receipt storage communicating over gRPC/HTTP.
2. **LLM-Assisted Semantic Analyzer:**
   - Using language models to infer action consequences, risk labels, and composition hazards at evaluation time.
3. **Embedding Directly Inside an Existing Policy Engine (Rego/Cedar library):**
   - Writing consequence composition logic purely as Rego rules or Cedar policies without a canonical IR.

## Why Rejected

1. **Microservice architecture** violates V0.x resource efficiency and prevents offline CLI verification (`cir validate`, `cir analyze`, `cir graph`), introducing operational complexity before distribution is justified.
2. **LLM-assisted analysis** destroys determinism, reproducibility, and security guarantees—prompt injection or model variance could alter consequence classification and bypass controls.
3. **Pure policy-engine embedding** couples the semantic representation to one policy syntax and fails to provide a portable intermediate representation, provenance model, or post-execution verification receipt format usable across heterogeneous runtimes.

## Operational Implications

- Every core command (`validate`, `analyze`, `graph`) runs in-process, offline, with bounded memory and deterministic stdout/exit codes.
- Future distributed deployments (remote verifier, shared graph store) can transport canonical serialized IR over standard interfaces without rewriting core semantics.
- Breaking changes to canonical IR semantics require an explicit RFC and major `spec_version` bump.

## Security Implications

- Untrusted tool metadata remains quarantined at `DECLARED` or `INFERRED` provenance and cannot elevate authority or suppress statically inferred hazards.
- Authority checking binds to exact action, resource scope, delegation chain, and state/policy version freshness to detect TOCTOU drift.
- Eliminating network/LLM calls from the semantic kernel removes external data exfiltration and supply-chain inference latency from the trusted computing base.

## Migration Implications

- Early V0.1 implementation begins with the minimal vertical slice (`YAML -> parser -> canonical IR -> graph -> composition -> deterministic report`) and expands strictly through additive schema fields and boundary adapters until V1.0 specification freeze.
