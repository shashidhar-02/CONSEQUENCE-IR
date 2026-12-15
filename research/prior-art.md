# Prior Art

This document surveys existing technical lineages relevant to Consequence-IR and records what each solves well and where each stops.

## 1. Programming Language Effect Systems and Algebraic Effects

- **Prior art:** Static effect systems (Java checked exceptions, Rust/pure functional effect tracking) and algebraic effect/handler languages such as **Koka** (row-polymorphic effect types, Perceus memory/region tracking) and **Effekt** (capability-passing effect handlers).
- **What they solve:** Track *which computational effects* (`io`, `state`, `exn`, `div`) a function may perform at compile time, separate effect invocation from handler interpretation, and eliminate ambient global state.
- **Limitation for Consequence-IR:** Effect systems operate over program control flow inside a single language runtime. They do not model external domain consequences (financial exposure, trust-boundary data egress, multi-system blast radius), provenance levels (`DECLARED` vs. `OBSERVED` vs. `VERIFIED`), partial/indeterminate distributed failures, or operational reversibility (`R0`–`R6`).

## 2. Object-Capability (OCap) Systems

- **Prior art:** Capability-based security models (E, Pony, capability-passing APIs, macaroon/UCAN attenuated tokens).
- **What they solve:** Eliminate ambient authority by requiring an unforgeable reference/token scoped to a specific resource and action, supporting explicit delegation and attenuation.
- **Limitation for Consequence-IR:** Capabilities express *what an actor is allowed to invoke*, not *what cascading consequences arise when valid capabilities are composed* (e.g., an agent with legitimate read, export, and email capabilities composing an exfiltration path), nor do they track state freshness across concurrent mutations or verify post-execution state transitions.

## 3. Distributed Transactions, Sagas, and Idempotency Patterns

- **Prior art:** Two-phase commit (2PC), the **Saga pattern** (orchestration/choreography with compensating actions), and **Stripe-style idempotency keys** with atomic locks, cached responses, and asynchronous webhook/batch reconciliation.
- **What they solve:** Maintain eventual consistency across service boundaries, distinguish lost responses (`504`/timeout) from definitive failure (`INDETERMINATE` vs. `FAILED`), prevent duplicate side effects on retry, and reconcile discrepancies asynchronously.
- **Limitation for Consequence-IR:** These are execution and recovery patterns inside specific services. They lack a unified, cross-domain pre-execution IR for analyzing whether a multi-step plan's aggregate reversibility degrades from `R2` (reversible) to `R6` (externally irreversible) or exceeds a cross-action budget before execution starts.

## 4. Infrastructure Plan & Change-Preview Systems

- **Prior art:** Terraform/OpenTofu plan graphs (`terraform show -json`), AWS CloudFormation Change Sets, Kubernetes `--dry-run=server`.
- **What they solve:** Compute resource-level diffs (`create`, `update`, `delete`, `replace`), dependency DAGs among infrastructure resources, and schema/admission validity prior to `apply`.
- **Limitation for Consequence-IR:** Scoped strictly to a single infrastructure provider/control plane. They do not unify infrastructure mutations with identity changes, financial transactions, or data-egress actions, and they do not verify observed post-execution business invariants outside the IaC state file.

## 5. Policy-as-Code and Authorization Engines

- **Prior art:** Open Policy Agent (Rego), AWS Cedar, Kyverno, Checkov.
- **What they solve:** Deterministic evaluation of static policies against structured requests, manifests, or `Principal-Action-Resource-Context` tuples.
- **Limitation for Consequence-IR:** Policy engines evaluate whatever facts the caller supplies. If an action descriptor omits transitive consequences, derived trust-boundary crossings, or aggregate budget usage across a multi-step plan, policy evaluation is blind to them. Consequence-IR provides the normalized, provenance-tagged semantic graph that policy engines evaluate.

## 6. Agent Verification, Sandboxing, and World-Model Proposals

- **Prior art:** LLM guardrails/classifiers, execution sandboxes (micro-VMs, containers), dry-run simulators, and workflow approval gates.
- **What they solve:** Sandboxes isolate OS/process execution; classifiers attempt probabilistic intent checks; approval gates pause for human sign-off.
- **Limitation for Consequence-IR:** Probabilistic LLM checks are non-deterministic and vulnerable to prompt injection; OS sandboxes do not stop legitimate API calls to external SaaS/payment/identity systems; and raw human approval prompts (`"Allow tool X?"`) lack structured consequence diffs, blast-radius dimensions, or cryptographic receipts tying authority to verified postconditions.
