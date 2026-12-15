# Standards Inspection

This document records the existing standards, specifications, and operational frameworks inspected before defining Consequence-IR. Per project engineering policy, Consequence-IR adopts existing concepts and conventions where they suffice and introduces new semantics only where a concrete gap exists.

## 1. Model Context Protocol (MCP)

### Inspected Semantics
MCP defines `ToolAnnotations` returned on tool definitions (e.g., `tools/list`), consisting of a human-readable `title` and four boolean hints:

| Annotation | Meaning when `true` | Default if omitted | Condition |
|---|---|---|---|
| `readOnlyHint` | Tool does not modify its environment | `false` | Always applicable |
| `destructiveHint` | Modifications may be destructive rather than strictly additive | `true` | Meaningful only when `readOnlyHint == false` |
| `idempotentHint` | Repeated calls with identical arguments produce no additional effect | `false` | Meaningful only when `readOnlyHint == false` |
| `openWorldHint` | Tool interacts with external/open-world entities | `true` | Always applicable |

### Relevance and Boundary
- MCP explicitly specifies these fields as **advisory hints**, not security guarantees; clients must treat annotations from untrusted servers as untrusted claims.
- MCP defaults are worst-case conservative when omitted (`readOnlyHint: false`, `destructiveHint: true`, `idempotentHint: false`, `openWorldHint: true`).
- **What MCP does not model:** provenance levels (`DECLARED` vs. `INFERRED` vs. `OBSERVED` vs. `VERIFIED`), transitive consequences, cross-tool composition, consequence budgets, temporal delays, authority scoping/delegation, indeterminate outcomes, or post-execution verification receipts.

Consequence-IR maps MCP `ToolAnnotations` as `DECLARED` provisional metadata through a boundary adapter (`hint != guarantee`).

## 2. OWASP Top 10 for Agentic Applications (2026)

### Inspected Risk Categories
OWASP's 2026 agentic application guidance identifies structural failure modes around tool execution:
- **Tool Misuse and Exploitation (ASI02):** Agents invoke legitimate tools in unsafe sequences, supply manipulated arguments (e.g., via prompt injection), chain benign tools into harmful outcomes (e.g., CRM lookup + refund/export), or enter recursive/looping calls that exhaust quotas or mutate state repeatedly.
- **Excessive Agency (ASI05):** Agents are provisioned with broader permissions, capabilities, or autonomy than required for a bounded task, expanding the blast radius of any reasoning failure or injection.

### Relevance and Boundary
OWASP recommends least agency, context-aware guardrails over tool chaining, human approval for high-impact/irreversible operations, and circuit breakers. Consequence-IR provides the deterministic intermediate representation needed to evaluate tool chains, blast radius, reversibility, and budgets *before* execution rather than relying on model self-restraint.

## 3. NIST AI Agent Standards Initiative

### Inspected Focus Areas
NIST's Center for AI Standards and Innovation (CAISI) frames agent interoperability and security around three pillars: industry-led standards alignment, community-led open protocols, and security/identity research. Relevant technical requirements include:
- Machine-readable, verifiable agent identity and delegation chains (answering who acted, under whose authority, and with what delegated scope).
- Continuous, fine-grained authorization bounded per task context rather than static, coarse OAuth-style ambient tokens.
- Mitigating cross-boundary risks when interoperable agents call third-party tools.

### Relevance and Boundary
Consequence-IR models `Principal`, `Authority`, `delegate`/`delegator` chains, exact-action binding, `state_version`/`policy_version` freshness checks, and portable `Receipt` records to support auditable interoperability without embedding a specific identity provider.

## 4. OpenAPI (3.0 / 3.1)

### Inspected Semantics
OpenAPI describes HTTP/REST interface contracts: paths, HTTP methods (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`), parameter/request/response schemas (JSON Schema), and security schemes (OAuth2 scopes, API keys, HTTP auth).

### Relevance and Boundary
- HTTP methods carry conventional semantics (`GET` is expected to be safe/read-only; `PUT`/`DELETE` are nominally idempotent in RFC 9110; `POST` is non-idempotent), **but** real-world endpoints frequently violate HTTP method conventions (e.g., `POST /search`, `GET /unsubscribe`, `POST /refunds`).
- OpenAPI does not express downstream side effects, cross-endpoint composition conflicts, reversibility classes, or financial/egress budgets.
- Consequence-IR's OpenAPI adapter maps HTTP verbs strictly as `INFERRED` provisional descriptors, never `VERIFIED`.

## 5. OpenTelemetry (OTel) and GenAI Semantic Conventions

### Inspected Semantics
OpenTelemetry defines vendor-neutral trace, span, metric, and log conventions. Under `gen_ai.*` (currently in development stability), OTel defines spans and attributes for agent execution:
- `gen_ai.operation.name` (`invoke_agent`, `plan`, `execute_tool`, `chat`)
- `gen_ai.agent.name`, `gen_ai.agent.id`, `gen_ai.agent.version`
- `gen_ai.tool.name`, `gen_ai.tool.call.id`
- `gen_ai.conversation.id`

### Relevance and Boundary
OTel records *what executed and how long it took* (operational telemetry). It does not evaluate pre-execution consequence composition, enforce budgets, separate `OBSERVED` from `VERIFIED`, or bind authority to state freshness. Consequence-IR links `action_id`, `receipt`, and `observation` to OTel `trace_id`/`span_id` without inventing a competing tracing protocol, and explicitly keeps business payloads separate from operational telemetry.

## 6. Infrastructure Desired-State Systems (Kubernetes & Terraform/OpenTofu)

### Inspected Semantics
- **Terraform / OpenTofu (`terraform show -json`):** Produces `resource_changes` with `actions` (`create`, `read`, `update`, `delete`, `["delete", "create"]` replace), `before`, `after`, and `after_unknown`.
- **Kubernetes (`--dry-run=server`, Admission Webhooks):** Validates resource schemas and enforces mutating/validating admission policies on API objects before persistence in etcd.

### Relevance and Boundary
Both systems model **infrastructure resource state transitions** inside their own control planes. However, Terraform plan JSON does not run downstream admission checks or model application-level/financial/data-egress consequences, and neither system models cross-domain composition (e.g., scaling infrastructure + running a destructive DB migration + changing DNS simultaneously). They act as structured input adapters into Consequence-IR.

## 7. Policy Languages (OPA/Rego & AWS Cedar)

### Inspected Semantics
- **OPA (Rego):** General-purpose, Turing-complete Datalog-inspired policy engine evaluating arbitrary JSON/YAML inputs across Kubernetes, Terraform, and APIs.
- **Cedar:** Schema-first, non-Turing-complete authorization language built around `Principal`, `Action`, `Resource`, and `Context`, designed for formal analyzability and fast evaluation.

### Relevance and Boundary
OPA and Cedar evaluate **whether a request is permitted given an input document or P-A-R-C tuple**. Neither computes transitive effect graphs, detects multi-step composition escalation across actions, tracks idempotency/indeterminate network outcomes, or produces post-execution verification receipts. Consequence-IR computes the structured consequence graph and composition summary that policy engines (OPA, Cedar, or Consequence-IR's minimal deterministic policy evaluator) can evaluate.

## 8. Enterprise Operational Reliability Frameworks

### Inspected Guidance
- **AWS Well-Architected (Operational Excellence):** Recommends frequent, small, reversible changes, automation guardrails, version-controlled runbooks with required permissions/rollback/escalation, and change-set previews.
- **Google SRE:** Emphasizes progressive rollouts (canary, traffic shifting), SLO-driven health checks, rapid detection, and automated rollback.
- **Microsoft Azure Well-Architected (Safe Deployment Practices, OE:11):** Emphasizes progressive exposure rings, explicit workload health models, automated failure-detection halts, rollback/roll-forward paths, and phased safe decommissioning (validate inactivity -> disable/watch window -> delete).

### Relevance and Boundary
These principles motivate Consequence-IR's first-class modeling of reversibility tiers (`R0`–`R6`), blast-radius dimensions, change lifecycle states, runbook contracts, and progressive/bounded execution constraints as vendor-neutral semantic primitives.
