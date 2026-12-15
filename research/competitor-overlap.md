# Competitor and Adjacent-System Overlap

Consequence-IR is designed as an integration layer, not a replacement for existing protocols, policy engines, or observability stacks.

| System / Category | Primary Concern | Overlap with Consequence-IR | Explicit Non-Overlap (Why Both Exist) |
|---|---|---|---|
| **MCP (`ToolAnnotations`)** | Tool discovery and transport between hosts and tool servers | Captures coarse action properties (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) | MCP treats annotations as untrusted server hints and has no composition, budgets, authority binding, temporal semantics, or verification receipts |
| **OpenAPI** | HTTP API contract and schema validation | Infers probable operation kinds from HTTP methods/paths and payload schemas | OpenAPI does not model cross-endpoint composition, domain side effects, reversibility, or post-execution invariant verification |
| **OPA / Rego & AWS Cedar** | Deterministic policy and access-control evaluation | Evaluates whether an action or plan satisfies rules | Policy engines do not construct consequence graphs, propagate data-flow/egress escalation across multi-step plans, or track indeterminate outcomes |
| **IAM / OCap / UCAN** | Identity and capability authorization | Represents `Principal`, `Authority`, `Scope`, and delegation bounds | Authorization verifies permission to invoke individual endpoints; it does not evaluate aggregate blast radius, budget exhaustion, or semantic state freshness |
| **OpenTelemetry** | Distributed tracing, metrics, and logs | Links `action_id`, `tool`, `resource`, and `observation` to `trace_id`/`span_id` | OTel is post-hoc operational telemetry; it does not perform pre-execution static composition or issue domain verification receipts |
| **Kubernetes / Terraform / OpenTofu** | Declarative infrastructure state convergence | Models resource `create`/`update`/`delete`/`replace` and resource dependencies | IaC planners are confined to infrastructure resources and do not model cross-domain composition (finance, identity, data egress, external comms) |
| **Programming-Language Effect Systems (Koka, Effekt)** | Compile-time tracking and handling of computational effects | Tracks effect rows and separates effect requests from handlers | Language effect systems apply to in-process code, not heterogeneous cross-system operational plans or external evidence verification |
| **Temporal / Saga Orchestrators** | Durable workflow execution and compensating transactions | Models step execution, retries, and compensation paths | Workflow engines execute steps; they lack a standardized cross-engine semantic IR for pre-flight composition analysis and receipt auditing |
