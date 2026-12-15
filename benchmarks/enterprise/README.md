# Enterprise Benchmarks and Fixtures

This directory holds deterministic fixtures used by the conformance and failure-injection test suites:

- `policy-strict.yaml` — Sample enterprise `PolicySet` restricting automatic execution to `R3`, forbidding data-flow escalation and provenance conflicts, and pinning `version: 1`.
- `refund-observation.yaml` — Sample runtime execution observations for `examples/customer-refund.yaml` demonstrating `provider_reference`, before/after versions, evidence, and OpenTelemetry trace/span correlation.
- `mcp-tools.json` — Sample MCP `tools/list` payload including omitted annotations and conflicting hints.
- `openapi-billing.json` — Sample OpenAPI 3.1 document for provisional `INFERRED` mapping.
- `terraform-plan.json` — Sample `terraform show -json` `resource_changes` payload for read-only infrastructure impact analysis.
