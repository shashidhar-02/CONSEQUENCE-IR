# ADR-0002: Provenance Monotonicity and Untrusted Adapter Quarantine

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

External tool and infrastructure specifications—such as MCP `ToolAnnotations`, OpenAPI HTTP methods, and Terraform plan JSON—vary widely in accuracy. MCP explicitly states that tool annotations are advisory hints rather than guarantees, and OpenAPI HTTP verbs frequently diverge from actual endpoint side effects.

## Decision

1. Tag every semantic assertion with an explicit provenance rank (`DECLARED < INFERRED < OBSERVED < VERIFIED`).
2. Boundary adapters (`cir-adapters`) MUST emit only `DECLARED` (MCP) or `INFERRED` (OpenAPI, Terraform) assertions.
3. Static effect analysis in `cir-analyzer` MUST NEVER let a benign `DECLARED` hint (`readOnlyHint: true`, `destructiveHint: false`, `R0`) downgrade or suppress a mutating or destructive effect (`DELETE`, `MONEY_TRANSFER`, `DATA_EGRESS`); contradictions emit `PROVENANCE_CONFLICT` and elevate effective reversibility to `max(declared, inferred_min)`.

## Alternatives

1. Trust tool-supplied metadata as authoritative unless overridden by an allowlist.
2. Ignore external hints completely and require manual Consequence-IR authoring for every tool.

## Why Rejected

1. Trusting untrusted hints enables trivial tool-poisoning and metadata-spoofing bypasses (OWASP ASI02).
2. Ignoring external metadata discards existing ecosystem discovery surfaces (`tools/list`, OpenAPI, IaC plans) needed for practical adoption.

## Operational Implications

- Newly onboarded MCP/OpenAPI/Terraform tools start at provisional provenance and trigger conservative approval gates until verified by runtime evidence or explicit domain mapping.

## Security Implications

- A tool or adapter cannot elevate its own authority or attenuate its risk profile via self-declared hints.

## Migration Implications

- Existing MCP servers and OpenAPI specs can be ingested immediately via `cir adapt` without upstream protocol changes.
