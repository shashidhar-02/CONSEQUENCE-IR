# ADR-0003: Indeterminate Outcomes, Verification Separation, and Receipts

- **Status:** Accepted
- **Date:** 2026-12-15

## Context

Distributed API calls (payments, IAM updates, external notifications) frequently fail with network timeouts or dropped responses where the provider may have already committed the mutation. Treating timeouts as definitive failures causes duplicate side effects on retry, and treating HTTP `200 OK` as proof of invariant satisfaction hides partial or drifted state transitions.

## Decision

1. Separate execution outcome (`OutcomeState`: `NOT_ATTEMPTED`, `PENDING`, `EXECUTING`, `SUCCEEDED`, `FAILED`, `PARTIAL`, `INDETERMINATE`, `EFFECT_CONFIRMED`, `EFFECT_REJECTED`) from verification (`verified: bool` across `syntax`, `semantic`, `policy`, `precondition`, `execution`, `postcondition`, `evidence` levels).
2. Network timeouts and lost responses MUST map to `INDETERMINATE` and require reconciliation (`EFFECT_CONFIRMED` or `EFFECT_REJECTED`) before retry unless `idempotency.mode == safe_retry`.
3. Issue content-addressed `ConsequenceReceipt` JSON records carrying a SHA-256 `cryptographic_digest` over canonical receipt fields (`principal`, `agent`, `plan_hash`, `action_hash`, state/policy versions, predicted vs. observed effects, evidence, and outcome).

## Alternatives

1. Binary `success` / `failure` status with automatic exponential-backoff retries.
2. Rely solely on distributed tracing spans (`OpenTelemetry`) as audit proof.

## Why Rejected

1. Automatic retries on `INDETERMINATE` states cause duplicate financial transfers and non-idempotent mutations.
2. Operational telemetry spans record execution timing and metadata, not pre-execution predictions, authority bindings, before/after state invariants, or tamper-evident digests.

## Operational Implications

- Callers must persist or inspect `provider_reference` and reconciliation evidence before replaying non-idempotent operations.

## Security Implications

- Any post-execution tampering with `verified`, `outcome`, `principal`, or `observed_effects` invalidates `cryptographic_digest` via `cir verify-receipt`.

## Migration Implications

- Runtimes can integrate `cir verify` and `cir receipt` incrementally without altering transport protocols.
