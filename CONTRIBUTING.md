# Contributing to Consequence-IR

Consequence-IR is an open semantic intermediate representation and deterministic analysis kernel. Contributions are welcome across the specification, Rust workspace, adapters, formal models, and synthetic enterprise action catalog.

## Engineering Principles

1. **Deterministic Core:** Changes to `cir-ir`, `cir-parser`, `cir-graph`, `cir-analyzer`, `cir-policy`, `cir-verifier`, `cir-receipt`, and `cir-observer` must execute offline without LLM inference, network access, cloud credentials, or external databases.
2. **Zero Unnecessary Dependencies:** The core workspace currently has **zero** external crate dependencies. Proposals to add a dependency require an ADR documenting the requirement, maintenance health, security surface, and compile/runtime cost.
3. **Standards Before Invention:** Reuse established industry semantics (MCP, OpenAPI, OpenTelemetry `gen_ai.*`, OPA/Cedar patterns, RFC 8259, FIPS 180-4) before introducing new fields.
4. **Provenance Integrity:** Boundary adapters (`cir-adapters`) must never emit `OBSERVED` or `VERIFIED` provenance, and untrusted hints must never suppress statically inferred hazards.
5. **No `unsafe` Rust:** `unsafe_code = "forbid"` is enforced workspace-wide.

## Local Verification Checklist

Before opening a pull request, run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo test --workspace
cargo run -p cir-cli -- catalog-check spec/action-catalog
cargo run -p cir-cli -- demo
```

## Change Scope and Commit Conventions

- Keep pull requests focused and atomic; do not bundle unrelated refactors with feature work.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `spec:`, `ci:`, `test:`, `refactor:`).
- Every non-trivial architectural change requires an ADR under [docs/adr/](docs/adr/).
- Every breaking change to canonical IR semantics or wire schema requires an RFC using [docs/rfc/0000-template.md](docs/rfc/0000-template.md) and an explicit version bump per [GOVERNANCE.md](GOVERNANCE.md).

## Testing Requirements

Every new semantic rule, adapter mapping, or policy check must include:

- Positive test case
- Negative test case
- Edge / adversarial boundary case
- Determinism verification where serialization or hashing is affected
