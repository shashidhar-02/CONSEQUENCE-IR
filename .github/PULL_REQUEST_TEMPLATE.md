## Problem

<!-- Describe the issue, gap, or requirement being addressed. -->

## Decision

<!-- Summarize the architectural or semantic approach taken. Link any ADR or RFC if applicable. -->

## Tests

<!-- List the positive, negative, edge, and determinism tests added or updated. -->

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps`
- [ ] `cargo test --workspace`
- [ ] `cargo run -p cir-cli -- catalog-check spec/action-catalog`

## Risk & Compatibility

<!-- Note any impact on canonical IR hashes, schema_version, security invariants, or reversibility. -->

- Breaking schema/semantic change? (Yes / No)
- External dependencies added? (Should be None unless ADR approved)
