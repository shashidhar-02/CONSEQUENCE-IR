# Governance

## Project Model

Consequence-IR follows a maintainer-led open-source governance model focused on specification stability, determinism, and cross-ecosystem interoperability.

## Versioning Policy

Consequence-IR separates four independent version axes so protocols, schemas, adapters, and binaries can evolve without silent semantic drift:

| Axis | Format | Governs |
|---|---|---|
| `spec_version` | SemVer (`0.1.0-draft` -> `1.0.0`) | Normative semantic rules, provenance rules, reversibility tiers, composition invariants |
| `schema_version` | `major.minor` (`0.1`) | Structural YAML/JSON schema in [spec/schema/](spec/schema/) |
| `implementation_version` | SemVer (`0.1.0`) | Rust workspace crates and `cir` CLI binary |
| `adapter_version` | Per-adapter version | Boundary translators (`mcp`, `openapi`, `terraform`) |

## Decision Process

1. **Routine Bug Fixes & Docs:** Standard pull request review passing all CI gates.
2. **Architectural Tradeoffs:** Require an Architecture Decision Record (`docs/adr/NNNN-*.md`) documenting Context, Decision, Alternatives, Why Rejected, and Operational/Security/Migration implications.
3. **Breaking Semantic or Schema Changes:** Require an RFC (`docs/rfc/NNNN-*.md`) modeled on [docs/rfc/0000-template.md](docs/rfc/0000-template.md), maintainer approval, updated conformance tests, and an explicit version bump.

## Quality & Release Gate

No release tag (`v*`) may be published unless all gates in [ci.yml](.github/workflows/ci.yml) and [security.yml](.github/workflows/security.yml) pass, including:

- Formatting (`cargo fmt --check`) and lints (`cargo clippy -D warnings`)
- Rustdoc link and documentation validation (`RUSTDOCFLAGS="-D warnings" cargo doc`)
- Full unit, integration, failure-injection, and 80-scenario catalog conformance suites
- Receipt tamper-rejection and deterministic output checks
