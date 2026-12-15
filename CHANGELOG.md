# Changelog

All notable changes to Consequence-IR are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning separates `spec_version`, `schema_version`, and `implementation_version` per [GOVERNANCE.md](GOVERNANCE.md).

## [0.1.0] - 2026-12-15

### Added
- **Specifications & Formalism:** Core specifications (`0001`–`0004`), JSON Schema (`consequence-ir-v0.1.schema.json`), ADRs (`0001`–`0003`), research survey (`research/`), and TLA+ invariant model (`formal/ConsequenceIR.tla`).
- **Zero-Dependency Rust Kernel (`crates/`):** `cir-ir`, `cir-parser` (YAML 1.2 subset & RFC 8259 JSON), `cir-graph`, `cir-analyzer`, `cir-policy`, `cir-verifier`, `cir-receipt`, `cir-observer`, `cir-adapters` (MCP, OpenAPI, Terraform), and `cir-cli`.
- **Enterprise Action Catalog:** 80 synthetic enterprise scenarios across 8 domains in `spec/action-catalog/` plus `benchmarks/enterprise/` and `examples/`.
- **CI/CD & Community Governance:** Cross-platform GitHub Actions (`ci.yml`, `security.yml`, `release.yml`), threat model, governance, security policy, and contributor templates.
