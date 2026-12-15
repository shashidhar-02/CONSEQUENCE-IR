# Security Policy

## Supported Versions

Consequence-IR is currently in `V0.1` (`spec 0.1.0-draft`, `schema 0.1`). Security fixes target the `main` branch and the latest tagged release.

| Version | Supported |
|---|---|
| `0.1.x` / `main` | Yes |

## Reporting a Vulnerability

**Do not open public GitHub issues for security vulnerabilities.**

Please report suspected vulnerabilities privately using [GitHub Security Advisories](https://github.com/shashidhar-02/CONSEQUENCE-IR/security/advisories/new). Include:

- Affected crate, parser, adapter, or specification rule
- Minimal reproduction input (YAML/JSON plan, policy, or receipt)
- Expected security invariant vs. observed behavior
- Potential impact (e.g., hint-spoofing bypass, parser DoS/panic, digest collision/bypass, TOCTOU freshness bypass)

We aim to acknowledge reports within 72 hours and provide an assessment or remediation plan promptly after reproduction.

## Security Design Invariants

Consequence-IR enforces the following invariants at the kernel boundary (see [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)):

1. **Untrusted Metadata Quarantine:** MCP `ToolAnnotations` (`DECLARED`) and OpenAPI/Terraform heuristics (`INFERRED`) cannot attenuate risk or suppress statically inferred mutating/destructive effects.
2. **Memory Safety:** `unsafe_code = "forbid"` is enforced in [Cargo.toml](Cargo.toml).
3. **Zero Third-Party Crate Surface:** Core workspace crates use Rust `std` exclusively (`external_dependencies = 0`), verified continuously in [security.yml](.github/workflows/security.yml).
4. **Tamper-Evident Receipts:** `ConsequenceReceipt` integrity is verified via SHA-256 (`cir verify-receipt`) over canonicalized receipt fields.

## Known Limitations (V0.1)

- **No Cryptographic Asymmetric Signatures Yet:** `ConsequenceReceipt.cryptographic_digest` is currently an integrity digest (SHA-256), not an asymmetric digital signature (Ed25519/hardware-backed attestation is planned for post-V0.1).
- **Static YAML/JSON Subset:** The built-in YAML parser rejects anchors, aliases, and tab indentation rather than supporting arbitrary YAML 1.2 expansion (preventing billion-laughs / anchor-bomb attacks by design).
- **No Production Runtime Execution:** Consequence-IR V0.1 analyzes plans and verifies supplied observations offline; callers remain responsible for authenticating observation sources before feeding them into `cir verify`.
- **No Security Certification:** Consequence-IR is open-source engineering software and makes no claim of formal security certification.
