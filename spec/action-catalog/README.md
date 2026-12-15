# Synthetic Enterprise Action Catalog

This directory contains **80 synthetic enterprise scenarios derived from documented production engineering patterns** across eight domains (10 scenarios per domain):

1. [01-identity/](01-identity/) — Employee lifecycle, role grants/revocations, credential rotation, privileged access, delegation, expiry.
2. [02-infrastructure/](02-infrastructure/) — Compute resize, instance replacement, load balancers, DNS, firewall, routing, IAM policies, certificates, backup restore, resource deletion, DB topology.
3. [03-software-delivery/](03-software-delivery/) — Release deploy/promote/rollback, canary, traffic shifting, feature flags, config/dependency/API version changes.
4. [04-data/](04-data/) — CRUD, bulk updates, exports, sharing, dataset movement, retention, snapshot restore, reindex, schema migrations.
5. [05-finance/](05-finance/) — Invoicing, refunds, payments, transfers, credit limits, purchase orders, expense approvals, vendor payments, subscription cancellations, budget allocations.
6. [06-security/](06-security/) — Endpoint quarantine, token revocation, IP blocking, security policy updates, key rotation, account disabling, workload isolation, access restoration.
7. [07-enterprise-process/](07-enterprise-process/) — Incident ticketing, escalation, assignment, closure, on-call paging, runbook execution, maintenance windows, ownership/CAB change approvals.
8. [08-compositions/](08-compositions/) — Multi-action plans where individual steps pass local checks but compose into resource conflicts, data-flow exfiltration, financial amplification, privilege escalation, or irreversibility escalation.

Every YAML scenario in this catalog is machine-validated and analyzed by CI (`cir catalog-check spec/action-catalog`).
