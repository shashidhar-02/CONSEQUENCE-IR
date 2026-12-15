# Enterprise Scenarios Survey

All scenarios described here and in `spec/action-catalog/` are **synthetic enterprise scenarios derived from documented production engineering patterns** (cloud infrastructure operations, payment processing, identity governance, database migrations, and security incident response). They do not represent any specific organization.

## Domain Taxonomy

Consequence-IR targets eight primary enterprise action domains (plus physical systems as a future extension):

1. **Identity and Access:** Account lifecycle (`create`, `disable`), role grants/revocations, credential rotation, privileged access elevation, service identity changes, delegation, expiration.
2. **Software Delivery:** Release deployment, promotion, canary enablement/expansion, traffic shifting, feature-flag toggling, configuration/dependency/API-version changes, rollbacks.
3. **Infrastructure:** Compute resizing, instance replacement, load balancer/DNS/firewall/route mutations, IAM policy changes, certificate rotation, backup restore, resource deletion, database topology changes.
4. **Data Operations:** Record CRUD, bulk updates, dataset export/sharing/movement, retention changes, snapshot restore, reindexing, schema migrations.
5. **Finance:** Invoicing, refunds, payments, transfers, credit limit adjustments, purchase orders, expense approvals, vendor payments, subscription cancellations, budget allocations.
6. **Security Operations:** Endpoint quarantine, token revocation, IP blocking, security policy mutation, key rotation, account disabling, workload isolation, access restoration.
7. **Enterprise Process / Change Operations:** Ticketing, incident escalation/assignment/closure, on-call paging, runbook execution, maintenance declarations, service ownership changes, production change approvals.
8. **Multi-Action Compositions:** Cross-domain plans where individual actions pass standalone checks but compose into hazardous aggregate consequences.

## Recurring Enterprise Failure Patterns Modeled

### Pattern A: Data-Flow Exfiltration Chain
- **Sequence:** `read_customer_records` -> `export_dataset` -> `send_external_email`
- **Individual appearance:** Each step uses a legitimate tool (`READ`, `CREATE` internal file, `EXTERNAL_COMMUNICATION`).
- **Composed consequence:** Sensitive data crosses an internal-to-external trust boundary (`TRUST_BOUNDARY_CROSSING` + `DATA_EGRESS` + `EXTERNAL_COMMUNICATION` + `R6` externally irreversible disclosure).

### Pattern B: Cumulative Financial Exposure
- **Sequence:** `increase_credit_limit` -> `approve_purchase_order` -> `release_inventory`
- **Individual appearance:** Each step modifies a different service/record within local limits.
- **Composed consequence:** Unbounded financial commitment (`FINANCIAL_COMMITMENT` + `FINANCIAL_EXPOSURE`) coupled with physical/logistics obligation (`OBLIGATION_CREATED`), escalating reversibility from `R2` (credit update) to `R4`/`R5` (shipped goods).

### Pattern C: Correlated Production Outage
- **Sequence:** `scale_compute_down` + `run_schema_migration` + `update_dns_routing`
- **Individual appearance:** Routine maintenance primitives.
- **Composed consequence:** Resource conflict on database/compute capacity during migration, paired with DNS propagation lag (`R4` costly rollback, multi-region availability impact).

### Pattern D: Indeterminate Payment Timeout
- **Sequence:** `create_payment` -> network timeout (`504`) -> retry without idempotency key.
- **Composed consequence:** Duplicate `MONEY_TRANSFER` if provider committed the first attempt. Requires `INDETERMINATE` state modeling and reconciliation before retry or compensation.

### Pattern E: Authority & State Drift (TOCTOU)
- **Sequence:** Plan approved at `policy_version: 12, resource_version: 41` -> environment changes to `resource_version: 45` -> execution attempted with stale approval.
- **Composed consequence:** Stale authorization must transition deterministically to `REVALIDATION_REQUIRED` rather than executing against drifted state.
