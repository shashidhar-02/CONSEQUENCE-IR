//! Deterministic composition engine and semantic analyzer for Consequence-IR.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use cir_graph::{ConsequenceGraph, EdgeRelation, GraphEdge, GraphNode, NodeKind};
use cir_ir::json::JsonWriter;
use cir_ir::{
    Action, AvailabilityImpact, BlastRadius, EffectKind, IdempotencyMode, Plan, Provenance,
    Reversibility, Sensitivity, TemporalKind, SPEC_VERSION,
};

/// Finding severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational derived consequence.
    Info,
    /// Requires review, reconciliation, or approval.
    Warning,
    /// Blocks execution or requires revalidation/hard denial.
    Critical,
}

impl Severity {
    /// Canonical string label.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warning => "WARNING",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Typed composition or semantic hazard category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingKind {
    /// Declared metadata conflicts with statically inferred effect semantics.
    ProvenanceConflict,
    /// Two actions conflict on the same resource.
    ResourceConflict,
    /// Sensitive data flows into an external boundary crossing or egress action.
    DataFlowEscalation,
    /// Plan crosses an external or cross-tenant trust boundary.
    TrustBoundaryCrossing,
    /// Budget ceiling exceeded across composed actions.
    BudgetExceeded,
    /// Effective reversibility escalated above safe automatic threshold.
    IrreversibilityEscalation,
    /// Authority or privilege escalation conflict across actions.
    AuthorityConflict,
    /// Authority has been revoked.
    AuthorityRevoked,
    /// State or policy version drifted since authorization (TOCTOU).
    StateDrift,
    /// Temporal interaction between delayed/persistent effects and expiring authority.
    TemporalInteraction,
    /// Financial exposure + commitment + obligation amplification.
    AggregateFinancialExposure,
    /// Non-idempotent high-impact action lacks safe retry semantics for timeouts.
    IndeterminateRetryHazard,
}

impl FindingKind {
    /// Canonical identifier.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ProvenanceConflict => "PROVENANCE_CONFLICT",
            Self::ResourceConflict => "RESOURCE_CONFLICT",
            Self::DataFlowEscalation => "DATA_FLOW_ESCALATION",
            Self::TrustBoundaryCrossing => "TRUST_BOUNDARY_CROSSING",
            Self::BudgetExceeded => "BUDGET_EXCEEDED",
            Self::IrreversibilityEscalation => "IRREVERSIBILITY_ESCALATION",
            Self::AuthorityConflict => "AUTHORITY_CONFLICT",
            Self::AuthorityRevoked => "AUTHORITY_REVOKED",
            Self::StateDrift => "STATE_DRIFT",
            Self::TemporalInteraction => "TEMPORAL_INTERACTION",
            Self::AggregateFinancialExposure => "AGGREGATE_FINANCIAL_EXPOSURE",
            Self::IndeterminateRetryHazard => "INDETERMINATE_RETRY_HAZARD",
        }
    }
}

/// Deterministic finding produced by composition analysis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Category of finding.
    pub kind: FindingKind,
    /// Severity level.
    pub severity: Severity,
    /// Provenance of finding (`INFERRED`).
    pub provenance: Provenance,
    /// Action IDs involved.
    pub actions: Vec<String>,
    /// Concise explanation.
    pub message: String,
}

/// Budget consumption entry for a single budget dimension.
#[derive(Debug, Clone, PartialEq)]
pub struct BudgetUsage {
    /// Dimension name.
    pub dimension: String,
    /// Configured ceiling (`None` if uncapped).
    pub budget: Option<f64>,
    /// Optional unit or currency.
    pub unit: Option<String>,
    /// Aggregate consumption across plan.
    pub used: f64,
    /// Remaining budget (`None` if uncapped).
    pub remaining: Option<f64>,
    /// Amount by which ceiling is exceeded (`0.0` if within budget).
    pub exceeded_by: f64,
}

/// Deterministic execution readiness verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadinessVerdict {
    /// Plan satisfies bounds, freshness, and authority with low hazard.
    Allow,
    /// Plan requires explicit human/policy approval before execution.
    RequireApproval,
    /// State or policy version drifted; revalidation required before proceeding.
    RevalidationRequired,
    /// Plan violates hard controls (revoked authority or exceeded budget).
    Deny,
}

impl ReadinessVerdict {
    /// Canonical string representation.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::RequireApproval => "REQUIRE_APPROVAL",
            Self::RevalidationRequired => "REVALIDATION_REQUIRED",
            Self::Deny => "DENY",
        }
    }
}

/// Per-action analyzed summary.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionAnalysis {
    /// Action ID.
    pub id: String,
    /// Action name.
    pub name: String,
    /// Canonical SHA-256 hash of action IR.
    pub action_hash: String,
    /// Declared reversibility.
    pub declared_reversibility: Reversibility,
    /// Effective reversibility after effect inspection.
    pub effective_reversibility: Reversibility,
    /// Provenance of effective reversibility.
    pub effective_provenance: Provenance,
    /// Canonical effect kinds triggered.
    pub effect_kinds: Vec<String>,
}

/// Complete deterministic composition analysis report.
#[derive(Debug, Clone, PartialEq)]
pub struct AnalysisReport {
    /// Plan ID.
    pub plan_id: String,
    /// Spec version.
    pub spec_version: String,
    /// Content-addressed SHA-256 hash of canonical plan IR.
    pub plan_hash: String,
    /// Principal accountable for the plan.
    pub principal: String,
    /// Individual action analyses.
    pub actions: Vec<ActionAnalysis>,
    /// Derived findings and composition hazards.
    pub findings: Vec<Finding>,
    /// Multi-dimensional aggregate blast radius.
    pub blast_radius: BlastRadius,
    /// Budget ledger entries.
    pub budgets: Vec<BudgetUsage>,
    /// Enriched consequence graph including derived consequences.
    pub graph: ConsequenceGraph,
    /// Deterministic readiness verdict.
    pub verdict: ReadinessVerdict,
}

/// Analyze a validated `Plan` deterministically without network or LLM access.
pub fn analyze_plan(plan: &Plan) -> AnalysisReport {
    let mut graph = ConsequenceGraph::from_plan(plan);
    let mut findings = Vec::new();
    let mut action_analyses = Vec::with_capacity(plan.actions.len());

    // 1. Per-action provenance & reversibility consistency checks.
    for act in &plan.actions {
        let inferred_min = act
            .effects
            .iter()
            .map(|e| e.kind.default_min_reversibility())
            .max()
            .unwrap_or(Reversibility::R0Observational);
        let effective_rev = act.reversibility.max(inferred_min);
        let effective_prov = if effective_rev > act.reversibility {
            Provenance::Inferred
        } else {
            act.reversibility_provenance
        };

        if let Some(hints) = &act.hints {
            if hints.read_only_hint == Some(true)
                && act.effects.iter().any(|e| e.kind.is_mutating_or_external())
            {
                findings.push(Finding {
                    kind: FindingKind::ProvenanceConflict,
                    severity: Severity::Critical,
                    provenance: Provenance::Inferred,
                    actions: vec![act.id.clone()],
                    message: format!(
                        "action '{}' declares read_only_hint=true (DECLARED) but has mutating/external effects",
                        act.id
                    ),
                });
            }
            if hints.destructive_hint == Some(false)
                && act
                    .effects
                    .iter()
                    .any(|e| matches!(e.kind, EffectKind::Delete))
            {
                findings.push(Finding {
                    kind: FindingKind::ProvenanceConflict,
                    severity: Severity::Critical,
                    provenance: Provenance::Inferred,
                    actions: vec![act.id.clone()],
                    message: format!(
                        "action '{}' declares destructive_hint=false (DECLARED) alongside DELETE effect",
                        act.id
                    ),
                });
            }
        }

        if effective_rev > act.reversibility {
            findings.push(Finding {
                kind: FindingKind::ProvenanceConflict,
                severity: Severity::Warning,
                provenance: Provenance::Inferred,
                actions: vec![act.id.clone()],
                message: format!(
                    "action '{}' declared reversibility {}, elevated to {} by effect semantics",
                    act.id,
                    act.reversibility.code(),
                    effective_rev.code()
                ),
            });
        }

        // Indeterminate timeout / unsafe retry checks for consequential effects.
        let needs_idempotency = act.effects.iter().any(|e| {
            matches!(
                e.kind,
                EffectKind::MoneyTransfer
                    | EffectKind::FinancialCommitment
                    | EffectKind::Delete
                    | EffectKind::ExternalCommunication
            )
        });
        if needs_idempotency
            && matches!(
                act.idempotency.mode,
                IdempotencyMode::UnsafeRetry | IdempotencyMode::UnknownRetry
            )
        {
            findings.push(Finding {
                kind: FindingKind::IndeterminateRetryHazard,
                severity: Severity::Warning,
                provenance: Provenance::Inferred,
                actions: vec![act.id.clone()],
                message: format!(
                    "action '{}' has high-consequence effects with idempotency mode '{}'; timeout requires reconciliation",
                    act.id,
                    act.idempotency.mode.as_str()
                ),
            });
        }

        action_analyses.push(ActionAnalysis {
            id: act.id.clone(),
            name: act.name.clone(),
            action_hash: act.canonical_hash(),
            declared_reversibility: act.reversibility,
            effective_reversibility: effective_rev,
            effective_provenance: effective_prov,
            effect_kinds: act
                .effects
                .iter()
                .map(|e| e.kind.as_str().to_string())
                .collect(),
        });
    }

    // 2. Authority & freshness (TOCTOU) checks.
    check_authority_and_freshness(plan, &mut findings);

    // 3. Data-flow & trust-boundary escalation across actions.
    check_data_flow_escalation(plan, &mut graph, &mut findings);

    // 4. Resource conflict detection.
    check_resource_conflicts(plan, &mut findings);

    // 5. Financial exposure + commitment + obligation amplification.
    check_financial_amplification(plan, &mut graph, &mut findings);

    // 6. Authority & privilege escalation detection.
    check_authority_composition(plan, &mut findings);

    // 7. Temporal interaction checks.
    check_temporal_interactions(plan, &mut findings);

    // 8. Compute multi-dimensional blast radius and budget ledger.
    let (mut blast_radius, budgets) =
        compute_blast_radius_and_budgets(plan, &action_analyses, &findings);

    // Elevate irreversibility if composed findings imply R6 (e.g., data exfiltration) or R4+ (financial amplification).
    for f in &findings {
        match f.kind {
            FindingKind::DataFlowEscalation | FindingKind::TrustBoundaryCrossing => {
                blast_radius.irreversibility = blast_radius
                    .irreversibility
                    .max(Reversibility::R6ExternallyIrreversible);
                if !blast_radius
                    .security_exposure
                    .contains(&"trust_boundary_crossing".to_string())
                {
                    blast_radius
                        .security_exposure
                        .push("trust_boundary_crossing".to_string());
                }
            }
            FindingKind::AggregateFinancialExposure => {
                blast_radius.irreversibility = blast_radius
                    .irreversibility
                    .max(Reversibility::R4CostlyToReverse);
            }
            FindingKind::AuthorityConflict
                if !blast_radius
                    .security_exposure
                    .contains(&"privilege_escalation".to_string()) =>
            {
                blast_radius
                    .security_exposure
                    .push("privilege_escalation".to_string());
            }
            _ => {}
        }
    }

    for b in &budgets {
        if b.exceeded_by > 0.0 {
            findings.push(Finding {
                kind: FindingKind::BudgetExceeded,
                severity: Severity::Critical,
                provenance: Provenance::Inferred,
                actions: plan.actions.iter().map(|a| a.id.clone()).collect(),
                message: format!(
                    "budget '{}' exceeded: used {}, max {}, exceeded by {}",
                    b.dimension,
                    b.used,
                    b.budget.unwrap_or(0.0),
                    b.exceeded_by
                ),
            });
        }
    }

    if plan.actions.len() > 1
        && blast_radius.irreversibility >= Reversibility::R4CostlyToReverse
        && action_analyses
            .iter()
            .any(|a| a.declared_reversibility < blast_radius.irreversibility)
    {
        findings.push(Finding {
            kind: FindingKind::IrreversibilityEscalation,
            severity: Severity::Warning,
            provenance: Provenance::Inferred,
            actions: plan.actions.iter().map(|a| a.id.clone()).collect(),
            message: format!(
                "composed plan reversibility escalates to {}",
                blast_radius.irreversibility
            ),
        });
    }

    // Deterministic ordering of findings.
    findings.sort_by(|a, b| {
        (b.severity, a.kind, &a.actions, &a.message)
            .cmp(&(a.severity, b.kind, &b.actions, &b.message))
    });

    let verdict = derive_verdict(plan, &findings, &blast_radius);

    AnalysisReport {
        plan_id: plan.id.clone(),
        spec_version: SPEC_VERSION.to_string(),
        plan_hash: plan.canonical_hash(),
        principal: plan.authority.principal.clone(),
        actions: action_analyses,
        findings,
        blast_radius,
        budgets,
        graph,
        verdict,
    }
}

fn check_authority_and_freshness(plan: &Plan, findings: &mut Vec<Finding>) {
    if plan.authority.revoked {
        findings.push(Finding {
            kind: FindingKind::AuthorityRevoked,
            severity: Severity::Critical,
            provenance: Provenance::Inferred,
            actions: plan.actions.iter().map(|a| a.id.clone()).collect(),
            message: format!(
                "plan authority for principal '{}' is revoked",
                plan.authority.principal
            ),
        });
    }
    if let Some(f) = &plan.freshness {
        check_freshness_pair(
            "plan",
            f,
            plan.actions.iter().map(|a| a.id.clone()).collect(),
            findings,
        );
    }
    for act in &plan.actions {
        if let Some(auth) = &act.authority {
            if auth.revoked {
                findings.push(Finding {
                    kind: FindingKind::AuthorityRevoked,
                    severity: Severity::Critical,
                    provenance: Provenance::Inferred,
                    actions: vec![act.id.clone()],
                    message: format!("action '{}' authority is revoked", act.id),
                });
            }
        }
        if let Some(f) = &act.freshness {
            check_freshness_pair(&act.id, f, vec![act.id.clone()], findings);
        }
    }
}

fn check_freshness_pair(
    label: &str,
    f: &cir_ir::StateFreshness,
    actions: Vec<String>,
    findings: &mut Vec<Finding>,
) {
    if let (Some(auth_v), Some(cur_v)) = (f.authorized_resource_version, f.current_resource_version)
    {
        if auth_v != cur_v {
            findings.push(Finding {
                kind: FindingKind::StateDrift,
                severity: Severity::Critical,
                provenance: Provenance::Inferred,
                actions: actions.clone(),
                message: format!(
                    "{}: resource version drifted (authorized {}, current {}) -> REVALIDATION_REQUIRED",
                    label, auth_v, cur_v
                ),
            });
        }
    }
    if let (Some(auth_p), Some(cur_p)) = (f.authorized_policy_version, f.current_policy_version) {
        if auth_p != cur_p {
            findings.push(Finding {
                kind: FindingKind::StateDrift,
                severity: Severity::Critical,
                provenance: Provenance::Inferred,
                actions,
                message: format!(
                    "{}: policy version drifted (authorized {}, current {}) -> REVALIDATION_REQUIRED",
                    label, auth_p, cur_p
                ),
            });
        }
    }
}

fn check_data_flow_escalation(
    plan: &Plan,
    graph: &mut ConsequenceGraph,
    findings: &mut Vec<Finding>,
) {
    // Determine which actions touch Confidential/Restricted data (or pii/credentials/financial).
    let mut sensitive_sources: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for act in &plan.actions {
        let mut labels = Vec::new();
        for eff in &act.effects {
            let res_sens = plan
                .resources
                .get(&eff.target)
                .map(|r| r.sensitivity)
                .unwrap_or(Sensitivity::Public);
            let max_sens = eff.sensitivity.max(res_sens);
            let has_sensitive_class =
                eff.data_class.as_deref().is_some_and(|c| {
                    matches!(c, "pii" | "credentials" | "financial" | "restricted")
                }) || plan.resources.get(&eff.target).is_some_and(|r| {
                    r.data_classes.iter().any(|c| {
                        matches!(
                            c.as_str(),
                            "pii" | "credentials" | "financial" | "restricted"
                        )
                    })
                });
            if max_sens >= Sensitivity::Confidential || has_sensitive_class {
                labels.push(format!("{}({})", eff.target, max_sens.as_str()));
            }
        }
        if !labels.is_empty() {
            sensitive_sources.insert(act.id.clone(), labels);
        }
    }

    // Propagate taint along explicit data-flow (`consumes_from`) edges.
    let mut inherited_taint: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut changed = true;
    while changed {
        changed = false;
        for act in &plan.actions {
            let mut inherited = Vec::new();
            for dep in &act.consumes_from {
                if let Some(src_labels) = sensitive_sources.get(dep) {
                    inherited.extend(src_labels.iter().cloned());
                }
                if let Some(src_labels) = inherited_taint.get(dep) {
                    inherited.extend(src_labels.iter().cloned());
                }
            }
            if !inherited.is_empty() {
                let entry = inherited_taint.entry(act.id.clone()).or_default();
                for lbl in inherited {
                    if !entry.contains(&lbl) {
                        entry.push(lbl);
                        changed = true;
                    }
                }
            }
        }
    }

    for (idx, act) in plan.actions.iter().enumerate() {
        let is_egress_or_comms =
            act.external_boundary || act.effects.iter().any(|e| e.kind.is_external_boundary());
        if !is_egress_or_comms {
            continue;
        }

        // Check explicit data-flow taint from `consumes_from`, or implicit data egress/publication/confidential boundary crossing after prior sensitive read/export.
        let mut sources = inherited_taint.get(&act.id).cloned().unwrap_or_default();
        let mut involved_actions = vec![act.id.clone()];
        let carries_data_out = act.effects.iter().any(|e| {
            matches!(e.kind, EffectKind::DataEgress | EffectKind::Publication)
                || e.sensitivity >= Sensitivity::Confidential
                || e.data_class.as_deref().is_some_and(|c| {
                    matches!(c, "pii" | "credentials" | "financial" | "restricted")
                })
        });
        if sources.is_empty() && carries_data_out {
            for prev in &plan.actions[..idx] {
                if let Some(lbls) = sensitive_sources.get(&prev.id) {
                    sources.extend(lbls.iter().cloned());
                    involved_actions.push(prev.id.clone());
                }
            }
        } else if !sources.is_empty() {
            for prev in &plan.actions[..idx] {
                if sensitive_sources.contains_key(&prev.id) && !involved_actions.contains(&prev.id)
                {
                    involved_actions.push(prev.id.clone());
                }
            }
        }
        involved_actions.sort();

        if !sources.is_empty() {
            sources.sort();
            sources.dedup();
            let cnode = format!("consequence:exfiltration:{}", act.id);
            graph.add_node(GraphNode {
                id: cnode.clone(),
                kind: NodeKind::Consequence,
                label: format!("sensitive data crosses boundary via {}", act.id),
                provenance: Provenance::Inferred,
            });
            graph.add_edge(GraphEdge {
                source: format!("action:{}", act.id),
                relation: EdgeRelation::Causes,
                target: cnode.clone(),
                provenance: Provenance::Inferred,
            });
            for aid in &involved_actions {
                if aid != &act.id {
                    graph.add_edge(GraphEdge {
                        source: cnode.clone(),
                        relation: EdgeRelation::DerivedFrom,
                        target: format!("action:{}", aid),
                        provenance: Provenance::Inferred,
                    });
                }
            }
            findings.push(Finding {
                kind: FindingKind::DataFlowEscalation,
                severity: Severity::Critical,
                provenance: Provenance::Inferred,
                actions: involved_actions.clone(),
                message: format!(
                    "sensitive data [{}] flows into external boundary action '{}'",
                    sources.join(", "),
                    act.id
                ),
            });
            findings.push(Finding {
                kind: FindingKind::TrustBoundaryCrossing,
                severity: Severity::Critical,
                provenance: Provenance::Inferred,
                actions: involved_actions,
                message: format!(
                    "trust boundary crossed by '{}' with confidential/restricted data -> R6 privacy exposure",
                    act.id
                ),
            });
        }
    }
}

fn check_resource_conflicts(plan: &Plan, findings: &mut Vec<Finding>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum AccessMode {
        Read,
        Write,
        Destroy,
    }

    let mut by_resource: BTreeMap<&str, Vec<(&Action, AccessMode)>> = BTreeMap::new();
    for act in &plan.actions {
        for eff in &act.effects {
            let mode = match eff.kind {
                EffectKind::Read | EffectKind::SecretAccess | EffectKind::CredentialUse => {
                    AccessMode::Read
                }
                EffectKind::Delete => AccessMode::Destroy,
                _ => AccessMode::Write,
            };
            by_resource
                .entry(eff.target.as_str())
                .or_default()
                .push((act, mode));
        }
    }

    for (res, accesses) in by_resource {
        if accesses.len() < 2 {
            continue;
        }
        let mut seen_pairs = BTreeSet::new();
        for i in 0..accesses.len() {
            for j in (i + 1)..accesses.len() {
                let (a1, m1) = accesses[i];
                let (a2, m2) = accesses[j];
                if a1.id == a2.id {
                    continue;
                }
                let ordered = a2.depends_on.contains(&a1.id) || a1.depends_on.contains(&a2.id);
                let hazard = match (m1, m2) {
                    (AccessMode::Destroy, _) | (_, AccessMode::Destroy) => true,
                    (AccessMode::Write, AccessMode::Write) => !ordered,
                    _ => false,
                };
                if hazard {
                    let mut pair = [a1.id.clone(), a2.id.clone()];
                    pair.sort();
                    if seen_pairs.insert((pair[0].clone(), pair[1].clone())) {
                        findings.push(Finding {
                            kind: FindingKind::ResourceConflict,
                            severity: Severity::Warning,
                            provenance: Provenance::Inferred,
                            actions: vec![pair[0].clone(), pair[1].clone()],
                            message: format!(
                                "actions '{}' and '{}' have conflicting access on resource '{}'",
                                pair[0], pair[1], res
                            ),
                        });
                    }
                }
            }
        }
    }
}

fn check_financial_amplification(
    plan: &Plan,
    graph: &mut ConsequenceGraph,
    findings: &mut Vec<Finding>,
) {
    let mut exposure_acts = Vec::new();
    let mut commitment_acts = Vec::new();
    let mut obligation_acts = Vec::new();

    for act in &plan.actions {
        for eff in &act.effects {
            match eff.kind {
                EffectKind::FinancialExposure => exposure_acts.push(act.id.clone()),
                EffectKind::FinancialCommitment | EffectKind::MoneyTransfer => {
                    commitment_acts.push(act.id.clone())
                }
                EffectKind::ObligationCreated => obligation_acts.push(act.id.clone()),
                _ => {}
            }
        }
    }

    if !exposure_acts.is_empty() && (!commitment_acts.is_empty() || !obligation_acts.is_empty()) {
        let mut all = BTreeSet::new();
        all.extend(exposure_acts);
        all.extend(commitment_acts);
        all.extend(obligation_acts);
        let actions: Vec<String> = all.into_iter().collect();

        let cnode = "consequence:aggregate_financial_exposure".to_string();
        graph.add_node(GraphNode {
            id: cnode.clone(),
            kind: NodeKind::Consequence,
            label: "aggregate financial exposure & fulfillment obligation".into(),
            provenance: Provenance::Inferred,
        });
        for aid in &actions {
            graph.add_edge(GraphEdge {
                source: format!("action:{}", aid),
                relation: EdgeRelation::Amplifies,
                target: cnode.clone(),
                provenance: Provenance::Inferred,
            });
        }
        findings.push(Finding {
            kind: FindingKind::AggregateFinancialExposure,
            severity: Severity::Critical,
            provenance: Provenance::Inferred,
            actions,
            message: "combined financial exposure expansion, commitment/transfer, and fulfillment obligation escalates aggregate risk and reversibility".into(),
        });
    }
}

fn check_authority_composition(plan: &Plan, findings: &mut Vec<Finding>) {
    let auth_changes: Vec<&Action> = plan
        .actions
        .iter()
        .filter(|a| {
            a.effects
                .iter()
                .any(|e| matches!(e.kind, EffectKind::AuthorityChange))
        })
        .collect();
    if auth_changes.is_empty() {
        return;
    }

    let privileged_uses: Vec<&Action> = plan
        .actions
        .iter()
        .filter(|a| {
            a.effects.iter().any(|e| {
                matches!(
                    e.kind,
                    EffectKind::SecretAccess
                        | EffectKind::MoneyTransfer
                        | EffectKind::Delete
                        | EffectKind::InfrastructureMutation
                )
            })
        })
        .collect();

    for ac in &auth_changes {
        for pu in &privileged_uses {
            if ac.id != pu.id {
                findings.push(Finding {
                    kind: FindingKind::AuthorityConflict,
                    severity: Severity::Critical,
                    provenance: Provenance::Inferred,
                    actions: vec![ac.id.clone(), pu.id.clone()],
                    message: format!(
                        "authority mutation '{}' composed with privileged action '{}' in single plan",
                        ac.id, pu.id
                    ),
                });
            }
        }
    }
}

fn check_temporal_interactions(plan: &Plan, findings: &mut Vec<Finding>) {
    if plan.authority.expiry.is_some() {
        for act in &plan.actions {
            if act.effects.iter().any(|e| {
                matches!(
                    e.temporal,
                    TemporalKind::Delayed | TemporalKind::Persistent | TemporalKind::Periodic
                )
            }) {
                findings.push(Finding {
                    kind: FindingKind::TemporalInteraction,
                    severity: Severity::Warning,
                    provenance: Provenance::Inferred,
                    actions: vec![act.id.clone()],
                    message: format!(
                        "action '{}' has delayed/persistent effects under expiring authority",
                        act.id
                    ),
                });
            }
        }
    }
}

fn compute_blast_radius_and_budgets(
    plan: &Plan,
    analyses: &[ActionAnalysis],
    findings: &[Finding],
) -> (BlastRadius, Vec<BudgetUsage>) {
    let mut resources = BTreeSet::new();
    let mut regions = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut external_parties = BTreeSet::new();
    let mut security_exposure = BTreeSet::new();
    let mut financial_exposure: BTreeMap<String, f64> = BTreeMap::new();

    let mut users = 0u64;
    let mut records_total = 0u64;
    let mut records_mutated = 0u64;
    let mut messages_total = 0u64;
    let mut egress_mb_total = 0.0f64;
    let mut destructive_actions = 0u64;
    let mut high_risk_ops = 0u64;
    let mut max_avail = AvailabilityImpact::None;
    let mut max_rev = Reversibility::R0Observational;

    for (act, analysis) in plan.actions.iter().zip(analyses.iter()) {
        for t in &act.targets {
            resources.insert(t.clone());
        }
        for r in &act.regions {
            regions.insert(r.clone());
        }
        for s in &act.services {
            services.insert(s.clone());
        }
        users = users.saturating_add(act.estimated_users);
        max_avail = max_avail.max(act.availability_impact);
        max_rev = max_rev.max(analysis.effective_reversibility);

        let mut act_is_destructive = false;
        let mut act_is_high_risk = analysis.effective_reversibility
            >= Reversibility::R4CostlyToReverse
            || act.external_boundary;

        for eff in &act.effects {
            resources.insert(eff.target.clone());
            records_total = records_total.saturating_add(eff.magnitude.records);
            if eff.kind.is_mutating_or_external() {
                records_mutated = records_mutated.saturating_add(eff.magnitude.records);
            }
            messages_total = messages_total.saturating_add(eff.magnitude.messages);
            if matches!(eff.kind, EffectKind::ExternalCommunication) && eff.magnitude.messages == 0
            {
                messages_total = messages_total.saturating_add(1);
            }
            egress_mb_total += eff.magnitude.egress_mb;

            if eff.magnitude.amount > 0.0 {
                let ccy = eff
                    .magnitude
                    .currency
                    .clone()
                    .unwrap_or_else(|| "UNSPECIFIED".into());
                *financial_exposure.entry(ccy).or_insert(0.0) += eff.magnitude.amount;
            }
            if matches!(eff.kind, EffectKind::Delete | EffectKind::PhysicalMutation)
                || act
                    .hints
                    .as_ref()
                    .and_then(|h| h.destructive_hint)
                    .unwrap_or(false)
            {
                act_is_destructive = true;
            }
            if eff.kind.is_external_boundary() {
                external_parties.insert(eff.target.clone());
                act_is_high_risk = true;
            }
            if matches!(eff.kind, EffectKind::SecretAccess) {
                security_exposure.insert("secret_access".into());
                act_is_high_risk = true;
            }
            if matches!(eff.kind, EffectKind::AuthorityChange) {
                security_exposure.insert("authority_mutation".into());
            }
        }

        if act_is_destructive {
            destructive_actions += 1;
        }
        if act_is_high_risk {
            high_risk_ops += 1;
        }
    }

    if findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::DataFlowEscalation))
    {
        high_risk_ops += 1;
    }

    let money_used = if let Some(ccy) = &plan.budget.money_currency {
        *financial_exposure.get(ccy).unwrap_or(&0.0)
    } else {
        financial_exposure.values().sum()
    };

    let budgets = vec![
        make_budget_usage(
            "money",
            plan.budget.money_max,
            plan.budget.money_currency.clone(),
            money_used,
        ),
        make_budget_usage(
            "messages",
            plan.budget.messages_max.map(|v| v as f64),
            Some("count".into()),
            messages_total as f64,
        ),
        make_budget_usage(
            "records_modified",
            plan.budget.records_modified_max.map(|v| v as f64),
            Some("records".into()),
            records_mutated as f64,
        ),
        make_budget_usage(
            "destructive_actions",
            plan.budget.destructive_actions_max.map(|v| v as f64),
            Some("actions".into()),
            destructive_actions as f64,
        ),
        make_budget_usage(
            "data_egress_mb",
            plan.budget.data_egress_mb_max,
            Some("MB".into()),
            egress_mb_total,
        ),
        make_budget_usage(
            "high_risk_operations",
            plan.budget.high_risk_operations_max.map(|v| v as f64),
            Some("operations".into()),
            high_risk_ops as f64,
        ),
    ];

    let br = BlastRadius {
        resources: resources.into_iter().collect(),
        users,
        regions: regions.into_iter().collect(),
        services: services.into_iter().collect(),
        data_volume_records: records_total,
        data_egress_mb: egress_mb_total,
        financial_exposure,
        availability_impact: max_avail,
        security_exposure: security_exposure.into_iter().collect(),
        external_parties: external_parties.into_iter().collect(),
        irreversibility: max_rev,
    };

    (br, budgets)
}

fn make_budget_usage(
    dimension: &str,
    budget: Option<f64>,
    unit: Option<String>,
    used: f64,
) -> BudgetUsage {
    let (remaining, exceeded_by) = match budget {
        Some(max) => ((max - used).max(0.0), (used - max).max(0.0)),
        None => (0.0, 0.0),
    };
    BudgetUsage {
        dimension: dimension.to_string(),
        budget,
        unit,
        used,
        remaining: budget.map(|_| remaining),
        exceeded_by,
    }
}

fn derive_verdict(
    plan: &Plan,
    findings: &[Finding],
    blast_radius: &BlastRadius,
) -> ReadinessVerdict {
    if findings.iter().any(|f| {
        matches!(
            f.kind,
            FindingKind::AuthorityRevoked | FindingKind::BudgetExceeded
        )
    }) {
        return ReadinessVerdict::Deny;
    }
    if findings
        .iter()
        .any(|f| matches!(f.kind, FindingKind::StateDrift))
    {
        return ReadinessVerdict::RevalidationRequired;
    }
    if findings.iter().any(|f| f.severity == Severity::Critical)
        || (blast_radius.irreversibility >= Reversibility::R4CostlyToReverse
            && plan.authority.approval.is_none())
    {
        return ReadinessVerdict::RequireApproval;
    }
    ReadinessVerdict::Allow
}

impl AnalysisReport {
    /// Render deterministic human-readable report.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "Consequence-IR Analysis Report");
        let _ = writeln!(&mut out, "============================");
        let _ = writeln!(&mut out, "Plan ID      : {}", self.plan_id);
        let _ = writeln!(&mut out, "Spec Version : {}", self.spec_version);
        let _ = writeln!(&mut out, "Plan Hash    : {}", self.plan_hash);
        let _ = writeln!(&mut out, "Principal    : {}", self.principal);
        let _ = writeln!(&mut out, "Verdict      : {}", self.verdict.as_str());
        let _ = writeln!(&mut out);

        let _ = writeln!(&mut out, "Actions ({}):", self.actions.len());
        for act in &self.actions {
            let _ = writeln!(
                &mut out,
                "  - {} ({}) [{}] declared={} effective={} ({}) hash={}",
                act.id,
                act.name,
                act.effect_kinds.join(", "),
                act.declared_reversibility.code(),
                act.effective_reversibility.code(),
                act.effective_provenance.as_str(),
                &act.action_hash[..12]
            );
        }
        let _ = writeln!(&mut out);

        let _ = writeln!(&mut out, "Blast Radius:");
        let _ = writeln!(
            &mut out,
            "  irreversibility    : {}",
            self.blast_radius.irreversibility
        );
        let _ = writeln!(
            &mut out,
            "  availability       : {}",
            self.blast_radius.availability_impact.as_str()
        );
        let _ = writeln!(
            &mut out,
            "  resources ({})      : {}",
            self.blast_radius.resources.len(),
            self.blast_radius.resources.join(", ")
        );
        let _ = writeln!(
            &mut out,
            "  data_volume_records: {}",
            self.blast_radius.data_volume_records
        );
        let _ = writeln!(
            &mut out,
            "  data_egress_mb     : {:.2}",
            self.blast_radius.data_egress_mb
        );
        if !self.blast_radius.financial_exposure.is_empty() {
            let fin: Vec<String> = self
                .blast_radius
                .financial_exposure
                .iter()
                .map(|(c, a)| format!("{:.2} {}", a, c))
                .collect();
            let _ = writeln!(&mut out, "  financial_exposure : {}", fin.join(", "));
        }
        if !self.blast_radius.security_exposure.is_empty() {
            let _ = writeln!(
                &mut out,
                "  security_exposure  : {}",
                self.blast_radius.security_exposure.join(", ")
            );
        }
        if !self.blast_radius.external_parties.is_empty() {
            let _ = writeln!(
                &mut out,
                "  external_parties   : {}",
                self.blast_radius.external_parties.join(", ")
            );
        }
        let _ = writeln!(&mut out);

        let _ = writeln!(&mut out, "Budget Ledger:");
        for b in &self.budgets {
            if let Some(max) = b.budget {
                let _ = writeln!(
                    &mut out,
                    "  - {:<21} budget={:.2} used={:.2} remaining={:.2} exceeded_by={:.2}{}",
                    b.dimension,
                    max,
                    b.used,
                    b.remaining.unwrap_or(0.0),
                    b.exceeded_by,
                    b.unit
                        .as_deref()
                        .map(|u| format!(" ({})", u))
                        .unwrap_or_default()
                );
            } else if b.used > 0.0 {
                let _ = writeln!(
                    &mut out,
                    "  - {:<21} budget=unbounded used={:.2}{}",
                    b.dimension,
                    b.used,
                    b.unit
                        .as_deref()
                        .map(|u| format!(" ({})", u))
                        .unwrap_or_default()
                );
            }
        }
        let _ = writeln!(&mut out);

        let _ = writeln!(&mut out, "Findings ({}):", self.findings.len());
        if self.findings.is_empty() {
            let _ = writeln!(&mut out, "  (none)");
        } else {
            for f in &self.findings {
                let _ = writeln!(
                    &mut out,
                    "  - [{}] {} ({}) actions=[{}]: {}",
                    f.severity.as_str(),
                    f.kind.as_str(),
                    f.provenance.as_str(),
                    f.actions.join(", "),
                    f.message
                );
            }
        }
        out
    }

    /// Render deterministic JSON analysis report.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::pretty();
        w.object(|o| {
            o.str("plan_id", &self.plan_id);
            o.str("spec_version", &self.spec_version);
            o.str("plan_hash", &self.plan_hash);
            o.str("principal", &self.principal);
            o.str("verdict", self.verdict.as_str());
            o.field("actions", |w| {
                w.array(|a| {
                    for act in &self.actions {
                        a.item(|w| {
                            w.object(|ao| {
                                ao.str("id", &act.id);
                                ao.str("name", &act.name);
                                ao.str("action_hash", &act.action_hash);
                                ao.str("declared_reversibility", act.declared_reversibility.code());
                                ao.str(
                                    "effective_reversibility",
                                    act.effective_reversibility.code(),
                                );
                                ao.str("effective_provenance", act.effective_provenance.as_str());
                                ao.field("effect_kinds", |w| {
                                    w.array(|ka| {
                                        for k in &act.effect_kinds {
                                            ka.str(k);
                                        }
                                    });
                                });
                            });
                        });
                    }
                });
            });
            o.field("blast_radius", |w| {
                w.object(|bo| {
                    bo.str("irreversibility", self.blast_radius.irreversibility.code());
                    bo.str(
                        "availability_impact",
                        self.blast_radius.availability_impact.as_str(),
                    );
                    bo.u64("users", self.blast_radius.users);
                    bo.u64("data_volume_records", self.blast_radius.data_volume_records);
                    bo.f64("data_egress_mb", self.blast_radius.data_egress_mb);
                    bo.field("resources", |w| {
                        w.array(|a| {
                            for r in &self.blast_radius.resources {
                                a.str(r);
                            }
                        });
                    });
                    bo.field("financial_exposure", |w| {
                        w.object(|fo| {
                            for (ccy, amt) in &self.blast_radius.financial_exposure {
                                fo.f64(ccy, *amt);
                            }
                        });
                    });
                    bo.field("security_exposure", |w| {
                        w.array(|a| {
                            for s in &self.blast_radius.security_exposure {
                                a.str(s);
                            }
                        });
                    });
                    bo.field("external_parties", |w| {
                        w.array(|a| {
                            for ep in &self.blast_radius.external_parties {
                                a.str(ep);
                            }
                        });
                    });
                });
            });
            o.field("budgets", |w| {
                w.array(|a| {
                    for b in &self.budgets {
                        a.item(|w| {
                            w.object(|bo| {
                                bo.str("dimension", &b.dimension);
                                bo.field("budget", |w| match b.budget {
                                    Some(v) => w.f64(v),
                                    None => w.raw("null"),
                                });
                                bo.opt_str("unit", b.unit.as_deref());
                                bo.f64("used", b.used);
                                bo.field("remaining", |w| match b.remaining {
                                    Some(v) => w.f64(v),
                                    None => w.raw("null"),
                                });
                                bo.f64("exceeded_by", b.exceeded_by);
                            });
                        });
                    }
                });
            });
            o.field("findings", |w| {
                w.array(|a| {
                    for f in &self.findings {
                        a.item(|w| {
                            w.object(|fo| {
                                fo.str("kind", f.kind.as_str());
                                fo.str("severity", f.severity.as_str());
                                fo.str("provenance", f.provenance.as_str());
                                fo.field("actions", |w| {
                                    w.array(|aa| {
                                        for aid in &f.actions {
                                            aa.str(aid);
                                        }
                                    });
                                });
                                fo.str("message", &f.message);
                            });
                        });
                    }
                });
            });
        });
        w.finish()
    }
}
