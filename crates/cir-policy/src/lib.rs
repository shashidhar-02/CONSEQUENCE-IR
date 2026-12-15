//! Deterministic policy evaluation over analyzed Consequence-IR plans.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use cir_analyzer::{AnalysisReport, FindingKind, ReadinessVerdict};
use cir_ir::json::JsonWriter;
use cir_ir::{EffectKind, Plan, Reversibility};
use cir_parser::yaml::YamlValue;
use cir_parser::{parse_document, ValidationError};

/// Declarative enterprise policy configuration evaluated against an `AnalysisReport`.
#[derive(Debug, Clone, PartialEq)]
pub struct PolicySet {
    /// Policy identifier.
    pub id: String,
    /// Policy version number for freshness tracking.
    pub version: u64,
    /// Maximum reversibility tier permitted for automatic execution without approval.
    pub max_auto_reversibility: Reversibility,
    /// Hard ceiling on reversibility tier (plans above this are denied even with approval).
    pub max_allowed_reversibility: Reversibility,
    /// Deny plans with detected data-flow escalation.
    pub forbid_data_flow_escalation: bool,
    /// Deny plans crossing trust boundaries without explicit approval.
    pub require_approval_for_trust_boundary: bool,
    /// Deny plans with provenance conflicts (`read_only_hint=true` + mutation).
    pub forbid_provenance_conflict: bool,
    /// Enforce plan budgets strictly.
    pub enforce_budgets: bool,
    /// Require fresh resource/policy versions.
    pub require_fresh_state: bool,
    /// Effect kinds that always require explicit approval if `authority.approval` is absent.
    pub approval_required_effects: Vec<EffectKind>,
    /// Target prefixes forbidden under this policy.
    pub forbidden_target_prefixes: Vec<String>,
    /// Required authority scopes (all listed scopes must be present if non-empty).
    pub required_scopes: Vec<String>,
}

impl Default for PolicySet {
    fn default() -> Self {
        Self {
            id: "default-enterprise-baseline".into(),
            version: 1,
            max_auto_reversibility: Reversibility::R3Compensatable,
            max_allowed_reversibility: Reversibility::R6ExternallyIrreversible,
            forbid_data_flow_escalation: true,
            require_approval_for_trust_boundary: true,
            forbid_provenance_conflict: true,
            enforce_budgets: true,
            require_fresh_state: true,
            approval_required_effects: vec![
                EffectKind::Delete,
                EffectKind::AuthorityChange,
                EffectKind::SecretAccess,
            ],
            forbidden_target_prefixes: Vec::new(),
            required_scopes: Vec::new(),
        }
    }
}

/// Outcome of a single policy rule check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRuleResult {
    /// Rule identifier.
    pub rule_id: String,
    /// Outcome (`PASS`, `REQUIRE_APPROVAL`, `REVALIDATION_REQUIRED`, `DENY`).
    pub outcome: String,
    /// Explanation.
    pub detail: String,
}

/// Complete deterministic policy decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    /// Policy set ID.
    pub policy_id: String,
    /// Policy version evaluated.
    pub policy_version: u64,
    /// Plan ID.
    pub plan_id: String,
    /// Plan canonical hash.
    pub plan_hash: String,
    /// Final verdict.
    pub verdict: ReadinessVerdict,
    /// Individual rule outcomes.
    pub rules: Vec<PolicyRuleResult>,
}

/// Parse a `PolicySet` from YAML or JSON.
pub fn parse_policy(input: &str) -> Result<PolicySet, String> {
    let val = parse_document(input).map_err(|e| e.to_string())?;
    decode_policy(&val).map_err(|e| e.to_string())
}

fn decode_policy(val: &YamlValue) -> Result<PolicySet, ValidationError> {
    let m = match val {
        YamlValue::Map(m) => m,
        _ => {
            return Err(ValidationError {
                path: "$".into(),
                message: "policy root must be a mapping".into(),
            });
        }
    };
    let mut p = PolicySet::default();
    if let Some(s) = get_str(m, "id") {
        p.id = s;
    }
    if let Some(YamlValue::Int(v)) = m.get("version") {
        if *v >= 0 {
            p.version = *v as u64;
        }
    }
    if let Some(s) = get_str(m, "max_auto_reversibility") {
        p.max_auto_reversibility = Reversibility::parse(&s).map_err(|msg| ValidationError {
            path: "$.max_auto_reversibility".into(),
            message: msg,
        })?;
    }
    if let Some(s) = get_str(m, "max_allowed_reversibility") {
        p.max_allowed_reversibility = Reversibility::parse(&s).map_err(|msg| ValidationError {
            path: "$.max_allowed_reversibility".into(),
            message: msg,
        })?;
    }
    if let Some(YamlValue::Bool(b)) = m.get("forbid_data_flow_escalation") {
        p.forbid_data_flow_escalation = *b;
    }
    if let Some(YamlValue::Bool(b)) = m.get("require_approval_for_trust_boundary") {
        p.require_approval_for_trust_boundary = *b;
    }
    if let Some(YamlValue::Bool(b)) = m.get("forbid_provenance_conflict") {
        p.forbid_provenance_conflict = *b;
    }
    if let Some(YamlValue::Bool(b)) = m.get("enforce_budgets") {
        p.enforce_budgets = *b;
    }
    if let Some(YamlValue::Bool(b)) = m.get("require_fresh_state") {
        p.require_fresh_state = *b;
    }
    if let Some(YamlValue::Seq(items)) = m.get("approval_required_effects") {
        p.approval_required_effects.clear();
        for (i, it) in items.iter().enumerate() {
            if let YamlValue::Str(s) = it {
                let kind = EffectKind::parse(s).map_err(|msg| ValidationError {
                    path: format!("$.approval_required_effects[{}]", i),
                    message: msg,
                })?;
                p.approval_required_effects.push(kind);
            }
        }
    }
    if let Some(YamlValue::Seq(items)) = m.get("forbidden_target_prefixes") {
        p.forbidden_target_prefixes = items
            .iter()
            .filter_map(|v| match v {
                YamlValue::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
    }
    if let Some(YamlValue::Seq(items)) = m.get("required_scopes") {
        p.required_scopes = items
            .iter()
            .filter_map(|v| match v {
                YamlValue::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect();
    }
    Ok(p)
}

fn get_str(m: &BTreeMap<String, YamlValue>, k: &str) -> Option<String> {
    match m.get(k) {
        Some(YamlValue::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

/// Evaluate a `PolicySet` deterministically against a `Plan` and its `AnalysisReport`.
pub fn evaluate_policy(plan: &Plan, report: &AnalysisReport, policy: &PolicySet) -> PolicyDecision {
    let mut rules = Vec::new();
    let mut verdict = ReadinessVerdict::Allow;

    let mut escalate = |next: ReadinessVerdict| {
        let rank = |v: ReadinessVerdict| match v {
            ReadinessVerdict::Allow => 0,
            ReadinessVerdict::RequireApproval => 1,
            ReadinessVerdict::RevalidationRequired => 2,
            ReadinessVerdict::Deny => 3,
        };
        if rank(next) > rank(verdict) {
            verdict = next;
        }
    };

    if plan.authority.revoked
        || plan
            .actions
            .iter()
            .any(|a| a.authority.as_ref().is_some_and(|au| au.revoked))
    {
        escalate(ReadinessVerdict::Deny);
        rules.push(PolicyRuleResult {
            rule_id: "authority.not_revoked".into(),
            outcome: "DENY".into(),
            detail: "authority is revoked".into(),
        });
    }

    for scope in &policy.required_scopes {
        if !plan.authority.scopes.contains(scope) {
            escalate(ReadinessVerdict::Deny);
            rules.push(PolicyRuleResult {
                rule_id: "authority.required_scope".into(),
                outcome: "DENY".into(),
                detail: format!("missing required scope '{}'", scope),
            });
        }
    }

    if policy.require_fresh_state
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::StateDrift)
    {
        escalate(ReadinessVerdict::RevalidationRequired);
        rules.push(PolicyRuleResult {
            rule_id: "state.freshness".into(),
            outcome: "REVALIDATION_REQUIRED".into(),
            detail: "resource or policy version drifted since authorization".into(),
        });
    }

    if let Some(f) = &plan.freshness {
        if let Some(auth_pv) = f.authorized_policy_version {
            if auth_pv != policy.version {
                escalate(ReadinessVerdict::RevalidationRequired);
                rules.push(PolicyRuleResult {
                    rule_id: "policy.version_match".into(),
                    outcome: "REVALIDATION_REQUIRED".into(),
                    detail: format!(
                        "plan authorized against policy version {}, active policy is {}",
                        auth_pv, policy.version
                    ),
                });
            }
        }
    }

    if policy.enforce_budgets
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::BudgetExceeded)
    {
        escalate(ReadinessVerdict::Deny);
        rules.push(PolicyRuleResult {
            rule_id: "budget.within_limits".into(),
            outcome: "DENY".into(),
            detail: "one or more consequence budgets exceeded".into(),
        });
    }

    if policy.forbid_data_flow_escalation
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::DataFlowEscalation)
    {
        escalate(ReadinessVerdict::Deny);
        rules.push(PolicyRuleResult {
            rule_id: "composition.no_data_flow_escalation".into(),
            outcome: "DENY".into(),
            detail: "sensitive data flows across external boundary".into(),
        });
    }

    if policy.forbid_provenance_conflict
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::ProvenanceConflict)
    {
        escalate(ReadinessVerdict::Deny);
        rules.push(PolicyRuleResult {
            rule_id: "provenance.no_contradiction".into(),
            outcome: "DENY".into(),
            detail: "declared tool hints contradict statically inferred effects".into(),
        });
    }

    for prefix in &policy.forbidden_target_prefixes {
        for r in &report.blast_radius.resources {
            if r.starts_with(prefix) {
                escalate(ReadinessVerdict::Deny);
                rules.push(PolicyRuleResult {
                    rule_id: "target.forbidden_prefix".into(),
                    outcome: "DENY".into(),
                    detail: format!("target '{}' matches forbidden prefix '{}'", r, prefix),
                });
            }
        }
    }

    if report.blast_radius.irreversibility > policy.max_allowed_reversibility {
        escalate(ReadinessVerdict::Deny);
        rules.push(PolicyRuleResult {
            rule_id: "reversibility.max_allowed".into(),
            outcome: "DENY".into(),
            detail: format!(
                "effective reversibility {} exceeds hard limit {}",
                report.blast_radius.irreversibility.code(),
                policy.max_allowed_reversibility.code()
            ),
        });
    } else if report.blast_radius.irreversibility > policy.max_auto_reversibility
        && plan.authority.approval.is_none()
    {
        escalate(ReadinessVerdict::RequireApproval);
        rules.push(PolicyRuleResult {
            rule_id: "reversibility.approval_gate".into(),
            outcome: "REQUIRE_APPROVAL".into(),
            detail: format!(
                "effective reversibility {} exceeds auto threshold {} without approval",
                report.blast_radius.irreversibility.code(),
                policy.max_auto_reversibility.code()
            ),
        });
    }

    if policy.require_approval_for_trust_boundary
        && report
            .findings
            .iter()
            .any(|f| f.kind == FindingKind::TrustBoundaryCrossing)
        && plan.authority.approval.is_none()
    {
        escalate(ReadinessVerdict::RequireApproval);
        rules.push(PolicyRuleResult {
            rule_id: "boundary.approval_gate".into(),
            outcome: "REQUIRE_APPROVAL".into(),
            detail: "trust boundary crossing requires explicit approval".into(),
        });
    }

    for act in &plan.actions {
        for eff in &act.effects {
            if policy.approval_required_effects.contains(&eff.kind)
                && plan.authority.approval.is_none()
            {
                escalate(ReadinessVerdict::RequireApproval);
                rules.push(PolicyRuleResult {
                    rule_id: "effect.approval_gate".into(),
                    outcome: "REQUIRE_APPROVAL".into(),
                    detail: format!(
                        "action '{}' effect '{}' requires explicit approval",
                        act.id,
                        eff.kind.as_str()
                    ),
                });
            }
        }
    }

    if rules.is_empty() {
        rules.push(PolicyRuleResult {
            rule_id: "policy.baseline".into(),
            outcome: "PASS".into(),
            detail: "all configured policy checks satisfied".into(),
        });
    }

    PolicyDecision {
        policy_id: policy.id.clone(),
        policy_version: policy.version,
        plan_id: plan.id.clone(),
        plan_hash: report.plan_hash.clone(),
        verdict,
        rules,
    }
}

impl PolicyDecision {
    /// Deterministic text rendering.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "Policy Decision");
        let _ = writeln!(&mut out, "===============");
        let _ = writeln!(
            &mut out,
            "Policy  : {} (v{})",
            self.policy_id, self.policy_version
        );
        let _ = writeln!(&mut out, "Plan ID : {}", self.plan_id);
        let _ = writeln!(&mut out, "Hash    : {}", self.plan_hash);
        let _ = writeln!(&mut out, "Verdict : {}", self.verdict.as_str());
        let _ = writeln!(&mut out, "Rules ({}):", self.rules.len());
        for r in &self.rules {
            let _ = writeln!(&mut out, "  - [{}] {}: {}", r.outcome, r.rule_id, r.detail);
        }
        out
    }

    /// Deterministic JSON rendering.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::pretty();
        w.object(|o| {
            o.str("policy_id", &self.policy_id);
            o.u64("policy_version", self.policy_version);
            o.str("plan_id", &self.plan_id);
            o.str("plan_hash", &self.plan_hash);
            o.str("verdict", self.verdict.as_str());
            o.field("rules", |w| {
                w.array(|a| {
                    for r in &self.rules {
                        a.item(|w| {
                            w.object(|ro| {
                                ro.str("rule_id", &r.rule_id);
                                ro.str("outcome", &r.outcome);
                                ro.str("detail", &r.detail);
                            });
                        });
                    }
                });
            });
        });
        w.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cir_analyzer::analyze_plan;
    use cir_parser::parse_plan_yaml;

    #[test]
    fn custom_policy_forbids_target_prefix() {
        let yaml = r#"
schema_version: "0.1"
id: p1
intent: read prod db
authority:
  principal: bob
  scopes: [db:read]
actions:
  - id: r1
    effects:
      - kind: READ
        target: prod://ledger/accounts
        records: 1
"#;
        let policy_yaml = r#"
id: strict-prod
version: 3
forbidden_target_prefixes: [prod://]
"#;
        let plan = parse_plan_yaml(yaml).unwrap();
        let report = analyze_plan(&plan);
        let policy = parse_policy(policy_yaml).unwrap();
        let decision = evaluate_policy(&plan, &report, &policy);
        assert_eq!(decision.verdict, ReadinessVerdict::Deny);
    }
}
