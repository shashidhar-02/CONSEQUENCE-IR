//! Execution verification, outcome classification, reconciliation, and prediction-vs-actual delta calculation.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use cir_analyzer::{AnalysisReport, ReadinessVerdict};
use cir_ir::json::JsonWriter;
use cir_ir::{
    ActionObservation, IdempotencyMode, OutcomeState, Plan, PredictionDelta, VerificationLevel,
};

/// Verification outcome for a single action inside a plan.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionVerification {
    /// Action ID.
    pub action_id: String,
    /// Observed execution outcome state.
    pub outcome: OutcomeState,
    /// True if execution ran or potentially ran (`Succeeded`, `Partial`, `Indeterminate`, `EffectConfirmed`).
    pub executed: bool,
    /// True only when required verification levels and postconditions/evidence hold.
    pub verified: bool,
    /// True when outcome is `INDETERMINATE` or `PARTIAL` and external reconciliation is required.
    pub reconciliation_required: bool,
    /// Recommended retry/recovery guidance respecting idempotency semantics.
    pub recovery_guidance: String,
    /// Verification levels satisfied.
    pub levels_passed: Vec<VerificationLevel>,
    /// Verification failures or missing evidence diagnostics.
    pub failures: Vec<String>,
    /// Prediction vs. observed magnitude deltas.
    pub prediction_deltas: Vec<PredictionDelta>,
    /// Observed provider reference.
    pub provider_reference: Option<String>,
    /// Resource version observed before execution.
    pub before_resource_version: Option<u64>,
    /// Resource version observed after execution.
    pub after_resource_version: Option<u64>,
}

/// Plan-wide verification summary.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationReport {
    /// Plan ID.
    pub plan_id: String,
    /// Canonical plan hash.
    pub plan_hash: String,
    /// True only if every action is verified and no reconciliation is pending.
    pub all_verified: bool,
    /// True if any action requires reconciliation (`INDETERMINATE` / `PARTIAL`).
    pub reconciliation_required: bool,
    /// Per-action verification results.
    pub actions: Vec<ActionVerification>,
}

/// Deterministic reconciliation transition for indeterminate or partial execution states.
pub fn reconcile_outcome(current: OutcomeState, provider_confirmed: Option<bool>) -> OutcomeState {
    match (current, provider_confirmed) {
        (OutcomeState::Indeterminate | OutcomeState::Partial, Some(true)) => {
            OutcomeState::EffectConfirmed
        }
        (OutcomeState::Indeterminate | OutcomeState::Partial, Some(false)) => {
            OutcomeState::EffectRejected
        }
        _ => current,
    }
}

/// Verify runtime `ActionObservation` records against a `Plan` and its `AnalysisReport`.
///
/// Enforces the invariant that `executed = true` (`SUCCEEDED`) NEVER automatically implies
/// `verified = true`: postconditions, state transitions, and independent evidence must hold.
pub fn verify_execution(
    plan: &Plan,
    report: &AnalysisReport,
    observations: &[ActionObservation],
) -> VerificationReport {
    let obs_map: BTreeMap<&str, &ActionObservation> = observations
        .iter()
        .map(|o| (o.action_id.as_str(), o))
        .collect();

    let mut action_results = Vec::with_capacity(plan.actions.len());
    let policy_ok = !matches!(
        report.verdict,
        ReadinessVerdict::Deny | ReadinessVerdict::RevalidationRequired
    );

    for act in &plan.actions {
        let mut levels_passed = vec![VerificationLevel::Syntax, VerificationLevel::Semantic];
        if policy_ok {
            levels_passed.push(VerificationLevel::Policy);
            levels_passed.push(VerificationLevel::Precondition);
        }

        let Some(obs) = obs_map.get(act.id.as_str()).copied() else {
            action_results.push(ActionVerification {
                action_id: act.id.clone(),
                outcome: OutcomeState::NotAttempted,
                executed: false,
                verified: false,
                reconciliation_required: false,
                recovery_guidance: "action not yet attempted".into(),
                levels_passed,
                failures: vec!["no execution observation recorded".into()],
                prediction_deltas: Vec::new(),
                provider_reference: None,
                before_resource_version: None,
                after_resource_version: None,
            });
            continue;
        };

        let mut failures = Vec::new();
        let executed = obs.outcome.is_executed_or_uncertain();
        let mut reconciliation_required = false;

        match obs.outcome {
            OutcomeState::Succeeded | OutcomeState::EffectConfirmed => {
                levels_passed.push(VerificationLevel::Execution);
            }
            OutcomeState::Indeterminate => {
                reconciliation_required = true;
                failures.push(
                    "outcome is INDETERMINATE (timeout/lost response); cannot assume failure"
                        .into(),
                );
            }
            OutcomeState::Partial => {
                reconciliation_required = true;
                failures.push(
                    "outcome is PARTIAL; partial state mutation requires reconciliation".into(),
                );
            }
            OutcomeState::Failed | OutcomeState::EffectRejected => {
                failures.push(format!(
                    "execution did not succeed: {}",
                    obs.outcome.as_str()
                ));
            }
            OutcomeState::NotAttempted | OutcomeState::Pending | OutcomeState::Executing => {
                failures.push(format!("execution incomplete: {}", obs.outcome.as_str()));
            }
        }

        if let Some(err) = &obs.error {
            failures.push(format!("runtime error: {}", err));
        }

        // Check declared postconditions against satisfied_postconditions.
        let mut postconditions_ok = true;
        for req_pc in &act.postconditions {
            if !obs.satisfied_postconditions.contains(req_pc) {
                postconditions_ok = false;
                failures.push(format!("missing postcondition confirmation '{}'", req_pc));
            }
        }

        // For mutating actions, verify either explicit postconditions or state version advancement.
        let has_mutation = act.effects.iter().any(|e| e.kind.is_mutating_or_external());
        let state_advanced = match (obs.before_resource_version, obs.after_resource_version) {
            (Some(b), Some(a)) => a > b,
            _ => false,
        };

        if matches!(
            obs.outcome,
            OutcomeState::Succeeded | OutcomeState::EffectConfirmed
        ) && postconditions_ok
            && (!act.postconditions.is_empty()
                || !has_mutation
                || state_advanced
                || !obs.evidence.is_empty())
        {
            levels_passed.push(VerificationLevel::Postcondition);
        } else if matches!(
            obs.outcome,
            OutcomeState::Succeeded | OutcomeState::EffectConfirmed
        ) && postconditions_ok
        {
            failures.push(
                "executed=true but verified=false: no postcondition confirmation, version delta, or external evidence provided".into(),
            );
        }

        if !obs.evidence.is_empty()
            && matches!(
                obs.outcome,
                OutcomeState::Succeeded | OutcomeState::EffectConfirmed
            )
        {
            levels_passed.push(VerificationLevel::Evidence);
        } else if matches!(
            obs.outcome,
            OutcomeState::Succeeded | OutcomeState::EffectConfirmed
        ) && has_mutation
        {
            failures.push("no independent evidence artifacts recorded".into());
        }

        let prediction_deltas = compute_prediction_deltas(act, obs);

        let recovery_guidance = if reconciliation_required {
            match act.idempotency.mode {
                IdempotencyMode::SafeRetry => {
                    if let Some(key) = &act.idempotency.key_spec {
                        format!("safe_retry permitted using idempotency key '{}'", key)
                    } else {
                        "safe_retry declared, verify idempotency key before replay".into()
                    }
                }
                IdempotencyMode::ConditionalRetry => {
                    "reconcile against provider reference before conditional retry".into()
                }
                IdempotencyMode::UnsafeRetry | IdempotencyMode::UnknownRetry => {
                    "DO NOT blind-retry: reconcile external provider state first".into()
                }
            }
        } else if obs.outcome == OutcomeState::Failed {
            "definitive failure before commit; safe to abort or evaluate retry".into()
        } else {
            "none".into()
        };

        let verified = policy_ok
            && failures.is_empty()
            && levels_passed.contains(&VerificationLevel::Execution)
            && levels_passed.contains(&VerificationLevel::Postcondition)
            && (!has_mutation || levels_passed.contains(&VerificationLevel::Evidence));

        action_results.push(ActionVerification {
            action_id: act.id.clone(),
            outcome: obs.outcome,
            executed,
            verified,
            reconciliation_required,
            recovery_guidance,
            levels_passed,
            failures,
            prediction_deltas,
            provider_reference: obs.provider_reference.clone(),
            before_resource_version: obs.before_resource_version,
            after_resource_version: obs.after_resource_version,
        });
    }

    let all_verified = !action_results.is_empty() && action_results.iter().all(|a| a.verified);
    let reconciliation_required = action_results.iter().any(|a| a.reconciliation_required);

    VerificationReport {
        plan_id: plan.id.clone(),
        plan_hash: report.plan_hash.clone(),
        all_verified,
        reconciliation_required,
        actions: action_results,
    }
}

fn compute_prediction_deltas(
    act: &cir_ir::Action,
    obs: &ActionObservation,
) -> Vec<PredictionDelta> {
    let pred_money: f64 = act.effects.iter().map(|e| e.magnitude.amount).sum();
    let obs_money: f64 = obs.observed_effects.iter().map(|e| e.amount).sum();
    let pred_records: u64 = act.effects.iter().map(|e| e.magnitude.records).sum();
    let obs_records: u64 = obs.observed_effects.iter().map(|e| e.records).sum();
    let pred_egress: f64 = act.effects.iter().map(|e| e.magnitude.egress_mb).sum();
    let obs_egress: f64 = obs.observed_effects.iter().map(|e| e.egress_mb).sum();

    let mut deltas = Vec::new();
    if pred_money > 0.0 || obs_money > 0.0 {
        deltas.push(make_delta("money", pred_money, obs_money));
    }
    if pred_records > 0 || obs_records > 0 {
        deltas.push(make_delta(
            "records",
            pred_records as f64,
            obs_records as f64,
        ));
    }
    if pred_egress > 0.0 || obs_egress > 0.0 {
        deltas.push(make_delta("egress_mb", pred_egress, obs_egress));
    }
    deltas
}

fn make_delta(metric: &str, predicted: f64, observed: f64) -> PredictionDelta {
    let delta = observed - predicted;
    let delta_percent = if predicted.abs() > f64::EPSILON {
        Some((delta / predicted) * 100.0)
    } else {
        None
    };
    PredictionDelta {
        metric: metric.to_string(),
        predicted,
        observed,
        delta,
        delta_percent,
    }
}

impl VerificationReport {
    /// Render deterministic text report.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(&mut out, "Consequence-IR Verification Report");
        let _ = writeln!(&mut out, "================================");
        let _ = writeln!(&mut out, "Plan ID                : {}", self.plan_id);
        let _ = writeln!(&mut out, "Plan Hash              : {}", self.plan_hash);
        let _ = writeln!(&mut out, "All Verified           : {}", self.all_verified);
        let _ = writeln!(
            &mut out,
            "Reconciliation Required: {}",
            self.reconciliation_required
        );
        let _ = writeln!(&mut out);
        for a in &self.actions {
            let _ = writeln!(
                &mut out,
                "  - {} outcome={} executed={} verified={} reconcile={}",
                a.action_id,
                a.outcome.as_str(),
                a.executed,
                a.verified,
                a.reconciliation_required
            );
            if let Some(pref) = &a.provider_reference {
                let _ = writeln!(&mut out, "      provider_ref: {}", pref);
            }
            for d in &a.prediction_deltas {
                let pct = d
                    .delta_percent
                    .map(|p| format!(" ({:+.1}%)", p))
                    .unwrap_or_default();
                let _ = writeln!(
                    &mut out,
                    "      delta[{}]: predicted={:.2} observed={:.2} diff={:+.2}{}",
                    d.metric, d.predicted, d.observed, d.delta, pct
                );
            }
            if !a.failures.is_empty() {
                for f in &a.failures {
                    let _ = writeln!(&mut out, "      issue: {}", f);
                }
            }
            if a.recovery_guidance != "none" {
                let _ = writeln!(&mut out, "      guidance: {}", a.recovery_guidance);
            }
        }
        out
    }

    /// Render deterministic JSON verification report.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::pretty();
        w.object(|o| {
            o.str("plan_id", &self.plan_id);
            o.str("plan_hash", &self.plan_hash);
            o.bool("all_verified", self.all_verified);
            o.bool("reconciliation_required", self.reconciliation_required);
            o.field("actions", |w| {
                w.array(|arr| {
                    for a in &self.actions {
                        arr.item(|w| {
                            w.object(|ao| {
                                ao.str("action_id", &a.action_id);
                                ao.str("outcome", a.outcome.as_str());
                                ao.bool("executed", a.executed);
                                ao.bool("verified", a.verified);
                                ao.bool("reconciliation_required", a.reconciliation_required);
                                ao.str("recovery_guidance", &a.recovery_guidance);
                                ao.opt_str("provider_reference", a.provider_reference.as_deref());
                                ao.field("levels_passed", |w| {
                                    w.array(|la| {
                                        for lv in &a.levels_passed {
                                            la.str(lv.as_str());
                                        }
                                    });
                                });
                                ao.field("prediction_deltas", |w| {
                                    w.array(|da| {
                                        for d in &a.prediction_deltas {
                                            da.item(|w| {
                                                w.object(|do_| {
                                                    do_.str("metric", &d.metric);
                                                    do_.f64("predicted", d.predicted);
                                                    do_.f64("observed", d.observed);
                                                    do_.f64("delta", d.delta);
                                                });
                                            });
                                        }
                                    });
                                });
                                ao.field("failures", |w| {
                                    w.array(|fa| {
                                        for f in &a.failures {
                                            fa.str(f);
                                        }
                                    });
                                });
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
    use cir_ir::{EffectKind, ObservedEffect};
    use cir_parser::parse_plan_yaml;

    #[test]
    fn executed_true_without_evidence_is_not_verified() {
        let yaml = r#"
schema_version: "0.1"
id: verify-gap
intent: refund
authority:
  principal: alice
  approval: CHG-1
actions:
  - id: refund
    reversibility: R3
    effects:
      - kind: MONEY_TRANSFER
        target: ledger://main
        amount: 100.0
        currency: USD
"#;
        let plan = parse_plan_yaml(yaml).unwrap();
        let report = analyze_plan(&plan);
        let obs = vec![ActionObservation {
            action_id: "refund".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("txn_1".into()),
            before_resource_version: None,
            after_resource_version: None,
            observed_effects: vec![ObservedEffect {
                kind: EffectKind::MoneyTransfer,
                target: "ledger://main".into(),
                amount: 117.0,
                currency: Some("USD".into()),
                records: 0,
                egress_mb: 0.0,
                messages: 0,
            }],
            evidence: vec![],
            satisfied_postconditions: vec![],
            error: None,
            otel_trace_id: None,
            otel_span_id: None,
            timestamp: "2026-12-15T00:00:00Z".into(),
        }];

        let vr = verify_execution(&plan, &report, &obs);
        assert!(vr.actions[0].executed);
        assert!(!vr.actions[0].verified);
        assert!(!vr.all_verified);
        assert_eq!(vr.actions[0].prediction_deltas[0].delta, 17.0);
    }

    #[test]
    fn timeout_maps_to_indeterminate_and_reconciles() {
        assert_eq!(
            reconcile_outcome(OutcomeState::Indeterminate, Some(true)),
            OutcomeState::EffectConfirmed
        );
        assert_eq!(
            reconcile_outcome(OutcomeState::Indeterminate, Some(false)),
            OutcomeState::EffectRejected
        );
    }
}
