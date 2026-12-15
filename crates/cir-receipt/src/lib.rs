//! Portable, tamper-evident Consequence Receipt generation and digest verification.

use cir_analyzer::AnalysisReport;
use cir_ir::hash::sha256_hex;
use cir_ir::json::JsonWriter;
use cir_ir::{Action, ActionObservation, OutcomeState, Plan, PredictionDelta, SPEC_VERSION};
use cir_parser::parse_json;
use cir_parser::yaml::YamlValue;
use cir_verifier::{ActionVerification, VerificationReport};

/// Portable Consequence Receipt answering who acted, intent, authority, predictions,
/// execution, observations, and verification result (Section 30).
#[derive(Debug, Clone, PartialEq)]
pub struct ConsequenceReceipt {
    /// Spec version.
    pub spec_version: String,
    /// Plan ID.
    pub plan_id: String,
    /// Canonical plan SHA-256 hash.
    pub plan_hash: String,
    /// Action ID.
    pub action_id: String,
    /// Canonical action SHA-256 hash.
    pub action_hash: String,
    /// Accountable principal.
    pub principal: String,
    /// Optional delegated agent.
    pub agent: Option<String>,
    /// Authority scopes and approval summary.
    pub authority_scopes: Vec<String>,
    /// Approval reference if present.
    pub approval: Option<String>,
    /// State version observed before execution.
    pub before_state_version: Option<u64>,
    /// State version observed after execution.
    pub after_state_version: Option<u64>,
    /// Policy version bound at authorization/verification.
    pub policy_version: Option<u64>,
    /// Predicted effects summary (`kind@target`).
    pub predicted_effects: Vec<String>,
    /// Observed effects summary (`kind@target`).
    pub observed_effects: Vec<String>,
    /// Execution evidence artifact references.
    pub execution_evidence: Vec<String>,
    /// Quantitative prediction vs. actual deltas.
    pub prediction_deltas: Vec<PredictionDelta>,
    /// Execution outcome classification.
    pub outcome: OutcomeState,
    /// Verification boolean (distinct from executed).
    pub verified: bool,
    /// External provider transaction/request reference.
    pub provider_reference: Option<String>,
    /// OpenTelemetry trace correlation ID.
    pub otel_trace_id: Option<String>,
    /// OpenTelemetry span correlation ID.
    pub otel_span_id: Option<String>,
    /// Timestamp (ISO-8601).
    pub timestamp: String,
    /// SHA-256 cryptographic digest over canonical receipt payload.
    pub cryptographic_digest: String,
}

/// Issue portable `ConsequenceReceipt` records for all actions in a verified plan.
pub fn issue_receipts(
    plan: &Plan,
    report: &AnalysisReport,
    verification: &VerificationReport,
    observations: &[ActionObservation],
    policy_version: Option<u64>,
) -> Vec<ConsequenceReceipt> {
    let mut receipts = Vec::with_capacity(plan.actions.len());
    for act in &plan.actions {
        let obs = observations.iter().find(|o| o.action_id == act.id);
        let ver = verification.actions.iter().find(|v| v.action_id == act.id);
        receipts.push(build_receipt(plan, report, act, obs, ver, policy_version));
    }
    receipts
}

fn build_receipt(
    plan: &Plan,
    report: &AnalysisReport,
    act: &Action,
    obs: Option<&ActionObservation>,
    ver: Option<&ActionVerification>,
    policy_version: Option<u64>,
) -> ConsequenceReceipt {
    let auth = act.authority.as_ref().unwrap_or(&plan.authority);
    let mut scopes = auth.scopes.clone();
    scopes.sort();

    let predicted_effects: Vec<String> = act
        .effects
        .iter()
        .map(|e| format!("{}@{}", e.kind.as_str(), e.target))
        .collect();

    let observed_effects: Vec<String> = obs
        .map(|o| {
            o.observed_effects
                .iter()
                .map(|e| format!("{}@{}", e.kind.as_str(), e.target))
                .collect()
        })
        .unwrap_or_default();

    let mut r = ConsequenceReceipt {
        spec_version: SPEC_VERSION.to_string(),
        plan_id: plan.id.clone(),
        plan_hash: report.plan_hash.clone(),
        action_id: act.id.clone(),
        action_hash: act.canonical_hash(),
        principal: auth.principal.clone(),
        agent: auth.delegate.clone(),
        authority_scopes: scopes,
        approval: auth.approval.clone(),
        before_state_version: obs.and_then(|o| o.before_resource_version),
        after_state_version: obs.and_then(|o| o.after_resource_version),
        policy_version: policy_version.or_else(|| {
            plan.freshness
                .as_ref()
                .and_then(|f| f.current_policy_version.or(f.authorized_policy_version))
        }),
        predicted_effects,
        observed_effects,
        execution_evidence: obs.map(|o| o.evidence.clone()).unwrap_or_default(),
        prediction_deltas: ver.map(|v| v.prediction_deltas.clone()).unwrap_or_default(),
        outcome: ver.map(|v| v.outcome).unwrap_or(OutcomeState::NotAttempted),
        verified: ver.is_some_and(|v| v.verified),
        provider_reference: obs.and_then(|o| o.provider_reference.clone()),
        otel_trace_id: obs.and_then(|o| o.otel_trace_id.clone()),
        otel_span_id: obs.and_then(|o| o.otel_span_id.clone()),
        timestamp: obs
            .map(|o| o.timestamp.clone())
            .unwrap_or_else(|| "1970-01-01T00:00:00Z".into()),
        cryptographic_digest: String::new(),
    };
    r.cryptographic_digest = r.compute_digest();
    r
}

impl ConsequenceReceipt {
    /// Canonical JSON representation of the receipt body (excluding `cryptographic_digest`).
    pub fn canonical_body_json(&self) -> String {
        let mut w = JsonWriter::compact();
        self.write_fields(&mut w, false);
        w.finish()
    }

    /// Compute SHA-256 digest over canonical receipt body.
    pub fn compute_digest(&self) -> String {
        sha256_hex(self.canonical_body_json().as_bytes())
    }

    /// Verify that `cryptographic_digest` matches the canonical body hash.
    pub fn verify_digest(&self) -> bool {
        !self.cryptographic_digest.is_empty() && self.cryptographic_digest == self.compute_digest()
    }

    /// Serialize full receipt (including digest) as deterministic pretty JSON.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::pretty();
        self.write_fields(&mut w, true);
        w.finish()
    }

    fn write_fields(&self, w: &mut JsonWriter, include_digest: bool) {
        w.object(|o| {
            o.str("spec_version", &self.spec_version);
            o.str("plan_id", &self.plan_id);
            o.str("plan_hash", &self.plan_hash);
            o.str("action_id", &self.action_id);
            o.str("action_hash", &self.action_hash);
            o.str("principal", &self.principal);
            o.opt_str("agent", self.agent.as_deref());
            o.field("authority_scopes", |w| {
                w.array(|a| {
                    for s in &self.authority_scopes {
                        a.str(s);
                    }
                });
            });
            o.opt_str("approval", self.approval.as_deref());
            o.field("before_state_version", |w| {
                match self.before_state_version {
                    Some(v) => w.u64(v),
                    None => w.raw("null"),
                }
            });
            o.field("after_state_version", |w| match self.after_state_version {
                Some(v) => w.u64(v),
                None => w.raw("null"),
            });
            o.field("policy_version", |w| match self.policy_version {
                Some(v) => w.u64(v),
                None => w.raw("null"),
            });
            o.field("predicted_effects", |w| {
                w.array(|a| {
                    for e in &self.predicted_effects {
                        a.str(e);
                    }
                });
            });
            o.field("observed_effects", |w| {
                w.array(|a| {
                    for e in &self.observed_effects {
                        a.str(e);
                    }
                });
            });
            o.field("execution_evidence", |w| {
                w.array(|a| {
                    for ev in &self.execution_evidence {
                        a.str(ev);
                    }
                });
            });
            o.field("prediction_deltas", |w| {
                w.array(|a| {
                    for d in &self.prediction_deltas {
                        a.item(|w| {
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
            o.str("outcome", self.outcome.as_str());
            o.bool("verified", self.verified);
            o.opt_str("provider_reference", self.provider_reference.as_deref());
            o.opt_str("otel_trace_id", self.otel_trace_id.as_deref());
            o.opt_str("otel_span_id", self.otel_span_id.as_deref());
            o.str("timestamp", &self.timestamp);
            if include_digest {
                o.str("cryptographic_digest", &self.cryptographic_digest);
            }
        });
    }
}

/// Verify a serialized JSON receipt bundle (`receipts: [...]` or single receipt object) against tamper.
pub fn verify_receipts_json(input: &str) -> Result<bool, String> {
    let val = parse_json(input).map_err(|e| e.to_string())?;
    match &val {
        YamlValue::Seq(items) => {
            for it in items {
                if !verify_single_receipt_value(it)? {
                    return Ok(false);
                }
            }
            Ok(!items.is_empty())
        }
        YamlValue::Map(m) => {
            if let Some(YamlValue::Seq(items)) = m.get("receipts") {
                for it in items {
                    if !verify_single_receipt_value(it)? {
                        return Ok(false);
                    }
                }
                Ok(!items.is_empty())
            } else {
                verify_single_receipt_value(&val)
            }
        }
        _ => Err("expected JSON receipt object or array".into()),
    }
}

fn verify_single_receipt_value(val: &YamlValue) -> Result<bool, String> {
    let m = match val {
        YamlValue::Map(m) => m,
        _ => return Err("receipt entry must be JSON object".into()),
    };
    let digest = match m.get("cryptographic_digest") {
        Some(YamlValue::Str(s)) => s.clone(),
        _ => return Err("missing 'cryptographic_digest'".into()),
    };
    let r = ConsequenceReceipt {
        spec_version: get_req_str(m, "spec_version")?,
        plan_id: get_req_str(m, "plan_id")?,
        plan_hash: get_req_str(m, "plan_hash")?,
        action_id: get_req_str(m, "action_id")?,
        action_hash: get_req_str(m, "action_hash")?,
        principal: get_req_str(m, "principal")?,
        agent: get_opt_str(m, "agent"),
        authority_scopes: get_str_vec(m, "authority_scopes"),
        approval: get_opt_str(m, "approval"),
        before_state_version: get_opt_u64(m, "before_state_version"),
        after_state_version: get_opt_u64(m, "after_state_version"),
        policy_version: get_opt_u64(m, "policy_version"),
        predicted_effects: get_str_vec(m, "predicted_effects"),
        observed_effects: get_str_vec(m, "observed_effects"),
        execution_evidence: get_str_vec(m, "execution_evidence"),
        prediction_deltas: get_deltas(m),
        outcome: OutcomeState::parse(&get_req_str(m, "outcome")?)?,
        verified: matches!(m.get("verified"), Some(YamlValue::Bool(true))),
        provider_reference: get_opt_str(m, "provider_reference"),
        otel_trace_id: get_opt_str(m, "otel_trace_id"),
        otel_span_id: get_opt_str(m, "otel_span_id"),
        timestamp: get_req_str(m, "timestamp")?,
        cryptographic_digest: digest,
    };
    Ok(r.verify_digest())
}

fn get_req_str(
    m: &std::collections::BTreeMap<String, YamlValue>,
    k: &str,
) -> Result<String, String> {
    match m.get(k) {
        Some(YamlValue::Str(s)) => Ok(s.clone()),
        _ => Err(format!("missing string field '{}'", k)),
    }
}

fn get_opt_str(m: &std::collections::BTreeMap<String, YamlValue>, k: &str) -> Option<String> {
    match m.get(k) {
        Some(YamlValue::Str(s)) => Some(s.clone()),
        _ => None,
    }
}

fn get_opt_u64(m: &std::collections::BTreeMap<String, YamlValue>, k: &str) -> Option<u64> {
    match m.get(k) {
        Some(YamlValue::Int(i)) if *i >= 0 => Some(*i as u64),
        _ => None,
    }
}

fn get_str_vec(m: &std::collections::BTreeMap<String, YamlValue>, k: &str) -> Vec<String> {
    match m.get(k) {
        Some(YamlValue::Seq(items)) => items
            .iter()
            .filter_map(|v| match v {
                YamlValue::Str(s) => Some(s.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn get_deltas(m: &std::collections::BTreeMap<String, YamlValue>) -> Vec<PredictionDelta> {
    let mut out = Vec::new();
    if let Some(YamlValue::Seq(items)) = m.get("prediction_deltas") {
        for it in items {
            if let YamlValue::Map(dm) = it {
                let metric = get_opt_str(dm, "metric").unwrap_or_default();
                let predicted = get_num(dm, "predicted").unwrap_or(0.0);
                let observed = get_num(dm, "observed").unwrap_or(0.0);
                let delta = get_num(dm, "delta").unwrap_or(observed - predicted);
                out.push(PredictionDelta {
                    metric,
                    predicted,
                    observed,
                    delta,
                    delta_percent: None,
                });
            }
        }
    }
    out
}

fn get_num(m: &std::collections::BTreeMap<String, YamlValue>, k: &str) -> Option<f64> {
    match m.get(k) {
        Some(YamlValue::Int(i)) => Some(*i as f64),
        Some(YamlValue::Float(f)) => Some(*f),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cir_analyzer::analyze_plan;
    use cir_ir::ObservedEffect;
    use cir_parser::parse_plan_yaml;
    use cir_verifier::verify_execution;

    #[test]
    fn receipt_digest_detects_tampering() {
        let yaml = r#"
schema_version: "0.1"
id: rct-plan
intent: update config
authority:
  principal: sre
  approval: CAB-9
actions:
  - id: upd
    reversibility: R2
    postconditions: [config_updated]
    effects:
      - kind: UPDATE
        target: cfg://app
        records: 1
"#;
        let plan = parse_plan_yaml(yaml).unwrap();
        let report = analyze_plan(&plan);
        let obs = vec![ActionObservation {
            action_id: "upd".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("rev-42".into()),
            before_resource_version: Some(1),
            after_resource_version: Some(2),
            observed_effects: vec![ObservedEffect {
                kind: cir_ir::EffectKind::Update,
                target: "cfg://app".into(),
                amount: 0.0,
                currency: None,
                records: 1,
                egress_mb: 0.0,
                messages: 0,
            }],
            evidence: vec!["audit://rev-42".into()],
            satisfied_postconditions: vec!["config_updated".into()],
            error: None,
            otel_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
            otel_span_id: Some("00f067aa0ba902b7".into()),
            timestamp: "2026-12-15T12:00:00Z".into(),
        }];
        let vr = verify_execution(&plan, &report, &obs);
        let receipts = issue_receipts(&plan, &report, &vr, &obs, Some(1));
        assert!(receipts[0].verified);
        assert!(receipts[0].verify_digest());

        let json = receipts[0].to_json();
        assert!(verify_receipts_json(&json).unwrap());

        let tampered = json.replace("\"verified\": true", "\"verified\": false");
        assert!(!verify_receipts_json(&tampered).unwrap());
    }
}
