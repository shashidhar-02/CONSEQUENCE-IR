//! OpenTelemetry-aligned trace and span correlation for Consequence-IR.
//!
//! Uses `gen_ai.*` semantic conventions for agent/tool correlation and `cir.*`
//! attributes for semantic action/receipt binding, strictly excluding business
//! data and PII payloads (Section 23).

use std::collections::BTreeMap;

use cir_ir::json::JsonWriter;
use cir_ir::{Action, Plan};
use cir_receipt::ConsequenceReceipt;

/// OpenTelemetry-compatible span attribute record (non-PII operational telemetry only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtelSpanRecord {
    /// Span name (`execute_tool <name>`).
    pub name: String,
    /// Trace ID (hex).
    pub trace_id: String,
    /// Span ID (hex).
    pub span_id: String,
    /// Flat attribute dictionary using OTel `gen_ai.*` and `cir.*` keys.
    pub attributes: BTreeMap<String, String>,
}

/// Build OpenTelemetry span correlation records from a plan and issued receipts.
///
/// Business fields (`intent`, customer identifiers, financial payloads) are never
/// copied into telemetry attributes.
pub fn build_otel_spans(plan: &Plan, receipts: &[ConsequenceReceipt]) -> Vec<OtelSpanRecord> {
    let mut out = Vec::with_capacity(plan.actions.len());
    for (idx, act) in plan.actions.iter().enumerate() {
        let receipt = receipts.iter().find(|r| r.action_id == act.id);
        out.push(span_for_action(plan, act, receipt, idx));
    }
    out
}

fn span_for_action(
    plan: &Plan,
    act: &Action,
    receipt: Option<&ConsequenceReceipt>,
    idx: usize,
) -> OtelSpanRecord {
    let trace_id = receipt
        .and_then(|r| r.otel_trace_id.clone())
        .unwrap_or_else(|| plan.canonical_hash()[..32].to_string());
    let span_id = receipt
        .and_then(|r| r.otel_span_id.clone())
        .unwrap_or_else(|| {
            let ah = act.canonical_hash();
            format!("{}{:02x}", &ah[..14], idx & 0xff)
        });

    let mut attrs = BTreeMap::new();
    attrs.insert("gen_ai.operation.name".into(), "execute_tool".into());
    attrs.insert("gen_ai.tool.name".into(), act.name.clone());
    attrs.insert("gen_ai.tool.call.id".into(), act.id.clone());
    if let Some(agent) = &plan.authority.delegate {
        attrs.insert("gen_ai.agent.name".into(), agent.clone());
    }
    attrs.insert("cir.plan.id".into(), plan.id.clone());
    attrs.insert("cir.plan.hash".into(), plan.canonical_hash());
    attrs.insert("cir.action.id".into(), act.id.clone());
    attrs.insert("cir.action.hash".into(), act.canonical_hash());
    attrs.insert("cir.reversibility".into(), act.reversibility.code().into());
    if let Some(r) = receipt {
        attrs.insert("cir.outcome".into(), r.outcome.as_str().into());
        attrs.insert("cir.verified".into(), r.verified.to_string());
        attrs.insert("cir.receipt.digest".into(), r.cryptographic_digest.clone());
    }

    OtelSpanRecord {
        name: format!("execute_tool {}", act.name),
        trace_id,
        span_id,
        attributes: attrs,
    }
}

/// Render OTel span records as deterministic JSON.
pub fn spans_to_json(spans: &[OtelSpanRecord]) -> String {
    let mut w = JsonWriter::pretty();
    w.array(|a| {
        for sp in spans {
            a.item(|w| {
                w.object(|o| {
                    o.str("name", &sp.name);
                    o.str("trace_id", &sp.trace_id);
                    o.str("span_id", &sp.span_id);
                    o.field("attributes", |w| {
                        w.object(|ao| {
                            for (k, v) in &sp.attributes {
                                ao.str(k, v);
                            }
                        });
                    });
                });
            });
        }
    });
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cir_parser::parse_plan_yaml;

    #[test]
    fn omits_business_intent_from_telemetry() {
        let yaml = r#"
schema_version: "0.1"
id: obs-1
intent: SECRET_CUSTOMER_SSN_12345
authority:
  principal: alice
  delegate: support-bot
actions:
  - id: lookup
    effects:
      - kind: READ
        target: db://customers
        records: 1
"#;
        let plan = parse_plan_yaml(yaml).unwrap();
        let spans = build_otel_spans(&plan, &[]);
        let json = spans_to_json(&spans);
        assert!(!json.contains("SECRET_CUSTOMER_SSN_12345"));
        assert!(json.contains("gen_ai.operation.name"));
        assert!(json.contains("cir.action.hash"));
    }
}
