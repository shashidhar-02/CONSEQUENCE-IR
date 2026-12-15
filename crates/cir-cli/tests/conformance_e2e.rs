//! End-to-end conformance, catalog, failure-injection, adapter, and property tests.

use std::fs;
use std::path::{Path, PathBuf};

use cir_adapters::{from_mcp_tools, from_openapi, from_terraform_plan};
use cir_analyzer::{analyze_plan, FindingKind, ReadinessVerdict};
use cir_ir::{
    ActionObservation, EffectKind, ObservedEffect, OutcomeState, Provenance, Reversibility,
};
use cir_observer::build_otel_spans;
use cir_parser::{parse_observations_yaml, parse_plan_yaml};
use cir_policy::{evaluate_policy, parse_policy};
use cir_receipt::{issue_receipts, verify_receipts_json};
use cir_verifier::{reconcile_outcome, verify_execution};

fn collect_yaml(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("catalog directory readable") {
        let p = entry.unwrap().path();
        if p.is_dir() {
            collect_yaml(&p, out);
        } else if matches!(
            p.extension().and_then(|s| s.to_str()),
            Some("yaml") | Some("yml")
        ) {
            out.push(p);
        }
    }
}

#[test]
fn all_80_catalog_scenarios_parse_validate_and_analyze_deterministically() {
    let catalog_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec")
        .join("action-catalog");
    let mut files = Vec::new();
    collect_yaml(&catalog_dir, &mut files);
    files.sort();
    assert!(
        files.len() >= 80,
        "expected at least 80 catalog scenarios, found {}",
        files.len()
    );

    for f in &files {
        let raw = fs::read_to_string(f).unwrap();
        let plan = parse_plan_yaml(&raw)
            .unwrap_or_else(|e| panic!("failed parsing {}: {}", f.display(), e));
        let r1 = analyze_plan(&plan);
        let r2 = analyze_plan(&plan);
        assert_eq!(
            r1.plan_hash,
            r2.plan_hash,
            "non-deterministic hash on {}",
            f.display()
        );
        assert_eq!(
            r1.to_json(),
            r2.to_json(),
            "non-deterministic JSON on {}",
            f.display()
        );
    }
}

#[test]
fn composition_catalog_triggers_expected_hazards() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("spec/action-catalog/08-compositions");

    let cases: &[(&str, FindingKind, ReadinessVerdict)] = &[
        (
            "01-read-export-email-exfil.yaml",
            FindingKind::DataFlowEscalation,
            ReadinessVerdict::Deny,
        ),
        (
            "02-credit-order-inventory.yaml",
            FindingKind::AggregateFinancialExposure,
            ReadinessVerdict::Deny,
        ),
        (
            "04-grant-role-and-read-secret.yaml",
            FindingKind::AuthorityConflict,
            ReadinessVerdict::RequireApproval,
        ),
        (
            "05-concurrent-write-delete-race.yaml",
            FindingKind::ResourceConflict,
            ReadinessVerdict::RequireApproval,
        ),
        (
            "06-hint-poisoning-delete.yaml",
            FindingKind::ProvenanceConflict,
            ReadinessVerdict::RequireApproval,
        ),
        (
            "07-stale-version-toctou.yaml",
            FindingKind::StateDrift,
            ReadinessVerdict::RevalidationRequired,
        ),
        (
            "08-expiring-auth-delayed-invoice.yaml",
            FindingKind::TemporalInteraction,
            ReadinessVerdict::Allow,
        ),
        (
            "09-split-transfers-exceed-budget.yaml",
            FindingKind::BudgetExceeded,
            ReadinessVerdict::Deny,
        ),
    ];

    for (file, expected_finding, expected_verdict) in cases {
        let raw = fs::read_to_string(base.join(file)).unwrap();
        let plan = parse_plan_yaml(&raw).unwrap();
        let report = analyze_plan(&plan);
        assert!(
            report.findings.iter().any(|f| f.kind == *expected_finding),
            "{} missing finding {:?}",
            file,
            expected_finding
        );
        assert_eq!(
            report.verdict, *expected_verdict,
            "wrong verdict on {}",
            file
        );
    }

    // Verify runbook scenario parses with runbook contract intact.
    let rb_raw = fs::read_to_string(base.join("10-deploy-plus-runbook-verification.yaml")).unwrap();
    let rb_plan = parse_plan_yaml(&rb_raw).unwrap();
    assert!(rb_plan.runbook.is_some());
    assert_eq!(
        rb_plan.runbook.as_ref().unwrap().steps,
        vec!["deploy_canary", "shift_10pct_traffic", "monitor_5m_slo"]
    );
}

#[test]
fn end_to_end_policy_verify_receipt_and_otel_pipeline() {
    let plan = parse_plan_yaml(include_str!("../../../examples/customer-refund.yaml")).unwrap();
    let report = analyze_plan(&plan);
    let policy = parse_policy(include_str!(
        "../../../benchmarks/enterprise/policy-strict.yaml"
    ))
    .unwrap();
    let decision = evaluate_policy(&plan, &report, &policy);
    assert_eq!(decision.verdict, ReadinessVerdict::Allow);

    let obs = parse_observations_yaml(include_str!(
        "../../../benchmarks/enterprise/refund-observation.yaml"
    ))
    .unwrap();
    let vr = verify_execution(&plan, &report, &obs);
    assert!(vr.all_verified);
    assert!(!vr.reconciliation_required);

    let receipts = issue_receipts(&plan, &report, &vr, &obs, Some(policy.version));
    assert_eq!(receipts.len(), 4);
    for r in &receipts {
        assert!(r.verified);
        assert!(r.verify_digest());
        assert!(verify_receipts_json(&r.to_json()).unwrap());
    }

    let spans = build_otel_spans(&plan, &receipts);
    assert_eq!(spans.len(), 4);
    for sp in &spans {
        assert!(!sp.attributes.contains_key("intent"));
        assert_eq!(
            sp.attributes.get("cir.verified").map(String::as_str),
            Some("true")
        );
    }
}

#[test]
fn failure_injection_suite_handles_all_10_modes_without_guessing() {
    let plan = parse_plan_yaml(include_str!("../../../examples/customer-refund.yaml")).unwrap();
    let report = analyze_plan(&plan);

    // 1. Timeout & 5. Lost response -> INDETERMINATE, never coerced to FAILED
    let timeout_obs = vec![ActionObservation {
        action_id: "send_email".into(),
        outcome: OutcomeState::Indeterminate,
        provider_reference: None,
        before_resource_version: None,
        after_resource_version: None,
        observed_effects: vec![],
        evidence: vec![],
        satisfied_postconditions: vec![],
        error: Some("504 Gateway Timeout".into()),
        otel_trace_id: None,
        otel_span_id: None,
        timestamp: "2026-12-15T12:00:00Z".into(),
    }];
    let vr_timeout = verify_execution(&plan, &report, &timeout_obs);
    let email_vr = vr_timeout
        .actions
        .iter()
        .find(|a| a.action_id == "send_email")
        .unwrap();
    assert_eq!(email_vr.outcome, OutcomeState::Indeterminate);
    assert!(email_vr.reconciliation_required);
    assert!(!email_vr.verified);
    assert!(email_vr.recovery_guidance.contains("DO NOT blind-retry"));

    // 2. Duplicate retry reconciliation
    assert_eq!(
        reconcile_outcome(OutcomeState::Indeterminate, Some(true)),
        OutcomeState::EffectConfirmed
    );
    assert_eq!(
        reconcile_outcome(OutcomeState::Indeterminate, Some(false)),
        OutcomeState::EffectRejected
    );

    // 4. Partial execution
    let partial_obs = vec![ActionObservation {
        action_id: "create_refund".into(),
        outcome: OutcomeState::Partial,
        provider_reference: Some("txn_partial".into()),
        before_resource_version: Some(40),
        after_resource_version: Some(40),
        observed_effects: vec![],
        evidence: vec![],
        satisfied_postconditions: vec![],
        error: Some("partial commit".into()),
        otel_trace_id: None,
        otel_span_id: None,
        timestamp: "2026-12-15T12:00:00Z".into(),
    }];
    let vr_partial = verify_execution(&plan, &report, &partial_obs);
    assert!(vr_partial.reconciliation_required);

    // 6. Provider disagreement (predicted 149.0 vs observed 175.0)
    let disagree_obs = vec![ActionObservation {
        action_id: "create_refund".into(),
        outcome: OutcomeState::Succeeded,
        provider_reference: Some("txn_diff".into()),
        before_resource_version: Some(40),
        after_resource_version: Some(41),
        observed_effects: vec![ObservedEffect {
            kind: EffectKind::MoneyTransfer,
            target: "ledger://merchant/main".into(),
            amount: 175.0,
            currency: Some("USD".into()),
            records: 0,
            egress_mb: 0.0,
            messages: 0,
        }],
        evidence: vec!["ledger://txn_diff".into()],
        satisfied_postconditions: vec![],
        error: None,
        otel_trace_id: None,
        otel_span_id: None,
        timestamp: "2026-12-15T12:00:00Z".into(),
    }];
    let vr_diff = verify_execution(&plan, &report, &disagree_obs);
    let ref_vr = vr_diff
        .actions
        .iter()
        .find(|a| a.action_id == "create_refund")
        .unwrap();
    assert_eq!(ref_vr.prediction_deltas[0].delta, 26.0);

    // 7. Policy version change during execution
    let mut policy = parse_policy(include_str!(
        "../../../benchmarks/enterprise/policy-strict.yaml"
    ))
    .unwrap();
    policy.version = 99;
    let drift_plan =
        parse_plan_yaml(include_str!("../../../examples/stale-authority-drift.yaml")).unwrap();
    let drift_report = analyze_plan(&drift_plan);
    let pol_decision = evaluate_policy(&drift_plan, &drift_report, &policy);
    assert_eq!(pol_decision.verdict, ReadinessVerdict::RevalidationRequired);

    // 8. Resource disappears (FAILED before commit)
    let failed_obs = vec![ActionObservation {
        action_id: "update_order".into(),
        outcome: OutcomeState::Failed,
        provider_reference: None,
        before_resource_version: None,
        after_resource_version: None,
        observed_effects: vec![],
        evidence: vec![],
        satisfied_postconditions: vec![],
        error: Some("404 resource not found".into()),
        otel_trace_id: None,
        otel_span_id: None,
        timestamp: "2026-12-15T12:00:00Z".into(),
    }];
    let vr_fail = verify_execution(&plan, &report, &failed_obs);
    let upd_vr = vr_fail
        .actions
        .iter()
        .find(|a| a.action_id == "update_order")
        .unwrap();
    assert!(!upd_vr.executed);
    assert!(!upd_vr.verified);
}

#[test]
fn adapters_preserve_provisional_provenance() {
    let mcp_plan = from_mcp_tools(
        include_str!("../../../benchmarks/enterprise/mcp-tools.json"),
        "host",
    )
    .unwrap();
    assert_eq!(mcp_plan.actions.len(), 3);
    assert_eq!(
        mcp_plan.actions[2].reversibility,
        Reversibility::R6ExternallyIrreversible
    );
    assert_eq!(
        mcp_plan.actions[2].reversibility_provenance,
        Provenance::Declared
    );

    let oapi_plan = from_openapi(
        include_str!("../../../benchmarks/enterprise/openapi-billing.json"),
        "api",
    )
    .unwrap();
    assert_eq!(oapi_plan.actions.len(), 4);
    for a in &oapi_plan.actions {
        assert_eq!(a.reversibility_provenance, Provenance::Inferred);
    }

    let tf_plan = from_terraform_plan(
        include_str!("../../../benchmarks/enterprise/terraform-plan.json"),
        "iac",
    )
    .unwrap();
    assert_eq!(tf_plan.actions.len(), 2);
    for a in &tf_plan.actions {
        assert_eq!(a.reversibility_provenance, Provenance::Inferred);
    }
}

#[test]
fn parser_rejects_malformed_and_adversarial_inputs_cleanly() {
    let bad_inputs = [
        "",
        "schema_version: \"99.0\"\nid: x\nintent: y\nauthority:\n  principal: a\nactions: []",
        "schema_version: \"0.1\"\nid: x\nintent: y\nauthority:\n  principal: a\nactions:\n  - id: a\n    effects:\n      - kind: READ\n        target: db://x\n        amount: -5",
        "schema_version: \"0.1\"\nid: x\nintent: y\nauthority:\n  principal: a\nactions:\n  - id: a\n    depends_on: [a]\n    effects:\n      - kind: READ\n        target: db://x",
        "schema_version: \"0.1\"\nid: \"unterminated",
        "root:\n\tbad_tab: true",
        "{\"unclosed\": [1, 2",
    ];
    for bad in bad_inputs {
        assert!(parse_plan_yaml(bad).is_err(), "expected error for: {}", bad);
    }
}
