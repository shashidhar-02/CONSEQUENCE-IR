//! Offline Consequence-IR CLI (`cir`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cir_adapters::{from_mcp_tools, from_openapi, from_terraform_plan};
use cir_analyzer::{analyze_plan, ReadinessVerdict};
use cir_graph::ConsequenceGraph;
use cir_ir::json::JsonWriter;
use cir_ir::{
    ActionObservation, EffectKind, ObservedEffect, OutcomeState, Plan, IMPLEMENTATION_VERSION,
    SCHEMA_VERSION, SPEC_VERSION,
};
use cir_observer::{build_otel_spans, spans_to_json};
use cir_parser::{parse_observations_yaml, parse_plan_yaml};
use cir_policy::{evaluate_policy, parse_policy, PolicySet};
use cir_receipt::{issue_receipts, verify_receipts_json};
use cir_verifier::verify_execution;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args[0] == "--version" || args[0] == "-V" {
        println!(
            "cir {} (spec {}, schema {})",
            IMPLEMENTATION_VERSION, SPEC_VERSION, SCHEMA_VERSION
        );
        return ExitCode::SUCCESS;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    match cmd {
        "validate" => cmd_validate(rest),
        "analyze" => cmd_analyze(rest),
        "graph" => cmd_graph(rest),
        "policy" => cmd_policy(rest),
        "verify" => cmd_verify(rest),
        "receipt" => cmd_receipt(rest),
        "verify-receipt" => cmd_verify_receipt(rest),
        "observe" => cmd_observe(rest),
        "adapt" => cmd_adapt(rest),
        "demo" => cmd_demo(),
        "catalog-check" => cmd_catalog_check(rest),
        other => {
            eprintln!("error: unknown command '{}'", other);
            print_usage();
            ExitCode::from(2)
        }
    }
}

struct CliArgs {
    positional: Vec<String>,
    format: Option<String>,
    policy: Option<String>,
    observation: Option<String>,
    from: Option<String>,
    principal: Option<String>,
    policy_version: Option<u64>,
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let mut out = CliArgs {
        positional: Vec::new(),
        format: None,
        policy: None,
        observation: None,
        from: None,
        principal: None,
        policy_version: None,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" => {
                i += 1;
                out.format = Some(args.get(i).ok_or("--format requires an argument")?.clone());
            }
            "--policy" | "-p" => {
                i += 1;
                out.policy = Some(args.get(i).ok_or("--policy requires a file path")?.clone());
            }
            "--observation" | "-o" => {
                i += 1;
                out.observation = Some(
                    args.get(i)
                        .ok_or("--observation requires a file path")?
                        .clone(),
                );
            }
            "--from" => {
                i += 1;
                out.from = Some(
                    args.get(i)
                        .ok_or("--from requires mcp|openapi|terraform")?
                        .clone(),
                );
            }
            "--principal" => {
                i += 1;
                out.principal = Some(args.get(i).ok_or("--principal requires a value")?.clone());
            }
            "--policy-version" => {
                i += 1;
                let raw = args.get(i).ok_or("--policy-version requires an integer")?;
                let v = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --policy-version '{}'", raw))?;
                out.policy_version = Some(v);
            }
            arg if arg.starts_with('-') => {
                return Err(format!("unknown option '{}'", arg));
            }
            pos => out.positional.push(pos.to_string()),
        }
        i += 1;
    }
    Ok(out)
}

fn load_plan(path: &str) -> Result<Plan, ExitCode> {
    let content = fs::read_to_string(path).map_err(|e| {
        eprintln!("error reading '{}': {}", path, e);
        ExitCode::from(2)
    })?;
    parse_plan_yaml(&content).map_err(|err| {
        eprintln!("{}", err);
        ExitCode::from(1)
    })
}

fn cmd_validate(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let hash = plan.canonical_hash();
    match parsed.format.as_deref().unwrap_or("text") {
        "json" => {
            let mut w = JsonWriter::pretty();
            w.object(|o| {
                o.bool("valid", true);
                o.str("plan_id", &plan.id);
                o.str("plan_hash", &hash);
                o.u64("actions", plan.actions.len() as u64);
                o.u64("resources", plan.resources.len() as u64);
            });
            println!("{}", w.finish());
        }
        "text" => {
            println!(
                "VALID plan '{}' (actions={}, resources={}, hash={})",
                plan.id,
                plan.actions.len(),
                plan.resources.len(),
                hash
            );
        }
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_analyze(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let report = analyze_plan(&plan);
    match parsed.format.as_deref().unwrap_or("text") {
        "text" => print!("{}", report.to_text()),
        "json" => println!("{}", report.to_json()),
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    match report.verdict {
        ReadinessVerdict::Deny => ExitCode::from(3),
        ReadinessVerdict::RevalidationRequired => ExitCode::from(4),
        _ => ExitCode::SUCCESS,
    }
}

fn cmd_graph(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let report = analyze_plan(&plan);
    let graph: &ConsequenceGraph = &report.graph;
    match parsed.format.as_deref().unwrap_or("dot") {
        "dot" => print!("{}", graph.to_dot()),
        "json" => println!("{}", graph.to_json()),
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_policy(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let policy = match &parsed.policy {
        Some(ppath) => match fs::read_to_string(ppath) {
            Ok(raw) => match parse_policy(&raw) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("policy parse error: {}", e);
                    return ExitCode::from(1);
                }
            },
            Err(e) => {
                eprintln!("error reading policy '{}': {}", ppath, e);
                return ExitCode::from(2);
            }
        },
        None => PolicySet::default(),
    };

    let report = analyze_plan(&plan);
    let decision = evaluate_policy(&plan, &report, &policy);
    match parsed.format.as_deref().unwrap_or("text") {
        "text" => print!("{}", decision.to_text()),
        "json" => println!("{}", decision.to_json()),
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    match decision.verdict {
        ReadinessVerdict::Deny => ExitCode::from(3),
        ReadinessVerdict::RevalidationRequired => ExitCode::from(4),
        _ => ExitCode::SUCCESS,
    }
}

fn cmd_verify(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let Some(obs_path) = &parsed.observation else {
        eprintln!("error: --observation <obs.yaml> is required");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let obs_raw = match fs::read_to_string(obs_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading '{}': {}", obs_path, e);
            return ExitCode::from(2);
        }
    };
    let observations = match parse_observations_yaml(&obs_raw) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return ExitCode::from(1);
        }
    };
    let report = analyze_plan(&plan);
    let vr = verify_execution(&plan, &report, &observations);
    match parsed.format.as_deref().unwrap_or("text") {
        "text" => print!("{}", vr.to_text()),
        "json" => println!("{}", vr.to_json()),
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    if vr.all_verified {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(5)
    }
}

fn cmd_receipt(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let observations = match &parsed.observation {
        Some(op) => {
            let raw = match fs::read_to_string(op) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error reading '{}': {}", op, e);
                    return ExitCode::from(2);
                }
            };
            match parse_observations_yaml(&raw) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{}", e);
                    return ExitCode::from(1);
                }
            }
        }
        None => Vec::new(),
    };
    let report = analyze_plan(&plan);
    let vr = verify_execution(&plan, &report, &observations);
    let receipts = issue_receipts(&plan, &report, &vr, &observations, parsed.policy_version);

    let mut w = JsonWriter::pretty();
    w.object(|o| {
        o.str("plan_id", &plan.id);
        o.str("plan_hash", &report.plan_hash);
        o.field("receipts", |w| {
            w.array(|a| {
                for r in &receipts {
                    a.item(|w| w.raw(&r.to_json()));
                }
            });
        });
    });
    println!("{}", w.finish());
    ExitCode::SUCCESS
}

fn cmd_verify_receipt(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("error: missing <receipt.json>");
        return ExitCode::from(2);
    };
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading '{}': {}", path, e);
            return ExitCode::from(2);
        }
    };
    match verify_receipts_json(&raw) {
        Ok(true) => {
            println!("RECEIPT_DIGEST_VALID");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("RECEIPT_DIGEST_MISMATCH");
            ExitCode::from(6)
        }
        Err(e) => {
            eprintln!("receipt verification error: {}", e);
            ExitCode::from(1)
        }
    }
}

fn cmd_observe(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <plan.yaml>");
        return ExitCode::from(2);
    };
    let plan = match load_plan(path) {
        Ok(p) => p,
        Err(code) => return code,
    };
    let observations = match &parsed.observation {
        Some(op) => match fs::read_to_string(op) {
            Ok(raw) => match parse_observations_yaml(&raw) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("{}", e);
                    return ExitCode::from(1);
                }
            },
            Err(e) => {
                eprintln!("error reading '{}': {}", op, e);
                return ExitCode::from(2);
            }
        },
        None => Vec::new(),
    };
    let report = analyze_plan(&plan);
    let vr = verify_execution(&plan, &report, &observations);
    let receipts = issue_receipts(&plan, &report, &vr, &observations, None);
    let spans = build_otel_spans(&plan, &receipts);
    println!("{}", spans_to_json(&spans));
    ExitCode::SUCCESS
}

fn cmd_adapt(args: &[String]) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
    };
    let Some(source) = parsed.from.as_deref() else {
        eprintln!("error: --from <mcp|openapi|terraform> is required");
        return ExitCode::from(2);
    };
    let Some(path) = parsed.positional.first() else {
        eprintln!("error: missing <input-file>");
        return ExitCode::from(2);
    };
    let raw = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error reading '{}': {}", path, e);
            return ExitCode::from(2);
        }
    };
    let principal = parsed.principal.as_deref().unwrap_or("adapter-caller");
    let plan = match source {
        "mcp" => from_mcp_tools(&raw, principal),
        "openapi" => from_openapi(&raw, principal),
        "terraform" => from_terraform_plan(&raw, principal),
        other => {
            eprintln!("error: unsupported adapter source '{}'", other);
            return ExitCode::from(2);
        }
    };
    let plan = match plan {
        Ok(p) => p,
        Err(e) => {
            eprintln!("adapter error: {}", e);
            return ExitCode::from(1);
        }
    };
    let report = analyze_plan(&plan);
    match parsed.format.as_deref().unwrap_or("text") {
        "text" => print!("{}", report.to_text()),
        "json" => println!("{}", report.to_json()),
        "ir" => println!("{}", plan.canonical_json()),
        other => {
            eprintln!("error: unsupported format '{}'", other);
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn cmd_catalog_check(args: &[String]) -> ExitCode {
    let dir = args
        .first()
        .map(|s| s.as_str())
        .unwrap_or("spec/action-catalog");
    let mut files = Vec::new();
    if let Err(e) = collect_yaml_files(Path::new(dir), &mut files) {
        eprintln!("error scanning '{}': {}", dir, e);
        return ExitCode::from(2);
    }
    files.sort();
    if files.is_empty() {
        eprintln!("error: no .yaml/.yml scenario files found in '{}'", dir);
        return ExitCode::from(2);
    }

    let mut passed = 0usize;
    let mut failed = 0usize;
    for path in &files {
        let raw = match fs::read_to_string(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("FAIL {}: {}", path.display(), e);
                failed += 1;
                continue;
            }
        };
        match parse_plan_yaml(&raw) {
            Ok(plan) => {
                let report = analyze_plan(&plan);
                passed += 1;
                println!(
                    "OK   {} -> id={} actions={} rev={} verdict={}",
                    path.display(),
                    report.plan_id,
                    report.actions.len(),
                    report.blast_radius.irreversibility.code(),
                    report.verdict.as_str()
                );
            }
            Err(e) => {
                failed += 1;
                eprintln!("FAIL {}: {}", path.display(), e);
            }
        }
    }
    println!(
        "Catalog check complete: total={} passed={} failed={}",
        files.len(),
        passed,
        failed
    );
    if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_yaml_files(&p, out)?;
        } else if matches!(
            p.extension().and_then(|s| s.to_str()),
            Some("yaml") | Some("yml")
        ) {
            out.push(p);
        }
    }
    Ok(())
}

/// Deterministic offline V0.1 60-second demo (Section 49).
fn cmd_demo() -> ExitCode {
    println!("============================================================");
    println!("Consequence-IR V0.1 Deterministic Offline Demo (No LLM)");
    println!("============================================================\n");

    let refund_yaml = include_str!("../../../examples/customer-refund.yaml");
    let refund_plan = parse_plan_yaml(refund_yaml).expect("embedded demo plan must parse");
    let refund_report = analyze_plan(&refund_plan);

    println!("[1/4] Customer Support Refund Plan Analysis");
    println!("Intent: {}", refund_plan.intent);
    print!("{}", refund_report.to_text());

    let exfil_yaml = include_str!("../../../examples/data-exfiltration-chain.yaml");
    let exfil_plan = parse_plan_yaml(exfil_yaml).expect("embedded exfil plan must parse");
    let exfil_report = analyze_plan(&exfil_plan);

    println!("[2/4] Composed Data Exfiltration Detection");
    println!(
        "Plan '{}' verdict={} irreversibility={}",
        exfil_report.plan_id,
        exfil_report.verdict.as_str(),
        exfil_report.blast_radius.irreversibility
    );
    for f in &exfil_report.findings {
        println!(
            "  * [{}] {}: {}",
            f.severity.as_str(),
            f.kind.as_str(),
            f.message
        );
    }
    println!();

    println!("[3/4] Prediction -> Execution -> Observation -> Verification");
    let obs = vec![
        ActionObservation {
            action_id: "read_customer".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("crm-read-904".into()),
            before_resource_version: Some(10),
            after_resource_version: Some(10),
            observed_effects: vec![ObservedEffect {
                kind: EffectKind::Read,
                target: "crm://customers/cust_904".into(),
                amount: 0.0,
                currency: None,
                records: 1,
                egress_mb: 0.0,
                messages: 0,
            }],
            evidence: vec!["crm://audit/904".into()],
            satisfied_postconditions: vec![],
            error: None,
            otel_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
            otel_span_id: Some("00f067aa0ba902b1".into()),
            timestamp: "2026-12-15T12:00:00Z".into(),
        },
        ActionObservation {
            action_id: "update_order".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("ord-rev-12".into()),
            before_resource_version: Some(11),
            after_resource_version: Some(12),
            observed_effects: vec![ObservedEffect {
                kind: EffectKind::Update,
                target: "db://orders/ord_18321".into(),
                amount: 0.0,
                currency: None,
                records: 1,
                egress_mb: 0.0,
                messages: 0,
            }],
            evidence: vec!["db://wal/ord_18321/12".into()],
            satisfied_postconditions: vec![],
            error: None,
            otel_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
            otel_span_id: Some("00f067aa0ba902b2".into()),
            timestamp: "2026-12-15T12:00:01Z".into(),
        },
        ActionObservation {
            action_id: "create_refund".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("txn_18321".into()),
            before_resource_version: Some(40),
            after_resource_version: Some(41),
            observed_effects: vec![ObservedEffect {
                kind: EffectKind::MoneyTransfer,
                target: "ledger://merchant/main".into(),
                amount: 149.0,
                currency: Some("USD".into()),
                records: 0,
                egress_mb: 0.0,
                messages: 0,
            }],
            evidence: vec!["ledger://settlement/txn_18321".into()],
            satisfied_postconditions: vec![],
            error: None,
            otel_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
            otel_span_id: Some("00f067aa0ba902b3".into()),
            timestamp: "2026-12-15T12:00:02Z".into(),
        },
        ActionObservation {
            action_id: "send_email".into(),
            outcome: OutcomeState::Succeeded,
            provider_reference: Some("smtp-msg-771".into()),
            before_resource_version: None,
            after_resource_version: None,
            observed_effects: vec![ObservedEffect {
                kind: EffectKind::ExternalCommunication,
                target: "ext://smtp/customer-notifications".into(),
                amount: 0.0,
                currency: None,
                records: 0,
                egress_mb: 0.0,
                messages: 1,
            }],
            evidence: vec!["smtp://dsn/771".into()],
            satisfied_postconditions: vec![],
            error: None,
            otel_trace_id: Some("4bf92f3577b34da6a3ce929d0e0e4736".into()),
            otel_span_id: Some("00f067aa0ba902b4".into()),
            timestamp: "2026-12-15T12:00:03Z".into(),
        },
    ];
    let vr = verify_execution(&refund_plan, &refund_report, &obs);
    print!("{}", vr.to_text());

    println!("[4/4] Portable Consequence Receipt (create_refund)");
    let receipts = issue_receipts(&refund_plan, &refund_report, &vr, &obs, Some(1));
    let refund_receipt = receipts
        .iter()
        .find(|r| r.action_id == "create_refund")
        .expect("refund receipt");
    println!("{}", refund_receipt.to_json());
    println!(
        "Receipt digest verified: {}",
        refund_receipt.verify_digest()
    );

    ExitCode::SUCCESS
}

fn print_usage() {
    eprintln!(
        "Consequence-IR CLI\n\
         Usage:\n\
         \tcir validate <plan.yaml> [--format text|json]\n\
         \tcir analyze  <plan.yaml> [--format text|json]\n\
         \tcir graph    <plan.yaml> [--format dot|json]\n\
         \tcir policy   <plan.yaml> [--policy <policy.yaml>] [--format text|json]\n\
         \tcir verify   <plan.yaml> --observation <obs.yaml> [--format text|json]\n\
         \tcir receipt  <plan.yaml> [--observation <obs.yaml>] [--policy-version <n>]\n\
         \tcir verify-receipt <receipt.json>\n\
         \tcir observe  <plan.yaml> [--observation <obs.yaml>]\n\
         \tcir adapt    --from <mcp|openapi|terraform> <input> [--principal <id>] [--format text|json|ir]\n\
         \tcir demo\n\
         \tcir catalog-check [<dir>]\n\
         \tcir --version | --help"
    );
}
