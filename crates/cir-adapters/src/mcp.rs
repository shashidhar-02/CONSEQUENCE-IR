//! MCP `tools/list` adapter preserving `hint != guarantee` and worst-case defaults.

use std::collections::BTreeMap;

use cir_ir::{
    Action, Authority, AvailabilityImpact, Budget, Effect, EffectKind, EffectMagnitude,
    ExternalHints, IdempotencyMode, IdempotencySpec, Plan, Provenance, Reversibility, Sensitivity,
    TemporalKind, SCHEMA_VERSION,
};
use cir_parser::parse_document;
use cir_parser::yaml::YamlValue;

/// Translate MCP tool definitions JSON/YAML into a provisional `Plan` (`DECLARED` provenance).
pub fn from_mcp_tools(input: &str, principal: &str) -> Result<Plan, String> {
    let val = parse_document(input).map_err(|e| e.to_string())?;
    let root = match &val {
        YamlValue::Map(m) => m,
        _ => return Err("MCP input must be a JSON/YAML object".into()),
    };

    let tools_val = root
        .get("tools")
        .or_else(|| {
            root.get("result").and_then(|r| match r {
                YamlValue::Map(rm) => rm.get("tools"),
                _ => None,
            })
        })
        .ok_or_else(|| "MCP input missing 'tools' array".to_string())?;

    let tools = match tools_val {
        YamlValue::Seq(s) => s,
        _ => return Err("MCP 'tools' must be a sequence".into()),
    };

    let mut actions = Vec::with_capacity(tools.len());
    for (idx, tval) in tools.iter().enumerate() {
        let tm = match tval {
            YamlValue::Map(m) => m,
            _ => return Err(format!("MCP tool[{}] must be an object", idx)),
        };
        let name = match tm.get("name") {
            Some(YamlValue::Str(s)) if !s.trim().is_empty() => s.clone(),
            _ => return Err(format!("MCP tool[{}] missing 'name'", idx)),
        };

        let ann = tm.get("annotations").and_then(|a| match a {
            YamlValue::Map(m) => Some(m),
            _ => None,
        });

        // MCP spec worst-case defaults when omitted:
        // readOnlyHint=false, destructiveHint=true, idempotentHint=false, openWorldHint=true
        let read_only = ann
            .and_then(|m| get_bool(m, "readOnlyHint"))
            .unwrap_or(false);
        let destructive = ann
            .and_then(|m| get_bool(m, "destructiveHint"))
            .unwrap_or(true);
        let idempotent = ann
            .and_then(|m| get_bool(m, "idempotentHint"))
            .unwrap_or(false);
        let open_world = ann
            .and_then(|m| get_bool(m, "openWorldHint"))
            .unwrap_or(true);

        let target = format!("mcp://tool/{}", name);
        let mut effects = Vec::new();
        if read_only {
            effects.push(Effect {
                kind: EffectKind::Read,
                target: target.clone(),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude::default(),
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Declared,
            });
        } else if destructive {
            effects.push(Effect {
                kind: EffectKind::Delete,
                target: target.clone(),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude::default(),
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Declared,
            });
        } else {
            effects.push(Effect {
                kind: EffectKind::Update,
                target: target.clone(),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude::default(),
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Declared,
            });
        }

        if open_world && !read_only {
            effects.push(Effect {
                kind: EffectKind::TrustBoundaryCrossing,
                target: format!("ext://mcp/{}", name),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude::default(),
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Declared,
            });
        }

        let reversibility = if read_only {
            Reversibility::R0Observational
        } else if open_world {
            Reversibility::R6ExternallyIrreversible
        } else if destructive {
            Reversibility::R4CostlyToReverse
        } else {
            Reversibility::R2Reversible
        };

        let idemp_mode = if read_only || idempotent {
            IdempotencyMode::SafeRetry
        } else {
            IdempotencyMode::UnknownRetry
        };

        actions.push(Action {
            id: name.clone(),
            name,
            targets: vec![target],
            depends_on: Vec::new(),
            consumes_from: Vec::new(),
            effects,
            reversibility,
            reversibility_provenance: Provenance::Declared,
            idempotency: IdempotencySpec {
                mode: idemp_mode,
                key_spec: None,
                deduplication_window: None,
                replay_policy: None,
            },
            preconditions: Vec::new(),
            postconditions: Vec::new(),
            availability_impact: AvailabilityImpact::None,
            estimated_users: 0,
            regions: Vec::new(),
            services: Vec::new(),
            external_boundary: open_world && !read_only,
            authority: None,
            freshness: None,
            hints: Some(ExternalHints {
                source: Some("mcp".into()),
                read_only_hint: Some(read_only),
                destructive_hint: Some(destructive),
                idempotent_hint: Some(idempotent),
                open_world_hint: Some(open_world),
            }),
        });
    }

    Ok(Plan {
        schema_version: SCHEMA_VERSION.to_string(),
        id: "mcp-adapted-plan".into(),
        intent: "Provisional IR adapted from MCP tool annotations (hint != guarantee)".into(),
        authority: Authority {
            principal: principal.to_string(),
            delegate: None,
            delegator: None,
            scopes: vec![],
            resource_scope: None,
            approval: None,
            expiry: None,
            revoked: false,
        },
        freshness: None,
        budget: Budget::default(),
        resources: BTreeMap::new(),
        actions,
        lifecycle_state: None,
        runbook: None,
    })
}

fn get_bool(m: &BTreeMap<String, YamlValue>, k: &str) -> Option<bool> {
    match m.get(k) {
        Some(YamlValue::Bool(b)) => Some(*b),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_omitted_annotations_use_worst_case_defaults() {
        let json = r#"{
            "tools": [
                { "name": "mystery_tool" },
                { "name": "lookup_user", "annotations": { "readOnlyHint": true, "openWorldHint": false } }
            ]
        }"#;
        let plan = from_mcp_tools(json, "agent-tester").unwrap();
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(
            plan.actions[0].reversibility,
            Reversibility::R6ExternallyIrreversible
        );
        assert_eq!(
            plan.actions[0].reversibility_provenance,
            Provenance::Declared
        );
        assert_eq!(
            plan.actions[1].reversibility,
            Reversibility::R0Observational
        );
    }
}
