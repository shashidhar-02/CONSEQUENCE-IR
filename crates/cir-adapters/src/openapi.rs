//! OpenAPI 3.x adapter translating HTTP operations into provisional `INFERRED` Action IR.

use std::collections::BTreeMap;

use cir_ir::{
    Action, Authority, AvailabilityImpact, Budget, Effect, EffectKind, EffectMagnitude,
    IdempotencyMode, IdempotencySpec, Plan, Provenance, Reversibility, Sensitivity, TemporalKind,
    SCHEMA_VERSION,
};
use cir_parser::parse_document;
use cir_parser::yaml::YamlValue;

/// Translate an OpenAPI 3.x JSON or YAML document into a provisional `Plan` (`INFERRED` provenance).
pub fn from_openapi(input: &str, principal: &str) -> Result<Plan, String> {
    let val = parse_document(input).map_err(|e| e.to_string())?;
    let root = match &val {
        YamlValue::Map(m) => m,
        _ => return Err("OpenAPI root must be an object".into()),
    };

    let title = root
        .get("info")
        .and_then(|v| match v {
            YamlValue::Map(im) => im.get("title"),
            _ => None,
        })
        .and_then(|v| match v {
            YamlValue::Str(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_else(|| "openapi-service".into());

    let paths = match root.get("paths") {
        Some(YamlValue::Map(p)) => p,
        _ => return Err("OpenAPI document missing 'paths' mapping".into()),
    };

    let mut actions = Vec::new();
    for (path_str, path_item) in paths {
        let pm = match path_item {
            YamlValue::Map(m) => m,
            _ => continue,
        };
        for (method, op_val) in pm {
            let m_lower = method.to_ascii_lowercase();
            if !matches!(
                m_lower.as_str(),
                "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
            ) {
                continue;
            }
            let op_map = match op_val {
                YamlValue::Map(m) => m,
                _ => continue,
            };
            let op_id = op_map
                .get("operationId")
                .and_then(|v| match v {
                    YamlValue::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .unwrap_or_else(|| {
                    format!(
                        "{}_{}",
                        m_lower,
                        path_str.trim_matches('/').replace(['/', '{', '}'], "_")
                    )
                });

            let target = format!(
                "api://{}{}",
                title.to_ascii_lowercase().replace(' ', "-"),
                path_str
            );
            let (kind, rev, idemp) = infer_from_http(&m_lower, path_str);

            actions.push(Action {
                id: op_id.clone(),
                name: format!("{} {}", m_lower.to_ascii_uppercase(), path_str),
                targets: vec![target.clone()],
                depends_on: Vec::new(),
                consumes_from: Vec::new(),
                effects: vec![Effect {
                    kind,
                    target,
                    sensitivity: Sensitivity::Internal,
                    data_class: None,
                    magnitude: EffectMagnitude::default(),
                    temporal: TemporalKind::Immediate,
                    provenance: Provenance::Inferred,
                }],
                reversibility: rev,
                reversibility_provenance: Provenance::Inferred,
                idempotency: IdempotencySpec {
                    mode: idemp,
                    key_spec: None,
                    deduplication_window: None,
                    replay_policy: None,
                },
                preconditions: Vec::new(),
                postconditions: Vec::new(),
                availability_impact: AvailabilityImpact::None,
                estimated_users: 0,
                regions: Vec::new(),
                services: vec![title.clone()],
                external_boundary: false,
                authority: None,
                freshness: None,
                hints: None,
            });
        }
    }

    if actions.is_empty() {
        return Err("no HTTP operations found under OpenAPI 'paths'".into());
    }

    Ok(Plan {
        schema_version: SCHEMA_VERSION.to_string(),
        id: format!("openapi-{}", title.to_ascii_lowercase().replace(' ', "-")),
        intent: format!(
            "Provisional IR weakly inferred from OpenAPI spec '{}'",
            title
        ),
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

fn infer_from_http(method: &str, path: &str) -> (EffectKind, Reversibility, IdempotencyMode) {
    let lower_path = path.to_ascii_lowercase();
    match method {
        "get" | "head" | "options" => (
            EffectKind::Read,
            Reversibility::R0Observational,
            IdempotencyMode::SafeRetry,
        ),
        "delete" => (
            EffectKind::Delete,
            Reversibility::R4CostlyToReverse,
            IdempotencyMode::ConditionalRetry,
        ),
        "put" => (
            EffectKind::Update,
            Reversibility::R2Reversible,
            IdempotencyMode::ConditionalRetry,
        ),
        "patch" => (
            EffectKind::Update,
            Reversibility::R2Reversible,
            IdempotencyMode::UnknownRetry,
        ),
        "post" => {
            if lower_path.contains("refund") || lower_path.contains("payment") {
                (
                    EffectKind::MoneyTransfer,
                    Reversibility::R3Compensatable,
                    IdempotencyMode::UnsafeRetry,
                )
            } else if lower_path.contains("export") {
                (
                    EffectKind::DataEgress,
                    Reversibility::R6ExternallyIrreversible,
                    IdempotencyMode::UnknownRetry,
                )
            } else {
                (
                    EffectKind::Create,
                    Reversibility::R2Reversible,
                    IdempotencyMode::UnsafeRetry,
                )
            }
        }
        _ => (
            EffectKind::Update,
            Reversibility::R2Reversible,
            IdempotencyMode::UnknownRetry,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openapi_infers_provisional_provenance_never_verified() {
        let spec = r#"{
            "openapi": "3.1.0",
            "info": { "title": "Billing" },
            "paths": {
                "/refunds": { "post": { "operationId": "createRefund" } },
                "/users/{id}": { "delete": { "operationId": "deleteUser" } }
            }
        }"#;
        let plan = from_openapi(spec, "api-client").unwrap();
        assert_eq!(plan.actions.len(), 2);
        for act in &plan.actions {
            assert_eq!(act.reversibility_provenance, Provenance::Inferred);
            assert_eq!(act.effects[0].provenance, Provenance::Inferred);
        }
    }
}
