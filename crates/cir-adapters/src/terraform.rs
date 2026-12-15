//! Read-only Terraform / OpenTofu plan JSON (`terraform show -json`) adapter.

use std::collections::BTreeMap;

use cir_ir::{
    Action, Authority, AvailabilityImpact, Budget, Effect, EffectKind, EffectMagnitude,
    IdempotencyMode, IdempotencySpec, Plan, Provenance, Reversibility, Sensitivity, TemporalKind,
    SCHEMA_VERSION,
};
use cir_parser::parse_json;
use cir_parser::yaml::YamlValue;

/// Translate Terraform/OpenTofu plan JSON `resource_changes` into provisional `INFERRED` IR.
/// Performs static analysis only; never executes or mutates infrastructure.
pub fn from_terraform_plan(input: &str, principal: &str) -> Result<Plan, String> {
    let val = parse_json(input).map_err(|e| e.to_string())?;
    let root = match &val {
        YamlValue::Map(m) => m,
        _ => return Err("Terraform plan JSON root must be an object".into()),
    };

    let changes = match root.get("resource_changes") {
        Some(YamlValue::Seq(s)) => s,
        _ => return Err("Terraform plan JSON missing 'resource_changes' array".into()),
    };

    let mut actions = Vec::new();
    for (idx, rc) in changes.iter().enumerate() {
        let rm = match rc {
            YamlValue::Map(m) => m,
            _ => continue,
        };
        let address = match rm.get("address") {
            Some(YamlValue::Str(s)) => s.clone(),
            _ => format!("resource_{}", idx),
        };
        let rtype = match rm.get("type") {
            Some(YamlValue::Str(s)) => s.clone(),
            _ => "unknown".into(),
        };
        let change = match rm.get("change") {
            Some(YamlValue::Map(m)) => m,
            _ => continue,
        };
        let tf_actions: Vec<String> = match change.get("actions") {
            Some(YamlValue::Seq(seq)) => seq
                .iter()
                .filter_map(|v| match v {
                    YamlValue::Str(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => continue,
        };
        if tf_actions == ["no-op"] || tf_actions.is_empty() {
            continue;
        }

        let target = format!("tf://{}", address);
        let mut effects = Vec::new();
        let mut rev = Reversibility::R2Reversible;
        let mut avail = AvailabilityImpact::None;

        let is_replace = tf_actions.contains(&"delete".to_string())
            && tf_actions.contains(&"create".to_string());

        if is_replace {
            effects.push(Effect {
                kind: EffectKind::Delete,
                target: target.clone(),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude {
                    records: 1,
                    ..Default::default()
                },
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Inferred,
            });
            effects.push(Effect {
                kind: EffectKind::InfrastructureMutation,
                target: target.clone(),
                sensitivity: Sensitivity::Internal,
                data_class: None,
                magnitude: EffectMagnitude {
                    records: 1,
                    ..Default::default()
                },
                temporal: TemporalKind::Immediate,
                provenance: Provenance::Inferred,
            });
            rev = Reversibility::R4CostlyToReverse;
            avail = AvailabilityImpact::PartialOutage;
        } else {
            for op in &tf_actions {
                let kind = match op.as_str() {
                    "create" => EffectKind::Create,
                    "read" => {
                        rev = Reversibility::R0Observational;
                        EffectKind::Read
                    }
                    "delete" => {
                        rev = Reversibility::R4CostlyToReverse;
                        avail = AvailabilityImpact::Degraded;
                        EffectKind::Delete
                    }
                    _ => {
                        if rtype.contains("security")
                            || rtype.contains("iam")
                            || rtype.contains("firewall")
                        {
                            EffectKind::AuthorityChange
                        } else {
                            EffectKind::InfrastructureMutation
                        }
                    }
                };
                effects.push(Effect {
                    kind,
                    target: target.clone(),
                    sensitivity: Sensitivity::Internal,
                    data_class: None,
                    magnitude: EffectMagnitude {
                        records: 1,
                        ..Default::default()
                    },
                    temporal: TemporalKind::Immediate,
                    provenance: Provenance::Inferred,
                });
            }
        }

        let id = format!("tf_{}", address.replace(['.', '[', ']', '"'], "_"));
        actions.push(Action {
            id,
            name: format!("terraform {} {}", tf_actions.join("+"), address),
            targets: vec![target],
            depends_on: Vec::new(),
            consumes_from: Vec::new(),
            effects,
            reversibility: rev,
            reversibility_provenance: Provenance::Inferred,
            idempotency: IdempotencySpec {
                mode: IdempotencyMode::ConditionalRetry,
                key_spec: None,
                deduplication_window: None,
                replay_policy: None,
            },
            preconditions: Vec::new(),
            postconditions: Vec::new(),
            availability_impact: avail,
            estimated_users: 0,
            regions: Vec::new(),
            services: vec![rtype],
            external_boundary: false,
            authority: None,
            freshness: None,
            hints: None,
        });
    }

    if actions.is_empty() {
        return Err("Terraform plan contains no mutating or read resource_changes".into());
    }

    Ok(Plan {
        schema_version: SCHEMA_VERSION.to_string(),
        id: "terraform-plan-analysis".into(),
        intent: "Provisional IR inferred from Terraform/OpenTofu plan JSON".into(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terraform_replace_marks_r4_and_partial_outage() {
        let tf = r#"{
            "resource_changes": [
                {
                    "address": "aws_db_instance.primary",
                    "type": "aws_db_instance",
                    "change": { "actions": ["delete", "create"] }
                }
            ]
        }"#;
        let plan = from_terraform_plan(tf, "iac-runner").unwrap();
        assert_eq!(
            plan.actions[0].reversibility,
            Reversibility::R4CostlyToReverse
        );
        assert_eq!(
            plan.actions[0].availability_impact,
            AvailabilityImpact::PartialOutage
        );
    }
}
