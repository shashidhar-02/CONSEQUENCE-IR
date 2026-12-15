//! Schema decoding and structural validation for Consequence-IR documents.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cir_ir::*;

use crate::yaml::YamlValue;

/// Validation diagnostic produced by `validate_plan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    /// Path to offending field (e.g. `actions[0].effects[0].kind`).
    pub path: String,
    /// Human-readable reason.
    pub message: String,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "validation error at '{}': {}", self.path, self.message)
    }
}

/// Summary returned by validation checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationReport {
    /// True if zero validation errors were encountered.
    pub valid: bool,
    /// Canonical SHA-256 hash of the plan if valid.
    pub plan_hash: String,
    /// Number of actions validated.
    pub action_count: usize,
    /// Number of resources declared.
    pub resource_count: usize,
}

/// Decode a parsed `YamlValue` into a `Plan`.
pub fn decode_plan(root: &YamlValue) -> Result<Plan, ValidationError> {
    let map = as_map(root, "$")?;

    let schema_version = req_str(map, "schema_version", "$")?;
    if schema_version != SCHEMA_VERSION {
        return Err(ValidationError {
            path: "$.schema_version".into(),
            message: format!(
                "unsupported schema_version '{}', expected '{}'",
                schema_version, SCHEMA_VERSION
            ),
        });
    }

    let id = req_str(map, "id", "$")?;
    let intent = req_str(map, "intent", "$")?;

    let authority_val = map.get("authority").ok_or_else(|| ValidationError {
        path: "$.authority".into(),
        message: "missing required field 'authority'".into(),
    })?;
    let authority = decode_authority(authority_val, "$.authority")?;

    let freshness = match map.get("freshness") {
        Some(v) => Some(decode_freshness(v, "$.freshness")?),
        None => None,
    };

    let budget = match map.get("budget") {
        Some(v) => decode_budget(v, "$.budget")?,
        None => Budget::default(),
    };

    let mut resources = BTreeMap::new();
    if let Some(res_val) = map.get("resources") {
        let res_map = as_map(res_val, "$.resources")?;
        for (res_id, entry) in res_map {
            let path = format!("$.resources.{}", res_id);
            let rm = as_map(entry, &path)?;
            let kind = opt_str(rm, "kind", &path)?.unwrap_or_else(|| "generic".into());
            let sensitivity = match opt_str(rm, "sensitivity", &path)? {
                Some(s) => Sensitivity::parse(&s).map_err(|msg| ValidationError {
                    path: format!("{}.sensitivity", path),
                    message: msg,
                })?,
                None => Sensitivity::Internal,
            };
            let boundary = opt_str(rm, "boundary", &path)?.unwrap_or_else(|| "internal".into());
            let data_classes = opt_str_list(rm, "data_classes", &path)?;
            resources.insert(
                res_id.clone(),
                ResourceSpec {
                    id: res_id.clone(),
                    kind,
                    sensitivity,
                    boundary,
                    data_classes,
                },
            );
        }
    }

    let actions_val = map.get("actions").ok_or_else(|| ValidationError {
        path: "$.actions".into(),
        message: "missing required field 'actions'".into(),
    })?;
    let actions_seq = as_seq(actions_val, "$.actions")?;
    let mut actions = Vec::with_capacity(actions_seq.len());
    for (idx, item) in actions_seq.iter().enumerate() {
        let path = format!("$.actions[{}]", idx);
        actions.push(decode_action(item, &path)?);
    }

    let lifecycle_state = match opt_str(map, "lifecycle_state", "$")? {
        Some(s) => Some(
            ChangeLifecycleState::parse(&s).map_err(|msg| ValidationError {
                path: "$.lifecycle_state".into(),
                message: msg,
            })?,
        ),
        None => None,
    };

    let runbook = match map.get("runbook") {
        Some(rv) => Some(decode_runbook(rv, "$.runbook")?),
        None => None,
    };

    Ok(Plan {
        schema_version,
        id,
        intent,
        authority,
        freshness,
        budget,
        resources,
        actions,
        lifecycle_state,
        runbook,
    })
}

fn decode_runbook(val: &YamlValue, path: &str) -> Result<RunbookSpec, ValidationError> {
    let m = as_map(val, path)?;
    Ok(RunbookSpec {
        goal: req_str(m, "goal", path)?,
        required_authority: opt_str_list(m, "required_authority", path)?,
        required_tools: opt_str_list(m, "required_tools", path)?,
        preconditions: opt_str_list(m, "preconditions", path)?,
        steps: opt_str_list(m, "steps", path)?,
        expected_results: opt_str_list(m, "expected_results", path)?,
        failure_paths: opt_str_list(m, "failure_paths", path)?,
        rollback: opt_str(m, "rollback", path)?,
        verification: opt_str(m, "verification", path)?,
        escalation: opt_str(m, "escalation", path)?,
    })
}

/// Decode execution observation entries from a YAML/JSON document (`observations: [...]` or top-level array).
pub fn decode_observations(root: &YamlValue) -> Result<Vec<ActionObservation>, ValidationError> {
    let seq = match root {
        YamlValue::Seq(s) => s,
        YamlValue::Map(m) => {
            let v = m.get("observations").ok_or_else(|| ValidationError {
                path: "$.observations".into(),
                message: "expected 'observations' list or top-level sequence".into(),
            })?;
            as_seq(v, "$.observations")?
        }
        _ => {
            return Err(ValidationError {
                path: "$".into(),
                message: "expected mapping with 'observations' or sequence".into(),
            });
        }
    };

    let mut out = Vec::with_capacity(seq.len());
    for (idx, item) in seq.iter().enumerate() {
        let path = format!("$.observations[{}]", idx);
        let m = as_map(item, &path)?;
        let action_id = req_str(m, "action_id", &path)?;
        let outcome_str = req_str(m, "outcome", &path)?;
        let outcome = OutcomeState::parse(&outcome_str).map_err(|msg| ValidationError {
            path: format!("{}.outcome", path),
            message: msg,
        })?;
        let provider_reference = opt_str(m, "provider_reference", &path)?;
        let before_resource_version = opt_u64(m, "before_resource_version", &path)?;
        let after_resource_version = opt_u64(m, "after_resource_version", &path)?;
        let evidence = opt_str_list(m, "evidence", &path)?;
        let satisfied_postconditions = opt_str_list(m, "satisfied_postconditions", &path)?;
        let error = opt_str(m, "error", &path)?;
        let otel_trace_id = opt_str(m, "otel_trace_id", &path)?;
        let otel_span_id = opt_str(m, "otel_span_id", &path)?;
        let timestamp =
            opt_str(m, "timestamp", &path)?.unwrap_or_else(|| "1970-01-01T00:00:00Z".into());

        let mut observed_effects = Vec::new();
        if let Some(ev) = m.get("observed_effects") {
            let eseq = as_seq(ev, &format!("{}.observed_effects", path))?;
            for (eidx, eitem) in eseq.iter().enumerate() {
                let epath = format!("{}.observed_effects[{}]", path, eidx);
                let em = as_map(eitem, &epath)?;
                let kind_str = req_str(em, "kind", &epath)?;
                let kind = EffectKind::parse(&kind_str).map_err(|msg| ValidationError {
                    path: format!("{}.kind", epath),
                    message: msg,
                })?;
                let target = req_str(em, "target", &epath)?;
                observed_effects.push(ObservedEffect {
                    kind,
                    target,
                    amount: opt_f64(em, "amount", &epath)?.unwrap_or(0.0),
                    currency: opt_str(em, "currency", &epath)?,
                    records: opt_u64(em, "records", &epath)?.unwrap_or(0),
                    egress_mb: opt_f64(em, "egress_mb", &epath)?.unwrap_or(0.0),
                    messages: opt_u64(em, "messages", &epath)?.unwrap_or(0),
                });
            }
        }

        out.push(ActionObservation {
            action_id,
            outcome,
            provider_reference,
            before_resource_version,
            after_resource_version,
            observed_effects,
            evidence,
            satisfied_postconditions,
            error,
            otel_trace_id,
            otel_span_id,
            timestamp,
        });
    }
    Ok(out)
}

fn decode_authority(val: &YamlValue, path: &str) -> Result<Authority, ValidationError> {
    let m = as_map(val, path)?;
    Ok(Authority {
        principal: req_str(m, "principal", path)?,
        delegate: opt_str(m, "delegate", path)?,
        delegator: opt_str(m, "delegator", path)?,
        scopes: opt_str_list(m, "scopes", path)?,
        resource_scope: opt_str(m, "resource_scope", path)?,
        approval: opt_str(m, "approval", path)?,
        expiry: opt_str(m, "expiry", path)?,
        revoked: opt_bool(m, "revoked", path)?.unwrap_or(false),
    })
}

fn decode_freshness(val: &YamlValue, path: &str) -> Result<StateFreshness, ValidationError> {
    let m = as_map(val, path)?;
    Ok(StateFreshness {
        authorized_resource_version: opt_u64(m, "authorized_resource_version", path)?,
        current_resource_version: opt_u64(m, "current_resource_version", path)?,
        authorized_policy_version: opt_u64(m, "authorized_policy_version", path)?,
        current_policy_version: opt_u64(m, "current_policy_version", path)?,
        etag: opt_str(m, "etag", path)?,
    })
}

fn decode_budget(val: &YamlValue, path: &str) -> Result<Budget, ValidationError> {
    let m = as_map(val, path)?;
    let (money_max, money_currency) = match m.get("money") {
        Some(mv) => {
            let mm = as_map(mv, &format!("{}.money", path))?;
            (
                opt_f64(mm, "max", &format!("{}.money", path))?,
                opt_str(mm, "currency", &format!("{}.money", path))?,
            )
        }
        None => (None, None),
    };
    let messages_max = nested_max_u64(m, "messages", path)?;
    let records_modified_max = nested_max_u64(m, "records_modified", path)?;
    let destructive_actions_max = nested_max_u64(m, "destructive_actions", path)?;
    let data_egress_mb_max = nested_max_f64(m, "data_egress_mb", path)?;
    let high_risk_operations_max = nested_max_u64(m, "high_risk_operations", path)?;

    Ok(Budget {
        money_max,
        money_currency,
        messages_max,
        records_modified_max,
        destructive_actions_max,
        data_egress_mb_max,
        high_risk_operations_max,
    })
}

fn nested_max_u64(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, ValidationError> {
    let sub_path = format!("{}.{}", path, key);
    match m.get(key) {
        Some(YamlValue::Map(sm)) => opt_u64(sm, "max", &sub_path),
        Some(YamlValue::Int(v)) if *v >= 0 => Ok(Some(*v as u64)),
        Some(_) => Err(ValidationError {
            path: sub_path,
            message: "expected '{ max: <non-negative int> }' or integer".into(),
        }),
        None => Ok(None),
    }
}

fn nested_max_f64(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<f64>, ValidationError> {
    let sub_path = format!("{}.{}", path, key);
    match m.get(key) {
        Some(YamlValue::Map(sm)) => opt_f64(sm, "max", &sub_path),
        Some(YamlValue::Int(v)) if *v >= 0 => Ok(Some(*v as f64)),
        Some(YamlValue::Float(v)) if *v >= 0.0 => Ok(Some(*v)),
        Some(_) => Err(ValidationError {
            path: sub_path,
            message: "expected '{ max: <non-negative number> }' or number".into(),
        }),
        None => Ok(None),
    }
}

fn decode_action(val: &YamlValue, path: &str) -> Result<Action, ValidationError> {
    let m = as_map(val, path)?;
    let id = req_str(m, "id", path)?;
    let name = opt_str(m, "name", path)?.unwrap_or_else(|| id.clone());
    let mut targets = opt_str_list(m, "targets", path)?;
    if let Some(single_target) = opt_str(m, "target", path)? {
        if !targets.contains(&single_target) {
            targets.push(single_target);
        }
    }

    let depends_on = opt_str_list(m, "depends_on", path)?;
    let consumes_from = opt_str_list(m, "consumes_from", path)?;

    let effects_val = m.get("effects").ok_or_else(|| ValidationError {
        path: format!("{}.effects", path),
        message: "missing required field 'effects'".into(),
    })?;
    let effects_seq = as_seq(effects_val, &format!("{}.effects", path))?;
    let mut effects = Vec::with_capacity(effects_seq.len());
    for (idx, ev) in effects_seq.iter().enumerate() {
        let epath = format!("{}.effects[{}]", path, idx);
        effects.push(decode_effect(
            ev,
            &epath,
            targets.first().map(|s| s.as_str()),
        )?);
    }

    let default_rev = effects
        .iter()
        .map(|e| e.kind.default_min_reversibility())
        .max()
        .unwrap_or(Reversibility::R0Observational);

    let (reversibility, reversibility_provenance) = match opt_str(m, "reversibility", path)? {
        Some(r) => (
            Reversibility::parse(&r).map_err(|msg| ValidationError {
                path: format!("{}.reversibility", path),
                message: msg,
            })?,
            Provenance::Declared,
        ),
        None => (default_rev, Provenance::Inferred),
    };

    let idempotency = match m.get("idempotency") {
        Some(iv) => decode_idempotency(iv, &format!("{}.idempotency", path))?,
        None => IdempotencySpec::default(),
    };

    let preconditions = opt_str_list(m, "preconditions", path)?;
    let postconditions = opt_str_list(m, "postconditions", path)?;

    let availability_impact = match opt_str(m, "availability_impact", path)? {
        Some(s) => AvailabilityImpact::parse(&s).map_err(|msg| ValidationError {
            path: format!("{}.availability_impact", path),
            message: msg,
        })?,
        None => AvailabilityImpact::None,
    };

    let estimated_users = opt_u64(m, "estimated_users", path)?.unwrap_or(0);
    let regions = opt_str_list(m, "regions", path)?;
    let services = opt_str_list(m, "services", path)?;
    let external_boundary = opt_bool(m, "external_boundary", path)?
        .unwrap_or_else(|| effects.iter().any(|e| e.kind.is_external_boundary()));

    let authority = match m.get("authority") {
        Some(av) => Some(decode_authority(av, &format!("{}.authority", path))?),
        None => None,
    };

    let freshness = match m.get("freshness") {
        Some(fv) => Some(decode_freshness(fv, &format!("{}.freshness", path))?),
        None => None,
    };

    let hints = match m.get("hints") {
        Some(hv) => Some(decode_hints(hv, &format!("{}.hints", path))?),
        None => None,
    };

    Ok(Action {
        id,
        name,
        targets,
        depends_on,
        consumes_from,
        effects,
        reversibility,
        reversibility_provenance,
        idempotency,
        preconditions,
        postconditions,
        availability_impact,
        estimated_users,
        regions,
        services,
        external_boundary,
        authority,
        freshness,
        hints,
    })
}

fn decode_effect(
    val: &YamlValue,
    path: &str,
    default_target: Option<&str>,
) -> Result<Effect, ValidationError> {
    let m = as_map(val, path)?;
    let kind_str = req_str(m, "kind", path)?;
    let kind = EffectKind::parse(&kind_str).map_err(|msg| ValidationError {
        path: format!("{}.kind", path),
        message: msg,
    })?;

    let target = opt_str(m, "target", path)?
        .or_else(|| default_target.map(|s| s.to_string()))
        .ok_or_else(|| ValidationError {
            path: format!("{}.target", path),
            message: "effect requires 'target' when action has no targets".into(),
        })?;

    let sensitivity = match opt_str(m, "sensitivity", path)? {
        Some(s) => Sensitivity::parse(&s).map_err(|msg| ValidationError {
            path: format!("{}.sensitivity", path),
            message: msg,
        })?,
        None => Sensitivity::Internal,
    };

    let data_class = opt_str(m, "data_class", path)?;
    let temporal = match opt_str(m, "temporal", path)? {
        Some(s) => TemporalKind::parse(&s).map_err(|msg| ValidationError {
            path: format!("{}.temporal", path),
            message: msg,
        })?,
        None => TemporalKind::Immediate,
    };

    let provenance = match opt_str(m, "provenance", path)? {
        Some(s) => Provenance::parse(&s).map_err(|msg| ValidationError {
            path: format!("{}.provenance", path),
            message: msg,
        })?,
        None => Provenance::Declared,
    };

    let magnitude = if let Some(mag_val) = m.get("magnitude") {
        let mm = as_map(mag_val, &format!("{}.magnitude", path))?;
        EffectMagnitude {
            amount: opt_f64(mm, "amount", &format!("{}.magnitude", path))?.unwrap_or(0.0),
            currency: opt_str(mm, "currency", &format!("{}.magnitude", path))?,
            records: opt_u64(mm, "records", &format!("{}.magnitude", path))?.unwrap_or(0),
            egress_mb: opt_f64(mm, "egress_mb", &format!("{}.magnitude", path))?.unwrap_or(0.0),
            messages: opt_u64(mm, "messages", &format!("{}.magnitude", path))?.unwrap_or(0),
        }
    } else {
        EffectMagnitude {
            amount: opt_f64(m, "amount", path)?.unwrap_or(0.0),
            currency: opt_str(m, "currency", path)?,
            records: opt_u64(m, "records", path)?.unwrap_or(0),
            egress_mb: opt_f64(m, "egress_mb", path)?.unwrap_or(0.0),
            messages: opt_u64(m, "messages", path)?.unwrap_or(0),
        }
    };

    Ok(Effect {
        kind,
        target,
        sensitivity,
        data_class,
        magnitude,
        temporal,
        provenance,
    })
}

fn decode_idempotency(val: &YamlValue, path: &str) -> Result<IdempotencySpec, ValidationError> {
    let m = as_map(val, path)?;
    let mode = match opt_str(m, "mode", path)? {
        Some(s) => IdempotencyMode::parse(&s).map_err(|msg| ValidationError {
            path: format!("{}.mode", path),
            message: msg,
        })?,
        None => IdempotencyMode::UnknownRetry,
    };
    Ok(IdempotencySpec {
        mode,
        key_spec: opt_str(m, "key_spec", path)?,
        deduplication_window: opt_str(m, "deduplication_window", path)?,
        replay_policy: opt_str(m, "replay_policy", path)?,
    })
}

fn decode_hints(val: &YamlValue, path: &str) -> Result<ExternalHints, ValidationError> {
    let m = as_map(val, path)?;
    Ok(ExternalHints {
        source: opt_str(m, "source", path)?,
        read_only_hint: opt_bool(m, "read_only_hint", path)?,
        destructive_hint: opt_bool(m, "destructive_hint", path)?,
        idempotent_hint: opt_bool(m, "idempotent_hint", path)?,
        open_world_hint: opt_bool(m, "open_world_hint", path)?,
    })
}

/// Validate semantic integrity of a decoded `Plan`.
pub fn validate_plan(plan: &Plan) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if plan.actions.is_empty() {
        errors.push(ValidationError {
            path: "$.actions".into(),
            message: "plan must contain at least one action".into(),
        });
    }

    let mut action_ids = BTreeSet::new();
    for (idx, act) in plan.actions.iter().enumerate() {
        if act.id.trim().is_empty() {
            errors.push(ValidationError {
                path: format!("$.actions[{}].id", idx),
                message: "action id must not be empty".into(),
            });
        } else if !action_ids.insert(act.id.as_str()) {
            errors.push(ValidationError {
                path: format!("$.actions[{}].id", idx),
                message: format!("duplicate action id '{}'", act.id),
            });
        }
        if act.effects.is_empty() {
            errors.push(ValidationError {
                path: format!("$.actions[{}].effects", idx),
                message: format!("action '{}' must specify at least one effect", act.id),
            });
        }
        for (eidx, eff) in act.effects.iter().enumerate() {
            if eff.magnitude.amount < 0.0 || eff.magnitude.egress_mb < 0.0 {
                errors.push(ValidationError {
                    path: format!("$.actions[{}].effects[{}]", idx, eidx),
                    message: "negative magnitude values are prohibited".into(),
                });
            }
            if eff.magnitude.amount > 0.0 && eff.magnitude.currency.is_none() {
                errors.push(ValidationError {
                    path: format!("$.actions[{}].effects[{}].currency", idx, eidx),
                    message: "monetary effect requires explicit 'currency'".into(),
                });
            }
        }
    }

    // Verify dependency & data-flow references exist and contain no cycles.
    for (idx, act) in plan.actions.iter().enumerate() {
        for dep in act.depends_on.iter().chain(act.consumes_from.iter()) {
            if dep == &act.id {
                errors.push(ValidationError {
                    path: format!("$.actions[{}]", idx),
                    message: format!("action '{}' cannot depend on itself", act.id),
                });
            } else if !action_ids.contains(dep.as_str()) {
                errors.push(ValidationError {
                    path: format!("$.actions[{}]", idx),
                    message: format!("action '{}' references unknown action '{}'", act.id, dep),
                });
            }
        }
    }

    if errors.is_empty() && has_dependency_cycle(plan) {
        errors.push(ValidationError {
            path: "$.actions".into(),
            message: "action dependency/data-flow graph contains a cycle".into(),
        });
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn has_dependency_cycle(plan: &Plan) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Unvisited,
        Visiting,
        Visited,
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut state: BTreeMap<&str, State> = BTreeMap::new();
    for act in &plan.actions {
        state.insert(act.id.as_str(), State::Unvisited);
        let mut deps: Vec<&str> = act
            .depends_on
            .iter()
            .chain(act.consumes_from.iter())
            .map(|s| s.as_str())
            .collect();
        deps.sort();
        deps.dedup();
        adj.insert(act.id.as_str(), deps);
    }

    fn dfs<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, State>,
    ) -> bool {
        state.insert(node, State::Visiting);
        if let Some(deps) = adj.get(node) {
            for &dep in deps {
                match state.get(dep).copied() {
                    Some(State::Visiting) => return true,
                    Some(State::Unvisited) if dfs(dep, adj, state) => return true,
                    _ => {}
                }
            }
        }
        state.insert(node, State::Visited);
        false
    }

    let keys: Vec<&str> = state.keys().copied().collect();
    for k in keys {
        if state.get(k) == Some(&State::Unvisited) && dfs(k, &adj, &mut state) {
            return true;
        }
    }
    false
}

fn as_map<'a>(
    v: &'a YamlValue,
    path: &str,
) -> Result<&'a BTreeMap<String, YamlValue>, ValidationError> {
    match v {
        YamlValue::Map(m) => Ok(m),
        _ => Err(ValidationError {
            path: path.into(),
            message: "expected mapping".into(),
        }),
    }
}

fn as_seq<'a>(v: &'a YamlValue, path: &str) -> Result<&'a Vec<YamlValue>, ValidationError> {
    match v {
        YamlValue::Seq(s) => Ok(s),
        _ => Err(ValidationError {
            path: path.into(),
            message: "expected sequence".into(),
        }),
    }
}

fn req_str(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<String, ValidationError> {
    opt_str(m, key, path)?.ok_or_else(|| ValidationError {
        path: format!("{}.{}", path, key),
        message: format!("missing required string '{}'", key),
    })
}

fn opt_str(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<String>, ValidationError> {
    match m.get(key) {
        None | Some(YamlValue::Null) => Ok(None),
        Some(YamlValue::Str(s)) => Ok(Some(s.clone())),
        Some(YamlValue::Int(i)) => Ok(Some(i.to_string())),
        Some(YamlValue::Float(f)) => Ok(Some(f.to_string())),
        Some(YamlValue::Bool(b)) => Ok(Some(b.to_string())),
        Some(_) => Err(ValidationError {
            path: format!("{}.{}", path, key),
            message: format!("expected scalar string for '{}'", key),
        }),
    }
}

fn opt_bool(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<bool>, ValidationError> {
    match m.get(key) {
        None | Some(YamlValue::Null) => Ok(None),
        Some(YamlValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ValidationError {
            path: format!("{}.{}", path, key),
            message: format!("expected boolean for '{}'", key),
        }),
    }
}

fn opt_u64(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<u64>, ValidationError> {
    match m.get(key) {
        None | Some(YamlValue::Null) => Ok(None),
        Some(YamlValue::Int(i)) if *i >= 0 => Ok(Some(*i as u64)),
        Some(_) => Err(ValidationError {
            path: format!("{}.{}", path, key),
            message: format!("expected non-negative integer for '{}'", key),
        }),
    }
}

fn opt_f64(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Option<f64>, ValidationError> {
    match m.get(key) {
        None | Some(YamlValue::Null) => Ok(None),
        Some(YamlValue::Int(i)) => Ok(Some(*i as f64)),
        Some(YamlValue::Float(f)) => Ok(Some(*f)),
        Some(_) => Err(ValidationError {
            path: format!("{}.{}", path, key),
            message: format!("expected number for '{}'", key),
        }),
    }
}

fn opt_str_list(
    m: &BTreeMap<String, YamlValue>,
    key: &str,
    path: &str,
) -> Result<Vec<String>, ValidationError> {
    match m.get(key) {
        None | Some(YamlValue::Null) => Ok(Vec::new()),
        Some(YamlValue::Seq(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                match item {
                    YamlValue::Str(s) => out.push(s.clone()),
                    YamlValue::Int(i) => out.push(i.to_string()),
                    _ => {
                        return Err(ValidationError {
                            path: format!("{}.{}[{}]", path, key, idx),
                            message: "expected string element".into(),
                        });
                    }
                }
            }
            Ok(out)
        }
        Some(_) => Err(ValidationError {
            path: format!("{}.{}", path, key),
            message: format!("expected string list for '{}'", key),
        }),
    }
}

#[cfg(test)]
mod tests {
    use crate::parse_plan_yaml;

    #[test]
    fn rejects_cycle() {
        let yaml = r#"
schema_version: "0.1"
id: cycle-plan
intent: test cycle
authority:
  principal: alice
actions:
  - id: a
    depends_on: [b]
    effects:
      - kind: READ
        target: db://x
  - id: b
    depends_on: [a]
    effects:
      - kind: READ
        target: db://x
"#;
        let err = parse_plan_yaml(yaml).unwrap_err();
        assert!(err.contains("cycle"), "unexpected error: {}", err);
    }

    #[test]
    fn rejects_missing_currency_on_money() {
        let yaml = r#"
schema_version: "0.1"
id: bad-money
intent: missing currency
authority:
  principal: alice
actions:
  - id: pay
    effects:
      - kind: MONEY_TRANSFER
        target: acct://1
        amount: 100
"#;
        let err = parse_plan_yaml(yaml).unwrap_err();
        assert!(err.contains("currency"), "unexpected error: {}", err);
    }
}
