//! Deterministic YAML/JSON parser and structural IR validator for Consequence-IR.

pub mod json_parse;
pub mod validate;
pub mod yaml;

use cir_ir::{ActionObservation, Plan};

pub use json_parse::parse_json;
pub use validate::{decode_observations, ValidationError, ValidationReport};
pub use yaml::{parse_yaml, ParseError, YamlValue};

/// Parse a YAML or JSON document automatically based on leading non-whitespace character.
pub fn parse_document(input: &str) -> Result<YamlValue, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let trimmed = input.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        parse_json(input)
    } else {
        parse_yaml(input)
    }
}

/// Parse a Consequence-IR YAML (or JSON) document into a validated canonical `Plan`.
pub fn parse_plan_yaml(input: &str) -> Result<Plan, String> {
    let doc = parse_document(input).map_err(|e| e.to_string())?;
    let plan = validate::decode_plan(&doc).map_err(|e| e.to_string())?;
    validate::validate_plan(&plan).map_err(|errs| {
        errs.into_iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    })?;
    Ok(plan)
}

/// Parse runtime execution observations from YAML or JSON.
pub fn parse_observations_yaml(input: &str) -> Result<Vec<ActionObservation>, String> {
    let doc = parse_document(input).map_err(|e| e.to_string())?;
    validate::decode_observations(&doc).map_err(|e| e.to_string())
}
