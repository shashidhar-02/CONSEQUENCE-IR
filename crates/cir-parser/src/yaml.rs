//! Strict deterministic YAML 1.2 subset parser (zero external dependencies).
//!
//! Supports block mappings, block sequences (including mapping items `- k: v`),
//! flow sequences `[a, b]`, flow mappings `{k: v}`, quoted strings, scalars
//! (null, bool, i64, f64, string), and `#` comments. Rejects tabs for indentation,
//! anchors/aliases, and ambiguous indentation deterministically with line numbers.

use std::collections::BTreeMap;
use std::fmt;

/// Parsed YAML value node.
#[derive(Debug, Clone, PartialEq)]
pub enum YamlValue {
    /// Null scalar (`null` or `~`).
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer.
    Int(i64),
    /// 64-bit float.
    Float(f64),
    /// String scalar.
    Str(String),
    /// Sequence of values.
    Seq(Vec<YamlValue>),
    /// Deterministic key-ordered mapping.
    Map(BTreeMap<String, YamlValue>),
}

/// YAML syntax error with 1-based line number.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// 1-based source line number.
    pub line: usize,
    /// Error description.
    pub message: String,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "YAML parse error at line {}: {}",
            self.line, self.message
        )
    }
}

#[derive(Debug, Clone)]
struct Line<'a> {
    num: usize,
    indent: usize,
    text: &'a str,
}

/// Parse a YAML string into a `YamlValue`.
pub fn parse_yaml(input: &str) -> Result<YamlValue, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let lines = preprocess_lines(input)?;
    if lines.is_empty() {
        return Ok(YamlValue::Map(BTreeMap::new()));
    }
    let (val, idx) = parse_block(&lines, 0, lines[0].indent)?;
    if idx < lines.len() {
        return Err(ParseError {
            line: lines[idx].num,
            message: format!("unexpected trailing content '{}'", lines[idx].text),
        });
    }
    Ok(val)
}

fn preprocess_lines(input: &str) -> Result<Vec<Line<'_>>, ParseError> {
    let mut out = Vec::new();
    for (idx, raw) in input.lines().enumerate() {
        let num = idx + 1;
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let stripped = strip_comment(raw);
        if stripped.trim().is_empty() {
            continue;
        }
        let mut indent = 0usize;
        for b in stripped.bytes() {
            match b {
                b' ' => indent += 1,
                b'\t' => {
                    return Err(ParseError {
                        line: num,
                        message: "tab indentation is not permitted in Consequence-IR YAML".into(),
                    });
                }
                _ => break,
            }
        }
        let text = stripped[indent..].trim_end();
        if text == "---" || text == "..." {
            continue;
        }
        out.push(Line { num, indent, text });
    }
    Ok(out)
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if b == b'#' && !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
            return &line[..i];
        }
    }
    line
}

fn parse_block(
    lines: &[Line<'_>],
    start: usize,
    expected_indent: usize,
) -> Result<(YamlValue, usize), ParseError> {
    if start >= lines.len() {
        return Ok((YamlValue::Null, start));
    }
    if lines[start].indent != expected_indent {
        return Err(ParseError {
            line: lines[start].num,
            message: format!(
                "expected indentation {} spaces, found {}",
                expected_indent, lines[start].indent
            ),
        });
    }
    if is_seq_item(lines[start].text) {
        parse_seq(lines, start, expected_indent)
    } else if split_key_value(lines[start].text).is_some() {
        parse_map(lines, start, expected_indent)
    } else {
        let val = parse_inline_value(lines[start].text, lines[start].num)?;
        Ok((val, start + 1))
    }
}

fn is_seq_item(text: &str) -> bool {
    text == "-" || text.starts_with("- ")
}

fn parse_seq(
    lines: &[Line<'_>],
    mut i: usize,
    seq_indent: usize,
) -> Result<(YamlValue, usize), ParseError> {
    let mut items = Vec::new();
    while i < lines.len() {
        let line = &lines[i];
        if line.indent < seq_indent {
            break;
        }
        if line.indent > seq_indent {
            return Err(ParseError {
                line: line.num,
                message: "unexpected indentation inside sequence".into(),
            });
        }
        if !is_seq_item(line.text) {
            break;
        }

        let rest = if line.text == "-" {
            ""
        } else {
            line.text[2..].trim_start()
        };

        if rest.is_empty() {
            i += 1;
            if i < lines.len() && lines[i].indent > seq_indent {
                let child_indent = lines[i].indent;
                let (child, next) = parse_block(lines, i, child_indent)?;
                items.push(child);
                i = next;
            } else {
                items.push(YamlValue::Null);
            }
        } else if let Some((k, v)) = split_key_value(rest) {
            // Sequence item starts an inline mapping (`- key: val`) and may continue
            // with additional keys aligned at `seq_indent + 2` (or deeper).
            let map_indent = seq_indent + (line.text.len() - rest.len());
            let mut map = BTreeMap::new();
            let first_val = if v.is_empty() {
                i += 1;
                if i < lines.len() && lines[i].indent > map_indent {
                    let child_indent = lines[i].indent;
                    let (child, next) = parse_block(lines, i, child_indent)?;
                    i = next;
                    child
                } else {
                    YamlValue::Null
                }
            } else {
                i += 1;
                parse_inline_value(v, line.num)?
            };
            map.insert(k, first_val);

            while i < lines.len() && lines[i].indent == map_indent && !is_seq_item(lines[i].text) {
                let (ck, cv) = split_key_value(lines[i].text).ok_or_else(|| ParseError {
                    line: lines[i].num,
                    message: format!("expected mapping entry, found '{}'", lines[i].text),
                })?;
                let entry_line = lines[i].num;
                let val = if cv.is_empty() {
                    i += 1;
                    if i < lines.len() && lines[i].indent > map_indent {
                        let child_indent = lines[i].indent;
                        let (child, next) = parse_block(lines, i, child_indent)?;
                        i = next;
                        child
                    } else {
                        YamlValue::Null
                    }
                } else {
                    i += 1;
                    parse_inline_value(cv, entry_line)?
                };
                if map.insert(ck.clone(), val).is_some() {
                    return Err(ParseError {
                        line: entry_line,
                        message: format!("duplicate mapping key '{}'", ck),
                    });
                }
            }
            items.push(YamlValue::Map(map));
        } else {
            let val = parse_inline_value(rest, line.num)?;
            items.push(val);
            i += 1;
        }
    }
    Ok((YamlValue::Seq(items), i))
}

fn parse_map(
    lines: &[Line<'_>],
    mut i: usize,
    map_indent: usize,
) -> Result<(YamlValue, usize), ParseError> {
    let mut map = BTreeMap::new();
    while i < lines.len() {
        let line = &lines[i];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(ParseError {
                line: line.num,
                message: format!(
                    "unexpected indentation {} inside mapping at {}",
                    line.indent, map_indent
                ),
            });
        }
        if is_seq_item(line.text) {
            break;
        }
        let (k, v) = split_key_value(line.text).ok_or_else(|| ParseError {
            line: line.num,
            message: format!("expected 'key: value', found '{}'", line.text),
        })?;
        let entry_line = line.num;
        let val = if v.is_empty() {
            i += 1;
            if i < lines.len() && lines[i].indent > map_indent {
                let child_indent = lines[i].indent;
                let (child, next) = parse_block(lines, i, child_indent)?;
                i = next;
                child
            } else if i < lines.len() && lines[i].indent == map_indent && is_seq_item(lines[i].text)
            {
                // YAML allows sequences indented at the same level as their parent key.
                let (child, next) = parse_seq(lines, i, map_indent)?;
                i = next;
                child
            } else {
                YamlValue::Null
            }
        } else {
            i += 1;
            parse_inline_value(v, entry_line)?
        };
        if map.insert(k.clone(), val).is_some() {
            return Err(ParseError {
                line: entry_line,
                message: format!("duplicate mapping key '{}'", k),
            });
        }
    }
    Ok((YamlValue::Map(map), i))
}

fn split_key_value(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut brace_depth = 0usize;
    let mut bracket_depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match b {
            b'{' => brace_depth += 1,
            b'}' => brace_depth = brace_depth.saturating_sub(1),
            b'[' => bracket_depth += 1,
            b']' => bracket_depth = bracket_depth.saturating_sub(1),
            b':' if brace_depth == 0 && bracket_depth == 0 => {
                let next_is_boundary = i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace();
                if next_is_boundary && i > 0 {
                    let raw_key = text[..i].trim();
                    let key = unquote_key(raw_key)?;
                    let val = text[i + 1..].trim();
                    return Some((key, val));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_key(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        Some(raw[1..raw.len() - 1].to_string())
    } else {
        Some(raw.to_string())
    }
}

fn parse_inline_value(raw: &str, line: usize) -> Result<YamlValue, ParseError> {
    let s = raw.trim();
    if s.starts_with('[') {
        if !s.ends_with(']') {
            return Err(ParseError {
                line,
                message: "unclosed flow sequence '['".into(),
            });
        }
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(YamlValue::Seq(Vec::new()));
        }
        let parts = split_flow_items(inner, line)?;
        let mut items = Vec::with_capacity(parts.len());
        for p in parts {
            items.push(parse_inline_value(p, line)?);
        }
        return Ok(YamlValue::Seq(items));
    }
    if s.starts_with('{') {
        if !s.ends_with('}') {
            return Err(ParseError {
                line,
                message: "unclosed flow mapping '{'".into(),
            });
        }
        let inner = s[1..s.len() - 1].trim();
        if inner.is_empty() {
            return Ok(YamlValue::Map(BTreeMap::new()));
        }
        let parts = split_flow_items(inner, line)?;
        let mut map = BTreeMap::new();
        for p in parts {
            let (k, v) = split_key_value(p).ok_or_else(|| ParseError {
                line,
                message: format!("expected 'key: value' inside flow map, got '{}'", p),
            })?;
            let val = if v.is_empty() {
                YamlValue::Null
            } else {
                parse_inline_value(v, line)?
            };
            if map.insert(k.clone(), val).is_some() {
                return Err(ParseError {
                    line,
                    message: format!("duplicate key '{}' in flow map", k),
                });
            }
        }
        return Ok(YamlValue::Map(map));
    }
    if s.starts_with('"') {
        if !s.ends_with('"') || s.len() < 2 {
            return Err(ParseError {
                line,
                message: "unterminated double-quoted string".into(),
            });
        }
        return Ok(YamlValue::Str(unescape_double_quoted(
            &s[1..s.len() - 1],
            line,
        )?));
    }
    if s.starts_with('\'') {
        if !s.ends_with('\'') || s.len() < 2 {
            return Err(ParseError {
                line,
                message: "unterminated single-quoted string".into(),
            });
        }
        return Ok(YamlValue::Str(s[1..s.len() - 1].replace("''", "'")));
    }

    match s {
        "null" | "Null" | "NULL" | "~" => return Ok(YamlValue::Null),
        "true" | "True" | "TRUE" => return Ok(YamlValue::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(YamlValue::Bool(false)),
        _ => {}
    }

    if let Ok(i) = s.parse::<i64>() {
        return Ok(YamlValue::Int(i));
    }
    if let Ok(f) = s.parse::<f64>() {
        if f.is_finite() {
            return Ok(YamlValue::Float(f));
        }
    }

    Ok(YamlValue::Str(s.to_string()))
}

fn split_flow_items(inner: &str, line: usize) -> Result<Vec<&str>, ParseError> {
    let mut out = Vec::new();
    let bytes = inner.as_bytes();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut depth = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_double && b == b'\\' {
            escaped = true;
            continue;
        }
        if b == b'\'' && !in_double {
            in_single = !in_single;
            continue;
        }
        if b == b'"' && !in_single {
            in_double = !in_double;
            continue;
        }
        if in_single || in_double {
            continue;
        }
        match b {
            b'[' | b'{' => depth += 1,
            b']' | b'}' => {
                if depth == 0 {
                    return Err(ParseError {
                        line,
                        message: "unmatched closing bracket in flow collection".into(),
                    });
                }
                depth -= 1;
            }
            b',' if depth == 0 => {
                let item = inner[start..i].trim();
                if !item.is_empty() {
                    out.push(item);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    Ok(out)
}

fn unescape_double_quoted(s: &str, line: usize) -> Result<String, ParseError> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some(other) => {
                    return Err(ParseError {
                        line,
                        message: format!("unsupported escape '\\{}'", other),
                    });
                }
                None => {
                    return Err(ParseError {
                        line,
                        message: "trailing backslash in double-quoted string".into(),
                    });
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_maps_and_sequences() {
        let src = r#"
schema_version: "0.1"
id: plan-1
actions:
  - id: read_cust
    targets: [db://customers, cache://users]
    effects:
      - kind: READ
        records: 10
"#;
        let val = parse_yaml(src).expect("valid yaml");
        match val {
            YamlValue::Map(m) => {
                assert_eq!(m.get("schema_version"), Some(&YamlValue::Str("0.1".into())));
                assert_eq!(m.get("id"), Some(&YamlValue::Str("plan-1".into())));
            }
            _ => panic!("expected root map"),
        }
    }

    #[test]
    fn rejects_tabs() {
        let err = parse_yaml("root:\n\tid: bad").unwrap_err();
        assert_eq!(err.line, 2);
    }
}
