//! Strict RFC 8259 JSON parser producing `YamlValue` trees (zero external dependencies).

use std::collections::BTreeMap;

use crate::yaml::{ParseError, YamlValue};

/// Parse a JSON document into a `YamlValue`.
pub fn parse_json(input: &str) -> Result<YamlValue, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
        line: 1,
    };
    p.skip_ws();
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos < p.bytes.len() {
        return Err(ParseError {
            line: p.line,
            message: "unexpected trailing content in JSON".into(),
        });
    }
    Ok(val)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        if b == b'\n' {
            self.line += 1;
        }
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.next();
            } else {
                break;
            }
        }
    }

    fn err(&self, msg: impl Into<String>) -> ParseError {
        ParseError {
            line: self.line,
            message: msg.into(),
        }
    }

    fn parse_value(&mut self) -> Result<YamlValue, ParseError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(YamlValue::Str(self.parse_string()?)),
            Some(b't') => self.expect_lit(b"true", YamlValue::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", YamlValue::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", YamlValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(c) => Err(self.err(format!("unexpected JSON token '{}'", c as char))),
            None => Err(self.err("unexpected end of JSON input")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: YamlValue) -> Result<YamlValue, ParseError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("invalid JSON literal"))
        }
    }

    fn parse_object(&mut self) -> Result<YamlValue, ParseError> {
        self.next(); // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(YamlValue::Map(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(self.err("expected ':' after JSON object key"));
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => break,
                _ => return Err(self.err("expected ',' or '}' in JSON object")),
            }
        }
        Ok(YamlValue::Map(map))
    }

    fn parse_array(&mut self) -> Result<YamlValue, ParseError> {
        self.next(); // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(YamlValue::Seq(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => break,
                _ => return Err(self.err("expected ',' or ']' in JSON array")),
            }
        }
        Ok(YamlValue::Seq(items))
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        if self.next() != Some(b'"') {
            return Err(self.err("expected opening '\"'"));
        }
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => match self.next() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\x08'),
                    Some(b'f') => out.push('\x0c'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let cp = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            if self.bytes[self.pos..].starts_with(b"\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined =
                                        0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            return Err(self.err("invalid UTF-16 surrogate pair"));
                        }
                        let ch =
                            char::from_u32(cp).ok_or_else(|| self.err("invalid unicode scalar"))?;
                        out.push(ch);
                    }
                    _ => return Err(self.err("invalid JSON string escape")),
                },
                c if c < 0x20 => return Err(self.err("unescaped control character in JSON string")),
                c if c < 0x80 => out.push(c as char),
                first => {
                    // Multi-byte UTF-8 sequence starting at pos-1.
                    let start = self.pos - 1;
                    let width = if first & 0xE0 == 0xC0 {
                        2
                    } else if first & 0xF0 == 0xE0 {
                        3
                    } else if first & 0xF8 == 0xF0 {
                        4
                    } else {
                        return Err(self.err("invalid UTF-8 lead byte"));
                    };
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(self.err("truncated UTF-8 sequence"));
                    }
                    let s = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| self.err("invalid UTF-8 in JSON string"))?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err(self.err("unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u32, ParseError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("truncated \\uXXXX escape"));
        }
        let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("invalid hex in \\uXXXX"))?;
        let val =
            u32::from_str_radix(hex, 16).map_err(|_| self.err("invalid hex digit in \\uXXXX"))?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<YamlValue, ParseError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.next();
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.next();
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.next();
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            is_float = true;
            self.next();
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.next();
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.next();
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("invalid number"))?;
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(YamlValue::Int(i));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| self.err(format!("invalid JSON number '{}'", slice)))?;
        if !f.is_finite() {
            return Err(self.err("non-finite JSON number"));
        }
        Ok(YamlValue::Float(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_json_object_and_array() {
        let val = parse_json(r#"{"a": [1, true, null, "hi\n"]}"#).unwrap();
        match val {
            YamlValue::Map(m) => assert!(m.contains_key("a")),
            _ => panic!("expected map"),
        }
    }
}
