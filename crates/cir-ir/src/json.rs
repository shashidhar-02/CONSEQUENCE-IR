//! Minimal deterministic JSON writer for canonical serialization.

use std::fmt::Write;

/// Deterministic JSON escaping for string literals.
pub fn escape_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Format an f64 deterministically (normalizing -0.0 to 0).
pub fn fmt_f64(v: f64) -> String {
    let clean = if v == 0.0 { 0.0 } else { v };
    if clean.fract() == 0.0 && clean.abs() < 1e15 {
        format!("{:.1}", clean)
    } else {
        format!("{}", clean)
    }
}

/// Simple JSON builder helper for deterministic, key-ordered JSON output.
pub struct JsonWriter {
    buf: String,
    pretty: bool,
    indent: usize,
}

impl JsonWriter {
    /// Create a compact canonical JSON writer (no whitespace, suitable for hashing).
    pub fn compact() -> Self {
        Self {
            buf: String::new(),
            pretty: false,
            indent: 0,
        }
    }

    /// Create a pretty-printed deterministic JSON writer.
    pub fn pretty() -> Self {
        Self {
            buf: String::new(),
            pretty: true,
            indent: 0,
        }
    }

    /// Consume the writer and return the serialized JSON string.
    pub fn finish(self) -> String {
        self.buf
    }

    fn write_indent(&mut self) {
        if self.pretty {
            for _ in 0..self.indent {
                self.buf.push_str("  ");
            }
        }
    }

    /// Write a raw pre-formatted JSON value.
    pub fn raw(&mut self, s: &str) {
        self.buf.push_str(s);
    }

    /// Write a string literal.
    pub fn str(&mut self, s: &str) {
        escape_json_string(s, &mut self.buf);
    }

    /// Write an optional string or null.
    pub fn opt_str(&mut self, v: Option<&str>) {
        match v {
            Some(s) => self.str(s),
            None => self.buf.push_str("null"),
        }
    }

    /// Write a boolean.
    pub fn bool(&mut self, v: bool) {
        self.buf.push_str(if v { "true" } else { "false" });
    }

    /// Write a signed integer.
    pub fn i64(&mut self, v: i64) {
        let _ = write!(&mut self.buf, "{}", v);
    }

    /// Write an unsigned integer.
    pub fn u64(&mut self, v: u64) {
        let _ = write!(&mut self.buf, "{}", v);
    }

    /// Write a floating-point number.
    pub fn f64(&mut self, v: f64) {
        self.buf.push_str(&fmt_f64(v));
    }

    /// Begin a JSON object, writing entries via closure.
    pub fn object<F>(&mut self, f: F)
    where
        F: FnOnce(&mut JsonObject<'_>),
    {
        self.buf.push('{');
        self.indent += 1;
        let mut obj = JsonObject {
            w: self,
            first: true,
        };
        f(&mut obj);
        let had_items = !obj.first;
        self.indent -= 1;
        if self.pretty && had_items {
            self.buf.push('\n');
            self.write_indent();
        }
        self.buf.push('}');
    }

    /// Begin a JSON array, writing items via closure.
    pub fn array<F>(&mut self, f: F)
    where
        F: FnOnce(&mut JsonArray<'_>),
    {
        self.buf.push('[');
        self.indent += 1;
        let mut arr = JsonArray {
            w: self,
            first: true,
        };
        f(&mut arr);
        let had_items = !arr.first;
        self.indent -= 1;
        if self.pretty && had_items {
            self.buf.push('\n');
            self.write_indent();
        }
        self.buf.push(']');
    }
}

/// Helper for emitting key-value fields inside a JSON object.
pub struct JsonObject<'a> {
    w: &'a mut JsonWriter,
    first: bool,
}

impl<'a> JsonObject<'a> {
    /// Emit a field with a closure writing its value.
    pub fn field<F>(&mut self, key: &str, f: F)
    where
        F: FnOnce(&mut JsonWriter),
    {
        if !self.first {
            self.w.buf.push(',');
        }
        self.first = false;
        if self.w.pretty {
            self.w.buf.push('\n');
            self.w.write_indent();
        }
        escape_json_string(key, &mut self.w.buf);
        self.w.buf.push(':');
        if self.w.pretty {
            self.w.buf.push(' ');
        }
        f(self.w);
    }

    /// Emit a string field.
    pub fn str(&mut self, key: &str, val: &str) {
        self.field(key, |w| w.str(val));
    }

    /// Emit an optional string field.
    pub fn opt_str(&mut self, key: &str, val: Option<&str>) {
        self.field(key, |w| w.opt_str(val));
    }

    /// Emit a bool field.
    pub fn bool(&mut self, key: &str, val: bool) {
        self.field(key, |w| w.bool(val));
    }

    /// Emit a u64 field.
    pub fn u64(&mut self, key: &str, val: u64) {
        self.field(key, |w| w.u64(val));
    }

    /// Emit an i64 field.
    pub fn i64(&mut self, key: &str, val: i64) {
        self.field(key, |w| w.i64(val));
    }

    /// Emit an f64 field.
    pub fn f64(&mut self, key: &str, val: f64) {
        self.field(key, |w| w.f64(val));
    }
}

/// Helper for emitting items inside a JSON array.
pub struct JsonArray<'a> {
    w: &'a mut JsonWriter,
    first: bool,
}

impl<'a> JsonArray<'a> {
    /// Emit a single array element via closure.
    pub fn item<F>(&mut self, f: F)
    where
        F: FnOnce(&mut JsonWriter),
    {
        if !self.first {
            self.w.buf.push(',');
        }
        self.first = false;
        if self.w.pretty {
            self.w.buf.push('\n');
            self.w.write_indent();
        }
        f(self.w);
    }

    /// Emit a string item.
    pub fn str(&mut self, val: &str) {
        self.item(|w| w.str(val));
    }
}
