//! Event text: the message, then logfmt `key=value` fields.
use std::fmt::{self, Write as _};

use tracing::field::{Field, Visit};

pub(super) fn pair(out: &mut String, key: &str, value: &str) {
    if !out.is_empty() {
        out.push(' ');
    }
    out.push_str(key);
    out.push('=');
    quote(out, value);
}

pub(super) fn quote(out: &mut String, value: &str) {
    let plain = !value.is_empty()
        && !value
            .chars()
            .any(|c| c == ' ' || c == '=' || c == '"' || c == '\\' || c.is_control());
    if plain {
        out.push_str(value);
        return;
    }
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[derive(Default)]
pub(super) struct Fields {
    pub(super) message: String,
    pub(super) rest: String,
    scratch: String,
}

impl Fields {
    fn value(&mut self, field: &Field, value: fmt::Arguments<'_>) {
        if field.name() == "message" {
            let _ = self.message.write_fmt(value);
            return;
        }
        self.scratch.clear();
        let _ = self.scratch.write_fmt(value);
        pair(&mut self.rest, field.name(), &self.scratch);
    }

    pub(super) fn line(mut self) -> String {
        if self.rest.is_empty() {
            return self.message;
        }
        if self.message.is_empty() {
            return self.rest;
        }
        self.message.push(' ');
        self.message.push_str(&self.rest);
        self.message
    }
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        self.value(field, format_args!("{value}"));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.value(field, format_args!("{value}"));
    }

    // No crate logs floats; the default would link the float formatter.
    #[allow(clippy::cast_possible_truncation)]
    fn record_f64(&mut self, field: &Field, value: f64) {
        self.record_i64(field, value as i64);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.value(field, format_args!("{value:?}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logfmt_quotes_only_when_needed() {
        let mut out = String::new();
        pair(&mut out, "peer", "abc");
        pair(&mut out, "err", "no route");
        pair(&mut out, "empty", "");
        pair(&mut out, "eq", "a=b");
        pair(&mut out, "q", "say \"hi\"\\");
        pair(&mut out, "nl", "a\nb\tc\u{1b}");
        pair(&mut out, "utf", "\u{e9}t\u{e9}");
        assert_eq!(
            out,
            "peer=abc err=\"no route\" empty=\"\" eq=\"a=b\" q=\"say \\\"hi\\\"\\\\\" \
             nl=\"a\\nb\\tc\\u{1b}\" utf=\u{e9}t\u{e9}"
        );
    }
}
