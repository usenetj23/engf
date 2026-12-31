
use crate::json::{write_text, Value};
use crate::masking;
use crate::plain;

use super::tools::MAXIMUM_ROWS;

pub const MAXIMUM_TEXT: usize = 600;
pub const MAXIMUM_BYTES: usize = 65_536;
const ENVELOPE_BYTES: usize = 2_048;
const MAXIMUM_DEPTH: usize = 8;
const MAXIMUM_FIELDS: usize = 50;
const MAXIMUM_VALUES: usize = 4_000_000;
const KEPT_AS_IS: [&str; 4] = ["id", "rule_id", "host", "address"];

pub fn result(content: Value, is_error: bool) -> Vec<(String, Value)> {
    let text = Value::object([("type", "text".into()), ("text", Value::Text(content.write()))]);
    vec![("content".into(), Value::List(vec![text])), ("structuredContent".into(), content), ("isError".into(), Value::Bool(is_error))]
}

pub fn message(text: Value) -> Value {
    Value::object([("message", text)])
}

pub fn text(text: &str, is_kept: bool) -> String {
    let end = text.char_indices().nth(MAXIMUM_TEXT.saturating_mul(4)).map_or(text.len(), |(end, _)| end);
    let start = text.get(..end).unwrap_or(text);
    let shown = if is_kept { start.to_owned() } else { masking::line(start) };
    plain::line(&shown, MAXIMUM_TEXT, true)
}

pub fn fitting(output: &str, limit: Option<usize>) -> Value {
    let mut cleaner = Cleaner { is_cut: false };
    match Value::read_exact(MAXIMUM_VALUES, output.as_bytes()) {
        Some(Value::List(rows)) => cleaner.rows(&rows, limit),
        Some(fields @ Value::Object(_)) => {
            let result = cleaner.clean(&fields, "", 0);
            let content = Value::object([("result", result), ("truncated", Value::Bool(cleaner.is_cut))]);
            if room(&content) <= MAXIMUM_BYTES {
                return content;
            }
            Value::object([("message", "The answer is too long to show.".into()), ("truncated", Value::Bool(true))])
        }
        _ => message(Value::Text(text(output, false))),
    }
}

fn twice(written: &str) -> usize {
    let mut inside = String::with_capacity(written.len());
    write_text(written, &mut inside);
    written.len().saturating_add(inside.len()).saturating_sub(2)
}

fn room(content: &Value) -> usize {
    let around = Value::Object(result(Value::Null, false)).write().len();
    twice(&content.write()).saturating_add(around).saturating_add(ENVELOPE_BYTES)
}

struct Cleaner {
    is_cut: bool,
}

impl Cleaner {
    fn rows(&mut self, rows: &[Value], limit: Option<usize>) -> Value {
        let mut kept: Vec<Value> = rows.iter().take(MAXIMUM_ROWS).map(|row| self.clean(row, "", 0)).collect();
        let found = Value::Whole(i64::try_from(rows.len()).unwrap_or(i64::MAX));
        let content = |items: Vec<Value>, is_cut: bool| {
            let counts = match limit {
                Some(limit) => [("fetched", found.clone()), ("more_possible", Value::Bool(rows.len() >= limit))].to_vec(),
                None => [("total", found.clone())].to_vec(),
            };
            let mut members = vec![("items".to_owned(), Value::List(items)), ("truncated".to_owned(), Value::Bool(is_cut))];
            members.extend(counts.into_iter().map(|(name, value)| (name.to_owned(), value)));
            Value::Object(members)
        };
        let mut size = room(&content(Vec::new(), false));
        let fits = kept
            .iter()
            .take_while(|row| {
                size = size.saturating_add(twice(&row.write())).saturating_add(2);
                size <= MAXIMUM_BYTES
            })
            .count();
        kept.truncate(fits);
        content(kept, fits < rows.len() || self.is_cut)
    }

    fn clean(&mut self, value: &Value, key: &str, depth: usize) -> Value {
        if depth >= MAXIMUM_DEPTH {
            self.is_cut = true;
            return "…".into();
        }
        let inner = depth.saturating_add(1);
        match value {
            Value::Text(value) => Value::Text(text(value, KEPT_AS_IS.contains(&key))),
            Value::List(values) => {
                self.is_cut |= values.len() > MAXIMUM_FIELDS;
                Value::List(values.iter().take(MAXIMUM_FIELDS).map(|value| self.clean(value, key, inner)).collect())
            }
            Value::Object(fields) => {
                self.is_cut |= fields.len() > MAXIMUM_FIELDS;
                let mut fields: Vec<&(String, Value)> = fields.iter().collect();
                fields.sort_by(|a, b| a.0.cmp(&b.0));
                let mut kept: Vec<(String, Value)> = Vec::new();
                for (name, field) in fields.into_iter().take(MAXIMUM_FIELDS) {
                    let shown = text(name, true);
                    kept.retain(|(other, _)| *other != shown);
                    let cleaned = self.clean(field, name, inner);
                    let total = Some(field.list().len()).filter(|count| *count > MAXIMUM_FIELDS).and_then(|count| i64::try_from(count).ok());
                    if let Some(total) = total {
                        let name = format!("{shown}_total");
                        kept.retain(|(other, _)| *other != name);
                        kept.push((name, Value::Whole(total)));
                    }
                    kept.push((shown, cleaned));
                }
                Value::Object(kept)
            }
            other => other.clone(),
        }
    }
}
