
use crate::json::Value;
use crate::plain::is_control;

const MAXIMUM_VALUES: usize = 1_000_000;

impl Value {
    pub fn foreign(maximum_bytes: usize, bytes: &[u8]) -> Option<Value> {
        Value::foreign_up_to(MAXIMUM_VALUES, maximum_bytes, bytes)
    }

    pub fn foreign_up_to(maximum_values: usize, maximum_bytes: usize, bytes: &[u8]) -> Option<Value> {
        Value::foreign_as(maximum_values, maximum_bytes, bytes, false)
    }

    pub fn foreign_repeated(maximum_values: usize, maximum_bytes: usize, bytes: &[u8]) -> Option<Value> {
        Value::foreign_as(maximum_values, maximum_bytes, bytes, true)
    }

    fn foreign_as(maximum_values: usize, maximum_bytes: usize, bytes: &[u8], keeps_repeated: bool) -> Option<Value> {
        if bytes.len() > maximum_bytes {
            return None;
        }
        Value::read_written(maximum_values, bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes), keeps_repeated)
    }

    pub fn int(&self) -> Option<i64> {
        if let Value::Bool(is_on) = self { Some(i64::from(*is_on)) } else { self.whole() }
    }

    pub fn count(&self) -> i64 {
        match self {
            Value::Number(number) => *number as i64,
            Value::Text(text) => text.parse().unwrap_or(0),
            other => other.int().unwrap_or(0),
        }
    }

    pub fn flag(&self) -> Option<bool> {
        match self {
            Value::Bool(is_on) => Some(*is_on),
            Value::Whole(0 | 1) | Value::Number(_) => self.whole().filter(|number| matches!(number, 0 | 1)).map(|number| number == 1),
            _ => None,
        }
    }

    pub fn items(&self) -> Option<&[Value]> {
        if let Value::List(items) = self { Some(items) } else { None }
    }

    pub fn members(&self) -> Option<&[(String, Value)]> {
        if let Value::Object(members) = self { Some(members) } else { None }
    }

    pub fn all_texts(&self) -> Option<Vec<&str>> {
        self.items()?.iter().map(Value::text).collect()
    }

    pub fn all_ints(&self) -> Option<Vec<i64>> {
        self.items()?.iter().map(Value::int).collect()
    }

    pub fn all_objects(&self) -> Option<&[Value]> {
        self.items().filter(|items| items.iter().all(Value::is_object))
    }

    pub fn text_at(&self, name: &str) -> Option<&str> {
        self.get(name)?.text()
    }

    pub fn int_at(&self, name: &str) -> Option<i64> {
        self.get(name)?.int()
    }

    pub fn count_at(&self, name: &str) -> i64 {
        self.get(name).map_or(0, Value::count)
    }

    pub fn object_at(&self, name: &str) -> Option<&Value> {
        self.get(name).filter(|value| value.is_object())
    }

    pub fn texts_at(&self, name: &str) -> Vec<&str> {
        self.get(name).and_then(Value::all_texts).unwrap_or_default()
    }

    pub fn objects_at(&self, name: &str) -> &[Value] {
        self.get(name).and_then(Value::all_objects).unwrap_or_default()
    }
}

pub fn cut(text: &str, letters: usize) -> &str {
    text.char_indices().nth(letters).and_then(|(end, _)| text.get(..end)).unwrap_or(text)
}

pub fn line(text: &str, letters: usize) -> Option<String> {
    let line: String = text.chars().map(|c| if is_control(c) { ' ' } else { c }).take(letters).collect();
    (!line.is_empty()).then_some(line)
}

pub fn trimmed(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() || c == '\u{200b}')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(json: &str) -> Value {
        Value::foreign(1000, json.as_bytes()).unwrap()
    }

    #[test]
    fn numbers_as_services_write_them() {
        for (json, int, count, flag) in [
            ("5", Some(5), 5, None), ("5.0", Some(5), 5, None), ("5.9", None, 5, None), ("-5.9", None, -5, None), ("true", Some(1), 1, Some(true)),
            ("0", Some(0), 0, Some(false)), ("1.0", Some(1), 1, Some(true)), ("\"7\"", None, 7, None), ("\"7a\"", None, 0, None), ("null", None, 0, None),
            ("1e30", None, i64::MAX, None), ("9223372036854775808", None, i64::MAX, None), ("[1]", None, 0, None),
        ] {
            let value = read(json);
            assert_eq!((value.int(), value.count(), value.flag()), (int, count, flag), "{json}");
        }
    }

    #[test]
    fn what_is_read_and_what_is_not() {
        assert_eq!(read("\u{feff}{\"a\":1,\"a\":2,}").int_at("a"), Some(1));
        assert_eq!(read("[1,2.0,true]").all_ints(), Some(vec![1, 2, 1]));
        assert_eq!((read("[\"a\",1]").all_texts(), read("[{},1]").all_objects()), (None, None));
        assert!(read("{\"a\":[{},1]}").objects_at("a").is_empty());
        for broken in [&b"{\"a\":\"\xff\"}"[..], br#"["\ud800"]"#, b"[1] x", b"[1e400]", b"{", b"[\0]", b"{\0\"\0a\0"] {
            assert_eq!(Value::foreign(1000, broken), None);
        }
        assert_eq!(Value::foreign(2, b"[1]"), None);
        assert_eq!(Value::foreign_up_to(2, 9, b"[1,2]"), None);
    }

    #[test]
    fn texts_are_cut_and_made_one_line() {
        assert_eq!((cut("żółw", 2), cut("ab", 2), cut("", 0)), ("żó", "ab", ""));
        assert_eq!(line("a\r\nb\u{202e}c", 5), Some("a  b ".into()));
        assert_eq!((line("", 5), line("\n", 5)), (None, Some(" ".into())));
        assert_eq!(trimmed("\u{200b}\n a b\u{a0}"), "a b");
    }
}
