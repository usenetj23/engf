
const MAXIMUM_DEPTH: usize = 32;
const MAXIMUM_VALUES: usize = 200_000;

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(f64),
    Text(String),
    List(Vec<Value>),
    Object(Vec<(String, Value)>),
}

impl Value {
    pub fn read(bytes: &[u8]) -> Option<Value> {
        Value::read_up_to(MAXIMUM_VALUES, bytes)
    }

    pub fn read_up_to(maximum: usize, bytes: &[u8]) -> Option<Value> {
        let mut parser = Parser { rest: std::str::from_utf8(bytes).ok()?, values: 0, maximum };
        let value = parser.value(0)?;
        parser.skip_space();
        parser.rest.is_empty().then_some(value)
    }

    pub fn get(&self, name: &str) -> Option<&Value> {
        let Value::Object(members) = self else { return None };
        members.iter().find(|(key, _)| key == name).map(|(_, value)| value)
    }

    pub fn text(&self) -> Option<&str> {
        if let Value::Text(text) = self { Some(text) } else { None }
    }

    pub fn list(&self) -> &[Value] {
        if let Value::List(items) = self { items } else { &[] }
    }
}

struct Parser<'a> {
    rest: &'a str,
    values: usize,
    maximum: usize,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        self.rest = self.rest.trim_start_matches([' ', '\t', '\n', '\r']);
    }

    fn takes(&mut self, mark: &str) -> bool {
        self.skip_space();
        let rest = self.rest.strip_prefix(mark);
        self.rest = rest.unwrap_or(self.rest);
        rest.is_some()
    }

    fn next(&mut self) -> Option<char> {
        let mut letters = self.rest.chars();
        let letter = letters.next()?;
        self.rest = letters.as_str();
        Some(letter)
    }

    fn value(&mut self, depth: usize) -> Option<Value> {
        self.values = self.values.checked_add(1)?;
        if depth > MAXIMUM_DEPTH || self.values > self.maximum {
            return None;
        }
        let inner = depth.checked_add(1)?;
        self.skip_space();
        match self.rest.chars().next()? {
            '{' => self.object(inner),
            '[' => self.items(inner),
            '"' => self.string().map(Value::Text),
            't' => self.takes("true").then_some(Value::Bool(true)),
            'f' => self.takes("false").then_some(Value::Bool(false)),
            'n' => self.takes("null").then_some(Value::Null),
            _ => self.number(),
        }
    }

    fn object(&mut self, depth: usize) -> Option<Value> {
        let mut members = Vec::new();
        self.next()?;
        if self.takes("}") {
            return Some(Value::Object(members));
        }
        loop {
            self.skip_space();
            let name = self.string()?;
            if !self.takes(":") {
                return None;
            }
            members.push((name, self.value(depth)?));
            if self.takes("}") {
                return Some(Value::Object(members));
            }
            if !self.takes(",") {
                return None;
            }
        }
    }

    fn items(&mut self, depth: usize) -> Option<Value> {
        let mut items = Vec::new();
        self.next()?;
        if self.takes("]") {
            return Some(Value::List(items));
        }
        loop {
            items.push(self.value(depth)?);
            if self.takes("]") {
                return Some(Value::List(items));
            }
            if !self.takes(",") {
                return None;
            }
        }
    }

    fn number(&mut self) -> Option<Value> {
        let end = self.rest.find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.' | 'e' | 'E')).unwrap_or(self.rest.len());
        let (digits, rest) = self.rest.split_at_checked(end)?;
        let whole = digits.strip_prefix('-').unwrap_or(digits);
        let leads = whole.starts_with(|c: char| c.is_ascii_digit())
            && !(whole.starts_with('0') && whole.chars().nth(1).is_some_and(|c| c.is_ascii_digit()));
        self.rest = rest;
        digits.parse().ok().filter(|number: &f64| leads && number.is_finite() && !digits.ends_with('.')).map(Value::Number)
    }

    fn string(&mut self) -> Option<String> {
        let mut text = String::new();
        if self.next()? != '"' {
            return None;
        }
        loop {
            match self.next()? {
                '"' => return Some(text),
                '\\' => text.push(self.escaped()?),
                letter if letter < ' ' => return None,
                letter => text.push(letter),
            }
        }
    }

    fn escaped(&mut self) -> Option<char> {
        Some(match self.next()? {
            'b' => '\u{8}',
            'f' => '\u{c}',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'u' => return self.unicode(),
            letter @ ('"' | '\\' | '/') => letter,
            _ => return None,
        })
    }

    fn unit(&mut self) -> Option<u16> {
        let (digits, rest) = self.rest.split_at_checked(4)?;
        self.rest = rest;
        digits.bytes().all(|b| b.is_ascii_hexdigit()).then(|| u16::from_str_radix(digits, 16).ok())?
    }

    fn unicode(&mut self) -> Option<char> {
        let first = self.unit()?;
        let mut units = vec![first];
        if (0xD800..0xDC00).contains(&first) {
            if let Some(rest) = self.rest.strip_prefix("\\u") {
                let before = self.rest;
                self.rest = rest;
                let second = self.unit()?;
                if (0xDC00..0xE000).contains(&second) { units.push(second) } else { self.rest = before }
            }
        }
        char::decode_utf16(units).next().map(|letter| letter.unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_every_kind_of_value() {
        let value = Value::read(br#" {"a":[1,-2.5e1,0,true,false,null],"b":{"c":"x"},"b":2,"e":{},"l":[]} "#).unwrap();
        let numbers = [Value::Number(1.0), Value::Number(-25.0), Value::Number(0.0), Value::Bool(true), Value::Bool(false), Value::Null];
        assert_eq!(value.get("a").unwrap().list(), numbers);
        assert_eq!(value.get("b").unwrap().get("c").unwrap().text(), Some("x"), "the first of two");
        assert!(value.get("z").is_none() && value.text().is_none() && value.list().is_empty());
    }

    #[test]
    fn reads_escapes() {
        let read = |text: &str| Value::read(text.as_bytes()).and_then(|v| v.text().map(str::to_owned));
        assert_eq!(read(r#""\"\\\/\b\f\n\r\t\u0105ą""#).unwrap(), "\"\\/\u{8}\u{c}\n\r\tąą");
        assert_eq!(read(r#""\ud83d\ude00""#).unwrap(), "😀");
        assert_eq!(read(r#""\ud83dx""#).unwrap(), "\u{fffd}x");
        assert_eq!(read(r#""\ud83d\u0041""#).unwrap(), "\u{fffd}A");
        for broken in [r#""\u12""#, r#""\u+123""#, r#""\x""#, "\"a\nb\"", "\"open", r#""\ud83d\u00"#] {
            assert_eq!(read(broken), None, "{broken}");
        }
    }

    #[test]
    fn refuses_what_is_not_json() {
        for broken in ["", " ", "{", "[1,]", "{\"a\":1,}", "{a:1}", "{\"a\" 1}", "[1 2]", "1 2", "tru", "01", "-", "+1", ".5", "1.", "1e999", "nan", "--1"] {
            assert_eq!(Value::read(broken.as_bytes()), None, "{broken}");
        }
        assert_eq!(Value::read(&[b'"', 0xFF, b'"']), None);
    }

    #[test]
    fn depth_and_size_are_limited() {
        let nested = |depth: usize| "[".repeat(depth) + &"]".repeat(depth);
        assert!(Value::read(nested(MAXIMUM_DEPTH).as_bytes()).is_some());
        assert!(Value::read(nested(100_000).as_bytes()).is_none());
        assert!(Value::read(format!("[{}1]", "1,".repeat(MAXIMUM_VALUES)).as_bytes()).is_none());
    }
}
