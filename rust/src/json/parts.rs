
use super::Parser;

pub fn items(text: &str) -> Option<Vec<&str>> {
    let mut parser = begun(text, "[")?;
    let mut items = Vec::new();
    let mut is_over = parser.takes("]");
    while !is_over {
        items.push(parser.part()?);
        is_over = parser.goes_on("]")?;
    }
    parser.is_done().then_some(items)
}

pub fn members(text: &str) -> Option<Vec<(String, &str)>> {
    let mut parser = begun(text, "{")?;
    let mut members = Vec::new();
    let mut is_over = parser.takes("}");
    while !is_over {
        parser.skip_space();
        let name = parser.string().filter(|_| !parser.is_broken)?;
        if !parser.takes(":") {
            return None;
        }
        members.push((name, parser.part()?));
        is_over = parser.goes_on("}")?;
    }
    parser.is_done().then_some(members)
}

fn begun<'a>(text: &'a str, mark: &str) -> Option<Parser<'a>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut parser = Parser { takes_last_comma: true, ..Parser::new(0, text.as_bytes())? };
    parser.takes(mark).then_some(parser)
}

impl<'a> Parser<'a> {
    fn is_done(&mut self) -> bool {
        self.skip_space();
        self.rest.is_empty()
    }

    fn goes_on(&mut self, mark: &str) -> Option<bool> {
        let is_over = self.ends(mark);
        (is_over || self.takes(",")).then_some(is_over)
    }

    fn part(&mut self) -> Option<&'a str> {
        self.skip_space();
        let start = self.rest;
        let mut open = Vec::new();
        let (mut is_text, mut is_escaped) = (false, false);
        for (at, byte) in start.bytes().enumerate() {
            let next = at.checked_add(1)?;
            match byte {
                _ if is_escaped => is_escaped = false,
                b'\\' if is_text => is_escaped = true,
                b'"' => {
                    is_text = !is_text;
                    if !is_text && open.is_empty() {
                        return self.cut(start, next);
                    }
                }
                _ if is_text => {}
                b'[' => open.push(b']'),
                b'{' => open.push(b'}'),
                b']' | b'}' if open.last() == Some(&byte) => {
                    open.pop();
                    if open.is_empty() {
                        return self.cut(start, next);
                    }
                }
                b']' | b'}' if !open.is_empty() => return None,
                b']' | b'}' | b',' | b' ' | b'\t' | b'\n' | b'\r' if open.is_empty() => return self.cut(start, at),
                _ => {}
            }
        }
        None
    }

    fn cut(&mut self, start: &'a str, end: usize) -> Option<&'a str> {
        let (part, rest) = start.split_at_checked(end).filter(|(part, _)| !part.is_empty())?;
        self.rest = rest;
        Some(part)
    }
}

#[cfg(test)]
mod tests {
    use super::super::Value;
    use super::*;

    #[test]
    fn cuts_without_reading() {
        assert_eq!(items("\u{feff} [ 1 , \"a,]\\\"\" ,{\"b\":[1,{}]}, nonsense, [\"}\"],] ").unwrap(), ["1", r#""a,]\"""#, r#"{"b":[1,{}]}"#, "nonsense", r#"["}"]"#]);
        assert_eq!(items("[]").unwrap(), [""; 0]);
        let found = members(r#"{"a" : 1,"\u0062":{"a":2}, "a":null}"#).unwrap();
        assert_eq!(found, [("a".to_owned(), "1"), ("b".to_owned(), r#"{"a":2}"#), ("a".to_owned(), "null")]);
        assert_eq!(members("{}").unwrap(), []);
        let deep = "[".repeat(100_000) + &"]".repeat(100_000);
        assert_eq!(items(&format!("[{deep},1]")).unwrap(), [deep.as_str(), "1"]);
        for broken in ["", "[", "{", "[1", "[1 2]", "[,]", "[1,,2]", "[\"a]", "[{]}]", "[1]]", "[1] x", "{}", "1", "[{]", "[\"a\"b]"] {
            assert_eq!(items(broken), None, "{broken}");
        }
        for broken in ["", "{", "[]", "{\"a\"}", "{\"a\":}", "{\"a\":1", "{a:1}", r#"{"\ud800":1}"#, "{} x"] {
            assert_eq!(members(broken), None, "{broken}");
        }
    }

    #[test]
    fn agrees_with_the_reader() {
        let whole = r#"[1.50, "a\\", {"b": [true, "x\u005d"], "c": {}}, [[ ]], null, "\ud800", 1e400]"#;
        let Some(Value::List(read)) = Value::read_saved(whole.as_bytes()) else { panic!() };
        let cut: Vec<Value> = items(whole).unwrap().iter().map(|item| Value::read_saved(item.as_bytes()).unwrap()).collect();
        assert_eq!(cut, read);
    }
}
