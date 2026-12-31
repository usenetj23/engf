
use super::signals::starts_with_method;
use crate::address::trim_spaces;

const MOST_BYTES: usize = 4096;
const MOST_HEADERS: usize = 40;
const MOST_LETTERS: usize = 300;

pub struct Head {
    pub line: String,
    pub headers: Vec<(String, String)>,
}

impl Head {
    pub fn read(payload: &[u8]) -> Option<Self> {
        if !payload.starts_with(b"HTTP/1") && !starts_with_method(payload) {
            return None;
        }
        let text = String::from_utf8_lossy(payload.get(..MOST_BYTES).unwrap_or(payload));
        let mut lines = text.split("\r\n");
        let first = lines.next().filter(|line| line.contains("HTTP/"))?;
        let headers = lines.take(MOST_HEADERS).map_while(|line| line.split_once(':'));
        let headers = headers.map(|(name, value)| (name.to_owned(), trim_spaces(value).to_owned())).collect();
        Some(Self { line: first.chars().take(MOST_LETTERS).collect(), headers })
    }

    pub fn host(&self) -> Option<&str> {
        self.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("host")).map(|(_, value)| value.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_what_is_none() {
        let head = Head::read(b"GET /a HTTP/1.1\r\nX: a:b \r\nhOST:\tsite \r\nHost: other\r\n\r\nY: 1").unwrap();
        assert_eq!((head.line.as_str(), head.host(), head.headers.len()), ("GET /a HTTP/1.1", Some("site"), 3));
        assert_eq!(head.headers[0], ("X".into(), "a:b".into()));
        let long = Head::read(&[b"HTTP/1.1 ", "ż".repeat(5000).as_bytes()].concat()).unwrap();
        assert_eq!((long.line.chars().count(), long.host()), (MOST_LETTERS, None));
        assert!(Head::read(b"GET /a\r\nHost: x\r\n").is_none() && Head::read(b"xHTTP/1").is_none() && Head::read(b"").is_none());
    }
}
