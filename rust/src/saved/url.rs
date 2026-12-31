
const IN_USER: &str = "!$&'()*+,;=";
const IN_HOST: &str = IN_USER;
const IN_FIRST_NAME: &str = "!$&'()*+,;=@";
const IN_PATH: &str = "!$&'()*+,;=:@/";
const IN_QUERY: &str = "!$&'()*+,;=:@/?";
const IN_LITERAL: &str = "!$&'()*+,;=:";

pub fn read(text: &str) -> Option<String> {
    if text.is_empty() {
        return None;
    }
    let url = written(text, true)?;
    if url == text { Some(url) } else { written(text, false) }
}

fn written(text: &str, keeps_empty_port: bool) -> Option<String> {
    let (rest, fragment) = split(text, '#');
    let (rest, query) = split(rest, '?');
    let (scheme, rest) = match rest.split_once(':') {
        Some((scheme, after)) if !scheme.contains(['/', '[', ']', '@']) => {
            if !is_scheme(scheme) {
                return None;
            }
            (Some(scheme), after)
        }
        _ => (None, rest),
    };
    let mut out = scheme.map_or(String::new(), |scheme| format!("{scheme}:"));
    let path = match rest.strip_prefix("//") {
        Some(rest) => {
            let (server, path) = rest.split_at_checked(rest.find('/').unwrap_or(rest.len()))?;
            out.push_str("//");
            out.push_str(&authority(server, keeps_empty_port)?);
            path
        }
        None => rest,
    };
    if is_clean(path, IN_PATH) {
        out.push_str(path);
    } else {
        let (first, others) = path.split_at_checked(path.find('/').unwrap_or(path.len()))?;
        out.push_str(&encoded(first, IN_FIRST_NAME));
        out.push_str(&encoded(others, IN_PATH));
    }
    for (mark, part) in [('?', query), ('#', fragment)] {
        if let Some(part) = part {
            out.push(mark);
            out.push_str(&kept_or_encoded(part, IN_QUERY));
        }
    }
    Some(out)
}

fn split(text: &str, mark: char) -> (&str, Option<&str>) {
    text.split_once(mark).map_or((text, None), |(before, after)| (before, Some(after)))
}

fn is_scheme(text: &str) -> bool {
    text.is_empty() || (text.starts_with(|c: char| c.is_ascii_alphabetic()) && text.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte)))
}

fn authority(text: &str, keeps_empty_port: bool) -> Option<String> {
    let (user, server) = text.rsplit_once('@').map_or((None, text), |(user, server)| (Some(user), server));
    let mut out = String::new();
    if let Some(user) = user {
        let (name, password) = split(user, ':');
        out.push_str(&kept_or_encoded(name, IN_USER));
        if let Some(password) = password {
            out.push(':');
            out.push_str(&kept_or_encoded(password, IN_USER));
        }
        out.push('@');
    }
    let port = match server.strip_prefix('[') {
        Some(literal) => {
            let (literal, after) = literal.split_once(']')?;
            out.push('[');
            out.push_str(&zoned(literal)?);
            out.push(']');
            after
        }
        None => {
            let (host, port) = server.split_at_checked(server.find(':').unwrap_or(server.len()))?;
            if !has_whole_escapes(host) || !host.bytes().all(|byte| byte == b'%' || !byte.is_ascii() || is_allowed(byte, IN_HOST)) {
                return None;
            }
            out.push_str(host);
            port
        }
    };
    if !port.is_empty() && !port.strip_prefix(':')?.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if port != ":" || keeps_empty_port {
        out.push_str(port);
    }
    Some(out)
}

fn zoned(text: &str) -> Option<String> {
    let (address, zone) = text.split_at_checked(text.find('%').unwrap_or(text.len()))?;
    if !is_clean(address, IN_LITERAL) {
        return None;
    }
    let is_kept = zone.is_empty() || zone.strip_prefix("%25").is_some_and(|zone| is_clean(zone, IN_LITERAL));
    Some(if is_kept { text.to_owned() } else { format!("{address}{}", encoded(zone, IN_LITERAL)) })
}

fn is_allowed(byte: u8, others: &str) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) || others.as_bytes().contains(&byte)
}

fn has_whole_escapes(text: &str) -> bool {
    text.split('%').skip(1).all(|part| part.as_bytes().get(..2).is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit)))
}

fn is_clean(text: &str, others: &str) -> bool {
    text.bytes().all(|byte| byte == b'%' || is_allowed(byte, others)) && has_whole_escapes(text)
}

fn kept_or_encoded(text: &str, others: &str) -> String {
    if is_clean(text, others) { text.to_owned() } else { encoded(text, others) }
}

fn encoded(text: &str, others: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if is_allowed(byte, others) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::read;

    #[test]
    fn a_saved_address_stays_as_it_is() {
        for text in [
            "https://a.example/l.txt", "http://192.0.2.1:8080/x?y=1&z=%20#f?", "https://[2001:db8::1]:443/", "https://xn--bcher-kva.example/", "file:///Users/x/l%20a.txt",
            "https://u:p@a.example/", "HTTPS://A.Example", "ftp://a.example/~b/;c=(1)", "/a/b", "https://a_b.example:/", "://a", "a@b:c",
        ] {
            assert_eq!(read(text).as_deref(), Some(text));
        }
    }

    #[test]
    fn what_is_no_address_is_refused_and_the_rest_encoded() {
        for text in ["", " https://a.example/", "https://a b/", "https://a.example:x/", "https://a%zz/", "https://[::1", "https://[::1]x/", "1http://a", "h_p://a", "a b:c", "https://a<b/", "https://ż [/"] {
            assert_eq!(read(text), None, "{text}");
        }
        for (text, encoded) in [
            ("https://a.example/a b", "https://a.example/a%20b"), ("https://a.example/%41%", "https://a.example/%2541%25"), ("https://a.example/ż?[]", "https://a.example/%C5%BC?%5B%5D"),
            ("https://u@v:p:q@h/", "https://u%40v:p%3Aq@h/"), ("https://[fe80::1%en0]/", "https://[fe80::1%25en0]/"), ("https://ż.example/", "https://ż.example/"),
            ("https://a:/b c", "https://a/b%20c"), ("https://a/%41 ?%42", "https://a/%2541%20?%42"), ("https:a:b c/d:e", "https:a%3Ab%20c/d:e"), ("https://[a%25b^]/", "https://[a%2525b%5E]/"),
        ] {
            assert_eq!(read(text).as_deref(), Some(encoded));
        }
    }
}
