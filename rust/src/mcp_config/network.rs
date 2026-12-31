
use crate::address::{Ip, LINK_LOCAL, PRIVATE};
use crate::masking::names::words;

const THIS_MAC: [&str; 2] = ["localhost", "host.docker.internal"];
const LOCAL_ENDINGS: [&str; 6] = [".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain"];

const NAMESPACES: [&str; 6] = ["www.w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com", "schemas.openxmlformats.org", "json-schema.org", "xmlns.com"];

pub fn addresses<'a>(arguments: &[&'a str]) -> Vec<&'a str> {
    let is_namespace = |name: &str| words(name).iter().any(|word| matches!(word.as_str(), "ns" | "xmlns" | "namespace" | "namespaces" | "schema"));
    let mut found = Vec::new();
    let mut before = "";
    for word in arguments.iter().flat_map(|argument| argument.split(|c: char| c.is_whitespace() || c == '"' || c == '\'')) {
        let (name, value) = match word.split_once('=') {
            Some((name, value)) if !name.contains("://") => (name, value),
            _ => (before, word),
        };
        before = if word.starts_with('-') { word } else { "" };
        if value.contains("://") && !is_namespace(name) {
            found.push(value);
        }
    }
    found
}

pub fn plain_http(address: &str) -> Option<(&str, bool)> {
    let (scheme, rest) = address.trim().split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("ws") {
        return None;
    }
    let server = rest.split(['/', '?', '#', '\\']).next()?;
    let server = server.rsplit('@').next()?;
    let host = match server.strip_prefix('[') {
        Some(rest) => rest.split(']').next()?.split('%').next()?,
        None => server.split(':').next()?,
    };
    let name = host.trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() || name.contains(['$', '{', '%', '<']) {
        return None;
    }
    if let Some(ip) = old_form(&name).or_else(|| Ip::read(&name)) {
        let is_shared = matches!(ip.bytes(), [100, second, _, _] if second & 0xc0 == 64);
        let is_fine = is_shared ||  ip.is_loopback() || ip.bytes().iter().all(|byte| *byte == 0);
        return (!is_fine).then(|| (host, ip.kind() & (PRIVATE | LINK_LOCAL) != 0));
    }
    if NAMESPACES.contains(&name.as_str()) || THIS_MAC.contains(&name.as_str()) || name.ends_with(".localhost") {
        return None;
    }
    Some((host, !name.contains('.') || LOCAL_ENDINGS.iter().any(|ending| name.ends_with(ending))))
}

fn old_form(text: &str) -> Option<Ip> {
    let parts: Vec<u32> = text.split('.').take(5).map(number).collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3 || first.iter().any(|part| *part > 255) {
        return None;
    }
    let mut bytes = last.to_be_bytes();
    for (place, part) in bytes.iter_mut().zip(first) {
        if *place != 0 {
            return None;
        }
        *place = u8::try_from(*part).ok()?;
    }
    Ip::from_bytes(&bytes)
}

fn number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return None;
    }
    if let Some(digits) = text.strip_prefix("0x") {
        return if digits.is_empty() { Some(0) } else { u32::from_str_radix(digits, 16).ok() };
    }
    match text.strip_prefix('0') {
        Some(digits) if !digits.is_empty() => u32::from_str_radix(digits, 8).ok(),
        _ => text.parse().ok(),
    }
}
