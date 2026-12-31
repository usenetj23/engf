
use super::names::{is_reference, is_uuid, kind, Name};
use super::pieces::{pieces, Span};

pub fn keys_in(text: &str, base: usize, found: &mut Vec<Span>) {
    let Some(start) = text.find("://").map(|place| place.saturating_add(3)) else { return };
    let part = |from: usize, to: usize| text.get(from..to).unwrap_or("");
    let from = |place: usize, marks: &[char]| part(place, text.len()).find(marks).map_or(text.len(), |at| at.saturating_add(place));
    let mut add = |from: usize, to: usize| found.push((base.saturating_add(from), base.saturating_add(to)));

    let mut server = from(start, &['/', '?', '#', '\\']);
    let mut user = part(start, server).rfind('@').map(|at| at.saturating_add(start));
    let port = |to: usize| part(start, to).split_once(']').map_or(part(start, to), |(_, rest)| rest).split_once(':').map(|(_, port)| port);
    if user.is_none() && port(server).is_some_and(|port| !port.bytes().all(|b| b.is_ascii_digit()) && !is_reference(port)) {
        match part(start, text.len()).rfind('@') {
            Some(at) => {
                user = Some(at.saturating_add(start));
                server = from(at.saturating_add(start), &['/', '?', '#', '\\']);
            }
            None => add(start, server),
        }
    }
    match user {
        Some(at) if !is_harmless_user(part(start, at)) => add(start, at),
        None if !is_place(part(start, server)) => add(start, server),
        _ => {}
    }

    let query = from(server, &['?', '#']);
    let mut place = server;
    for piece in part(server, query).split('/') {
        let end = place.saturating_add(piece.len());
        match piece.rfind('@').filter(|at| piece.get(..*at).is_some_and(|user| user.contains(':') && !is_reference(user))) {
            Some(at) => add(place, place.saturating_add(at)),
            None if is_uuid(piece) || hides_key(piece) => add(place, end),
            None => pieces(piece, base.saturating_add(place), |span| add(span.0.saturating_sub(base), span.1.saturating_sub(base))),
        }
        place = end.saturating_add(1);
    }

    let mut place = query;
    for pair in part(query, text.len()).split_inclusive(['?', '&', '#', ';']) {
        let end = place.saturating_add(pair.len());
        let pair = pair.trim_end_matches(['?', '&', '#', ';']);
        match pair.split_once('=') {
            Some((name, value)) => {
                let value_start = place.saturating_add(name.len()).saturating_add(1);
                if !is_harmless(value) && !is_reference(value) || (!matches!(kind(name), Name::Plain | Name::About) && !value.is_empty() && !is_reference(value) && !is_mask(value)) {
                    add(value_start, value_start.saturating_add(value.len()));
                }
                if !is_harmless_name(name) {
                    add(place, place.saturating_add(name.len()));
                }
            }
            None if !is_harmless(pair) => add(place, place.saturating_add(pair.len())),
            None => {}
        }
        place = end;
    }
}

fn is_place(server: &str) -> bool {
    if server.contains(['$', '{', '%', '<', '*']) || server.starts_with('[') {
        return true;
    }
    let (host, port) = server.rsplit_once(':').unwrap_or((server, ""));
    let is_name = |part: &str| host.is_ascii() || !(part.starts_with('-') || part.ends_with('-') || part.contains("--") || part.chars().count() > 40);
    host.chars().all(|c| c.is_alphanumeric() || "-._,:".contains(c)) && host.split('.').all(is_name) && port.bytes().all(|b| b.is_ascii_digit())
}

fn hides_key(piece: &str) -> bool {
    if !piece.contains('%') {
        return false;
    }
    let Some(plain) = decoded(piece) else { return false };
    let mut found = is_uuid(&plain) || plain.split_once('@').is_some_and(|(user, _)| user.contains(':'));
    pieces(&plain, 0, |_| found = true);
    found
}

fn decoded(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        rest = after;
        if *first != b'%' {
            bytes.push(*first);
            continue;
        }
        let (digits, after) = rest.split_at_checked(2)?;
        rest = after;
        let digits = std::str::from_utf8(digits).ok().filter(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))?;
        bytes.push(u8::from_str_radix(digits, 16).ok()?);
    }
    String::from_utf8(bytes).ok()
}

fn is_mask(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b == b'*')
}

fn is_harmless_user(user: &str) -> bool {
    user.is_empty() || is_mask(user) || is_reference(user) || (user.len() <= 16 && user.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_' || b == b'-'))
}

fn is_harmless_name(name: &str) -> bool {
    is_mask(name) || (name.len() <= 40 && name.bytes().all(|b| b.is_ascii_alphabetic() || b"_-.[]".contains(&b)))
}

fn is_harmless(value: &str) -> bool {
    let is_words = value.len() <= 32 && value.bytes().all(|b| b.is_ascii_alphabetic() || b"_-.,/".contains(&b));
    let is_number = value.len() <= 5 && value.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    is_words || is_number || is_mask(value) || super::names::is_version(value)
}
