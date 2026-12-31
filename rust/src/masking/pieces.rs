
use super::names::{begins_as_key, begins_as_short_key, could_be_random};
use crate::plain::is_mark;

pub type Span = (usize, usize);

pub fn pieces(text: &str, base: usize, mut add: impl FnMut(Span)) {
    if is_base64(text) {
        return add((base, base.saturating_add(text.len())));
    }
    let is_letter = |c: char| c.is_ascii_alphanumeric() || "-_+".contains(c) || (!c.is_ascii() && (c.is_alphanumeric() || is_mark(c)));
    let is_place = |text: &str| text.starts_with(['/', '~', '.']);
    let mut is_path = is_place(text);
    let mut rest = 0usize;
    while let Some(start) = text.get(rest..).and_then(|text| text.find(is_letter)).map(|at| at.saturating_add(rest)) {
        let between = text.get(rest..start).unwrap_or("");
        if let Some(sign) = between.rfind(['=', ',', ':', ';']) {
            is_path = between.get(sign.saturating_add(1)..).is_some_and(is_place);
        }
        let after = text.get(start..).unwrap_or("");
        let end = after.find(|c: char| !is_letter(c)).unwrap_or(after.len());
        let piece = after.get(..end).unwrap_or("");
        let inner = piece.trim_start_matches('-');
        let start = start.saturating_add(piece.len().saturating_sub(inner.len()));
        let mut end = start.saturating_add(inner.len());
        rest = end.max(rest.saturating_add(1));
        let bare: String = if inner.is_ascii() { String::new() } else { inner.chars().filter(|c| !is_mark(*c)).collect() };
        let bare = if inner.is_ascii() { inner } else { bare.as_str() };
        if inner.starts_with("eyJ") {
            let whole = text.get(start..).unwrap_or("");
            let length = whole.find(|c: char| !is_letter(c) && c != '.').unwrap_or(whole.len());
            if length >= 20 {
                rest = start.saturating_add(length);
                add((base.saturating_add(start), base.saturating_add(rest)));
                continue;
            }
        }
        let is_word = !is_path && !text.get(..start).is_some_and(|before| before.ends_with(['/', '.', '@', '\\']) || before.ends_with(is_letter));
        let mostly_ascii = bare.bytes().filter(u8::is_ascii_alphanumeric).count() >= 16;
        let is_random = !is_path && mostly_ascii && could_be_random(bare) && !is_checksum(text, start, inner);
        if begins_as_key(bare) || (is_word && begins_as_short_key(bare)) || is_random {
            let padding = text.get(end..).unwrap_or("");
            end = end.saturating_add(padding.len().saturating_sub(padding.trim_start_matches('=').len()));
            rest = end;
            add((base.saturating_add(start), base.saturating_add(end)));
        }
    }
}

fn is_checksum(text: &str, start: usize, piece: &str) -> bool {
    let before = text.get(..start).unwrap_or("");
    let is_hash = matches!(piece.len(), 40 | 64) && piece.bytes().all(|b| b.is_ascii_hexdigit());
    is_hash && (before.ends_with(['@', '#']) || before.ends_with("sha256:") || before.ends_with("sha1:"))
}

fn is_base64(text: &str) -> bool {
    let has = |test: fn(&u8) -> bool| text.as_bytes().iter().any(test);
    text.len() >= 32
        && text.contains('/')
        && !text.starts_with('/')
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        && has(u8::is_ascii_digit)
        && has(u8::is_ascii_uppercase)
        && has(u8::is_ascii_lowercase)
}
