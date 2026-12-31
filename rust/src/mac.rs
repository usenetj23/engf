
pub mod benchmark;
pub mod checkup;
pub mod exposure;
pub mod settings;
pub mod wifi;

use crate::dns::is_space;

pub(crate) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').map(|line| line.strip_suffix('\r').unwrap_or(line)).filter(|line| !line.is_empty())
}

pub(crate) fn trimmed(text: &str) -> &str {
    text.trim_matches(is_space)
}

pub(crate) fn around<'a>(text: &'a str, sought: &str) -> Option<(&'a str, &'a str)> {
    let at = text.to_ascii_lowercase().find(sought)?;
    Some((text.get(..at)?, text.get(at.checked_add(sought.len())?..)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_ends_in_both_ways() {
        assert_eq!(lines("a\r\n\nb\n c ").collect::<Vec<_>>(), ["a", "b", " c "]);
        assert_eq!(lines("\r\n").count(), 0);
    }

    #[test]
    fn what_is_sought_is_found_in_any_case_and_between_other_letters() {
        assert_eq!(around("İé State = 1.", "state = "), Some(("İé ", "1.")));
        assert_eq!(around("abc", "abcd"), None);
    }
}
