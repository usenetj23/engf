
use super::call::Call;
use crate::plain;

const LEAST_START: usize = 6;
const MAXIMUM_DETAIL: usize = 300;

pub struct Thing<'a> {
    pub id: &'a str,
    pub is_named: bool,
}

#[derive(Debug, PartialEq)]
pub enum Found {
    One(usize),
    None,
    Several,
}

pub fn find(written: &str, things: &[Thing]) -> Found {
    if let Some(place) = things.iter().position(|thing| thing.id.eq_ignore_ascii_case(written)) {
        return Found::One(place);
    }
    let one = |is_meant: &dyn Fn(&Thing) -> bool| {
        let mut places = things.iter().enumerate().filter(|(_, thing)| is_meant(thing)).map(|(place, _)| place);
        match (places.next(), places.next()) {
            (None, _) => Found::None,
            (Some(place), None) => Found::One(place),
            _ => Found::Several,
        }
    };
    match one(&|thing| thing.is_named) {
        Found::None if written.len() >= LEAST_START => one(&|thing| thing.id.get(..written.len()).is_some_and(|start| start.eq_ignore_ascii_case(written))),
        found => found,
    }
}

pub fn audit_detail(call: &Call, file: Option<i64>) -> String {
    let mut options: Vec<&(&str, Vec<&str>)> = call.options.iter().collect();
    options.sort_by_key(|(name, _)| *name);
    let mut words: Vec<String> = call.arguments.iter().map(|word| (*word).to_owned()).collect();
    words.extend(options.iter().map(|(name, values)| format!("{name}={}", values.join(","))));
    words.extend(file.map(|bytes| format!("file {bytes} bytes")));
    plain::line(&words.join(" "), MAXIMUM_DETAIL, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thing_is_found_by_identifier_name_or_start() {
        let ids = ["ABCDEF01-0000-0000-0000-000000000001", "ABCDEF01-0000-0000-0000-000000000002", "12345678-0000-0000-0000-000000000003"];
        let found = |written: &str, named: &[usize]| find(written, &ids.iter().enumerate().map(|(place, id)| Thing { id, is_named: named.contains(&place) }).collect::<Vec<_>>());
        assert_eq!(found("abcdef01-0000-0000-0000-000000000002", &[0]), Found::One(1), "an identifier goes before a name");
        assert_eq!((found("Work", &[2]), found("Work", &[0, 2]), found("Work", &[])), (Found::One(2), Found::Several, Found::None));
        assert_eq!((found("123456", &[]), found("12345", &[]), found("abcdef", &[])), (Found::One(2), Found::None, Found::Several));
        assert_eq!(found("123456", &[0]), Found::One(0), "a name goes before a start");
        assert_eq!(found("123456", &[0, 1]), Found::Several, "so do several equal names, which never lead to a start");
        assert_eq!((found("", &[]), found("1234567é", &[]), found("12345678-0000-0000-0000-0000000000030", &[])), (Found::None, Found::None, Found::None));
        assert_eq!(find("Work", &[]), Found::None);
    }

    #[test]
    fn the_audit_log_keeps_the_words_and_not_the_file() {
        let words = ["rules", "edit", "abc", "--name", "x", "--enabled=off"];
        let call = Call::parse(&words).unwrap();
        assert_eq!(audit_detail(&call, None), "abc enabled=off name=x");
        assert_eq!(audit_detail(&call, Some(12)), "abc enabled=off name=x file 12 bytes");
        let long = "é".repeat(400);
        let call = Call { arguments: vec![&long], options: vec![("host", vec!["a", "b"])], ..Call::default() };
        assert_eq!(audit_detail(&call, None), format!("{}…", "é".repeat(300)));
        assert_eq!(audit_detail(&Call { arguments: vec!["a\u{202e}b"], ..Call::default() }, None), "a\u{fffd}b");
        assert_eq!(audit_detail(&Call { arguments: vec![], ..call }, None), "host=a,b");
    }
}
