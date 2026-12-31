
use super::feeds::{events, first_sentence, is_cve, severity};
use super::nvd::Found;
use super::version::Version;
use super::Severity;
use crate::json::Value;
use crate::openhash::clean;

const MAXIMUM_VALUES: usize = 2_000_000;

pub fn read(bytes: &[u8], package: &str, version: &str) -> Option<(Vec<Found>, bool)> {
    let version = Version::read(version)?;
    let answer = Value::read_up_to(MAXIMUM_VALUES, bytes)?;
    match (&answer, answer.get("vulns")) {
        (Value::Object(_), Some(Value::List(items))) => {
            let has_more = answer.get("next_page_token").and_then(Value::text).is_some_and(|token| !token.is_empty());
            Some((items.iter().filter_map(|item| flaw(item, package, &version)).collect(), has_more))
        }
        (Value::Object(members), None) if members.is_empty() => Some((Vec::new(), false)),
        _ => None,
    }
}

fn flaw(item: &Value, package: &str, version: &Version) -> Option<Found> {
    let field = |name: &str| item.get(name).and_then(Value::text);
    if item.get("withdrawn").is_some() {
        return None;
    }
    let own = field("id").filter(|id| is_id(id))?;
    let cve = item.get("aliases").and_then(|all| all.list().iter().filter_map(Value::text).find(|name| is_cve(name)));
    let mut fixed_in = None;
    let mut is_in = false;
    let mut is_unclear = false;
    for affected in item.get("affected")?.list() {
        if affected.get("package").and_then(|one| one.get("name")).and_then(Value::text) != Some(package) {
            continue;
        }
        let versions = affected.get("versions").map_or(&[][..], Value::list);
        let mut has_range = false;
        for range in affected.get("ranges").map_or(&[][..], Value::list) {
            if !matches!(range.get("type").and_then(Value::text), Some("SEMVER" | "ECOSYSTEM")) {
                continue;
            }
            has_range = true;
            let Some(ranges) = range.get("events").and_then(|all| events(all.list())) else {
                is_unclear = true;
                continue;
            };
            if let Some(range) = ranges.into_iter().find(|range| range.holds(version)) {
                is_in = true;
                fixed_in = range.end.filter(|_| !range.includes_end);
            }
        }
        is_in = is_in || versions.iter().filter_map(Value::text).any(|one| Version::read(one).as_ref() == Some(version));
        is_unclear = is_unclear || (!has_range && versions.is_empty());
    }
    let rated = item.get("database_specific").and_then(|more| more.get("severity")).and_then(Value::text);
    (is_in || is_unclear).then_some(Found {
        id: cve.unwrap_or(own).to_owned(),
        summary: field("summary").and_then(clean).or_else(|| field("details").and_then(first_sentence))?,
        severity: if own.starts_with("MAL-") { Severity::Critical } else { severity(rated) },
        is_exploited: false,
        is_conditional: !is_in,
        fixed_in,
    })
}

fn is_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(id: &str, aliases: &str, package: &str, events: &str) -> String {
        format!(r#"{{"id":"{id}","aliases":[{aliases}],"summary":"Bad thing","database_specific":{{"severity":"MODERATE"}},"affected":[{{"package":{{"name":"{package}","ecosystem":"npm"}},"ranges":[{{"type":"SEMVER","events":[{events}]}}]}}]}}"#)
    }

    fn ids(items: &[String], version: &str) -> Vec<(String, Option<String>)> {
        let answer = format!(r#"{{"vulns":[{}]}}"#, items.join(","));
        read(answer.as_bytes(), "electron", version).unwrap().0.into_iter().map(|f| (f.id, f.fixed_in)).collect()
    }

    #[test]
    fn names_the_cve_or_the_advisory() {
        let range = r#"{"introduced":"0"},{"fixed":"39.8.0"}"#;
        let all = [item("GHSA-aaaa-bbbb-cccc", r#""CVE-2026-34766""#, "electron", range), item("GHSA-dddd-eeee-ffff", "", "electron", range)];
        assert_eq!(ids(&all, "39.7.9"), [("CVE-2026-34766".into(), Some("39.8.0".into())), ("GHSA-dddd-eeee-ffff".into(), Some("39.8.0".into()))]);
        assert_eq!(ids(&all, "39.8.0"), []);
    }

    #[test]
    fn another_package_a_withdrawn_one_and_a_strange_name_are_left_out() {
        let range = r#"{"introduced":"0"}"#;
        let withdrawn = item("GHSA-1", "", "electron", range).replacen('{', r#"{"withdrawn":"2026-01-01T00:00:00Z","#, 1);
        assert_eq!(ids(&[item("GHSA-1", "", "electron-builder", range), withdrawn, item("../x", "", "electron", range)], "1.0.0"), []);
        assert_eq!(ids(&[item("GHSA-1", "", "electron", range)], "1.0.0"), [("GHSA-1".into(), None)]);
    }

    #[test]
    fn a_range_that_cannot_be_read_may_apply() {
        let strange = item("GHSA-1", "", "electron", r#"{"introduced":"14.3.0-canary.x!"},{"fixed":"15.0.5"}"#);
        let found = read(format!(r#"{{"vulns":[{strange}]}}"#).as_bytes(), "electron", "15.0.1").unwrap().0;
        assert_eq!((found.len(), found[0].is_conditional), (1, true));
    }

    #[test]
    fn malware_is_critical() {
        let answer = format!(r#"{{"vulns":[{}]}}"#, item("MAL-2026-1", "", "x", r#"{"introduced":"0"}"#));
        assert_eq!(read(answer.as_bytes(), "x", "1.0.0").unwrap().0[0].severity, Severity::Critical);
    }

    #[test]
    fn nothing_found_is_an_empty_object_and_other_answers_are_refused() {
        assert_eq!(read(b"{}", "electron", "1.0.0"), Some((vec![], false)));
        for (token, has_more) in [("\"a\"", true), ("\"\"", false), ("null", false)] {
            let answer = format!(r#"{{"vulns":[],"next_page_token":{token}}}"#);
            assert_eq!(read(answer.as_bytes(), "electron", "1.0.0"), Some((vec![], has_more)));
        }
        for bytes in ["", "[]", r#"{"code":3,"message":"Invalid"}"#, r#"{"vulns":{}}"#] {
            assert_eq!(read(bytes.as_bytes(), "electron", "1.0.0"), None);
        }
        assert_eq!(read(b"{}", "electron", "nightly"), None);
    }
}
