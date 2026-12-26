
use super::tar::Files;
use super::version::Version;
use super::{Branch, Flaw, Product, Range, Section, Severity};
use crate::json::Value;
use crate::openhash::clean;

const MAXIMUM_BYTES: usize = 128 << 20;
const MAXIMUM_FLAWS: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Feed {
    Bitnami,
    Curl,
    OpenSsl,
    Exploited,
    Support(Product),
}

impl Feed {
    pub fn of(number: u8) -> Option<Feed> {
        Some(match number {
            0 => Feed::Bitnami,
            1 => Feed::Curl,
            2 => Feed::OpenSsl,
            3 => Feed::Exploited,
            4 => Feed::Support(Product::Python),
            5 => Feed::Support(Product::Node),
            6 => Feed::Support(Product::OpenSsl),
            _ => return None,
        })
    }

    pub fn read(self, bytes: &[u8]) -> Option<Section> {
        if bytes.len() > MAXIMUM_BYTES {
            return None;
        }
        let section = match self {
            Feed::Bitnami => Section::Flaws(packed(bytes, |name, json| {
                let (folder, _) = name.split_once("/data/")?.1.split_once('/')?;
                let product = match folder {
                    "python" => Product::Python,
                    "node" => Product::Node,
                    _ => return None,
                };
                advisory(&Value::read(json)?, product)
            })?),
            Feed::OpenSsl => Section::Flaws(packed(bytes, |name, json| {
                if name.contains("/secjson/") { record(&Value::read(json)?) } else { None }
            })?),
            Feed::Curl => Section::Flaws(Value::read(bytes)?.list().iter().filter_map(|item| advisory(item, Product::Curl)).take(MAXIMUM_FLAWS).collect()),
            Feed::Exploited => {
                let list = Value::read(bytes)?;
                let names = list.get("vulnerabilities")?.list().iter().filter_map(|item| item.get("cveID")?.text());
                Section::Exploited(names.filter(|name| is_cve(name)).map(str::to_owned).take(MAXIMUM_FLAWS).collect())
            }
            Feed::Support(product) => {
                let page = Value::read(bytes)?;
                Section::Branches(page.get("result")?.get("releases")?.list().iter().filter_map(|item| branch(item, product)).take(MAXIMUM_FLAWS).collect())
            }
        };
        (!section.is_empty()).then_some(section)
    }
}

fn packed(bytes: &[u8], read: impl Fn(&str, &[u8]) -> Option<Flaw>) -> Option<Vec<Flaw>> {
    let mut files = Files::new(bytes);
    let flaws = files.by_ref().filter(|file| file.name.ends_with(".json")).filter_map(|file| read(&file.name, file.content)).take(MAXIMUM_FLAWS).collect();
    (!files.is_broken()).then_some(flaws)
}

pub fn is_cve(name: &str) -> bool {
    let Some((year, number)) = name.strip_prefix("CVE-").and_then(|rest| rest.split_once('-')) else { return false };
    let is_number = |text: &str, range: std::ops::RangeInclusive<usize>| range.contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
    is_number(year, 4..=4) && is_number(number, 4..=9)
}

pub(super) fn severity(text: Option<&str>) -> Severity {
    match text.map(str::to_ascii_lowercase).as_deref() {
        Some("low") => Severity::Low,
        Some("medium" | "moderate") => Severity::Medium,
        Some("high") => Severity::High,
        Some("critical") => Severity::Critical,
        _ => Severity::Unknown,
    }
}

pub(super) fn names_another_system(texts: &[Option<&str>]) -> bool {
    let has = |words: &[&str]| texts.iter().flatten().any(|text| words.iter().any(|word| text.contains(word)));
    has(&["Windows", "Linux", "musl", "Cygwin"]) && !has(&["macOS", "Mac OS", "Darwin", "Unix", "UNIX", "POSIX"])
}

pub(super) fn first_sentence(text: &str) -> Option<String> {
    let end = text.find(". ").or_else(|| text.find("\n\n")).unwrap_or(text.len());
    text.get(..end).and_then(clean)
}

fn advisory(item: &Value, product: Product) -> Option<Flaw> {
    if item.get("withdrawn").is_some() {
        return None;
    }
    let id = item.get("aliases")?.list().iter().filter_map(Value::text).find(|name| is_cve(name))?;
    let mut ranges = Vec::new();
    for range in item.get("affected")?.list().iter().filter_map(|affected| affected.get("ranges")).flat_map(Value::list) {
        if range.get("type").and_then(Value::text) == Some("SEMVER") {
            ranges.extend(events(range.get("events")?.list())?);
        }
    }
    let field = |name: &str| item.get(name).and_then(Value::text);
    let more = |name: &str| item.get("database_specific").and_then(|more| more.get(name)).and_then(Value::text);
    let (summary, details) = (field("summary"), field("details"));
    Some(Flaw {
        product,
        id: id.to_owned(),
        summary: summary.and_then(clean).or_else(|| details.and_then(first_sentence))?,
        severity: severity(more("severity")),
        is_conditional: more("affects") == Some("lib") || names_another_system(&[summary, details]),
        ranges,
    })
    .filter(|flaw| !flaw.ranges.is_empty())
}

pub(super) fn events(items: &[Value]) -> Option<Vec<Range>> {
    let mut ranges: Vec<Range> = Vec::new();
    for item in items {
        let version = |name: &str| item.get(name).and_then(Value::text);
        if let Some(from) = version("introduced") {
            Version::read(from)?;
            ranges.push(Range { from: from.to_owned(), end: None, includes_end: false });
        } else if let Some((end, includes_end)) = version("fixed").map(|v| (v, false)).or(version("last_affected").map(|v| (v, true))) {
            Version::read(end)?;
            let last = ranges.last_mut().filter(|range| range.end.is_none())?;
            last.end = Some(end.to_owned());
            last.includes_end = includes_end;
        }
    }
    Some(ranges)
}

fn record(item: &Value) -> Option<Flaw> {
    let id = item.get("cveMetadata")?.get("cveId")?.text().filter(|name| is_cve(name))?;
    let cna = item.get("containers")?.get("cna")?;
    let mut ranges = Vec::new();
    for version in cna.get("affected")?.list().iter().filter_map(|affected| affected.get("versions")).flat_map(Value::list) {
        let field = |name: &str| version.get(name).and_then(Value::text);
        if field("status") != Some("affected") {
            continue;
        }
        let from = field("version").filter(|from| Version::read(from).is_some())?;
        let (end, includes_end) = match (field("lessThan"), field("lessThanOrEqual")) {
            (Some(end), _) => (end, false),
            (None, Some(end)) => (end, true),
            (None, None) => (from, true),
        };
        Version::read(end)?;
        ranges.push(Range { from: from.to_owned(), end: Some(end.to_owned()), includes_end });
    }
    let text = cna.get("descriptions").and_then(|all| all.list().iter().find_map(|one| one.get("value")?.text()));
    let summary = cna.get("title").and_then(Value::text).and_then(clean);
    let rated = cna.get("metrics").and_then(|all| all.list().iter().find_map(|one| one.get("other")?.get("content")?.get("text")?.text()));
    Some(Flaw {
        product: Product::OpenSsl,
        id: id.to_owned(),
        summary: summary.or_else(|| text.and_then(|text| first_sentence(text.strip_prefix("Issue summary: ").unwrap_or(text))))?,
        severity: severity(rated),
        is_conditional: names_another_system(&[text]),
        ranges,
    })
    .filter(|flaw| !flaw.ranges.is_empty())
}

fn branch(item: &Value, product: Product) -> Option<Branch> {
    let latest = item.get("latest")?;
    let day = |value: Option<&Value>| value.and_then(Value::text).filter(|text| is_day(text)).map(str::to_owned);
    let name = item.get("name")?.text().filter(|name| Version::read(name).is_some())?;
    Some(Branch {
        product,
        name: name.to_owned(),
        latest: latest.get("name")?.text().filter(|name| Version::read(name).is_some())?.to_owned(),
        released: day(latest.get("date")),
        ends: day(item.get("eolFrom")),
        has_ended: item.get("isEol") == Some(&Value::Bool(true)),
    })
}

pub fn is_day(text: &str) -> bool {
    text.len() == 10 && text.bytes().enumerate().all(|(place, b)| if place == 4 || place == 7 { b == b'-' } else { b.is_ascii_digit() })
}

#[cfg(test)]
mod tests {
    use super::super::tar::tests::archive;
    use super::*;

    const PYTHON: &str = r#"{"id":"BIT-python-2026-9669","summary":"bz2.BZ2Decompressor reuse after error","aliases":["GHSA-x","CVE-2026-9669"],
      "affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"3.10.21"},{"introduced":"3.15.0"},{"fixed":"3.15.4"}]}]}],
      "database_specific":{"severity":"High"}}"#;

    fn flaws(section: Option<Section>) -> Vec<Flaw> {
        let Some(Section::Flaws(flaws)) = section else { panic!("no flaws") };
        flaws
    }

    #[test]
    fn reads_bitnami() {
        let windows = PYTHON.replace("reuse after error", "on Windows").replace("9669", "9670");
        let bytes = archive(&[("v-main/data/python/BIT-python-2026-9669.json", PYTHON), ("v-main/data/node/BIT-node-2026-9670.json", &windows),
                              ("v-main/data/redis/BIT-redis-2026-1.json", PYTHON), ("v-main/data/python/broken.json", "{"), ("v-main/README.md", "x")]);
        let found = flaws(Feed::Bitnami.read(&bytes));
        assert_eq!(found.iter().map(|f| (f.product, f.id.as_str(), f.severity, f.is_conditional)).collect::<Vec<_>>(),
                   [(Product::Python, "CVE-2026-9669", Severity::High, false), (Product::Node, "CVE-2026-9670", Severity::High, true)]);
        assert_eq!(found[0].ranges[1], Range { from: "3.15.0".into(), end: Some("3.15.4".into()), includes_end: false });
        assert!(Feed::Bitnami.read(&bytes[..bytes.len() - 1024]).is_none(), "a cut archive must not replace a whole one");
        assert!(Feed::Bitnami.read(&archive(&[("v-main/README.md", "x")])).is_none());
    }

    #[test]
    fn reads_curl() {
        let one = r#"{"aliases":["CVE-2026-125700"],"summary":"UAF","database_specific":{"affects":"AFFECTS","severity":"Low"},
          "affected":[{"ranges":[{"type":"SEMVER","events":[{"introduced":"8.3.0"},{"fixed":"8.14.4"}]},{"type":"GIT","events":[{"introduced":"74b8"}]}]}]}"#;
        let list = format!("[{},{}]", one.replace("AFFECTS", "lib"), one.replace("AFFECTS", "both"));
        assert_eq!(flaws(Feed::Curl.read(list.as_bytes())).iter().map(|f| f.is_conditional).collect::<Vec<_>>(), [true, false]);
        for bad in ["[]", "{}", "", "<html>", &list[..list.len() - 1]] {
            assert!(Feed::Curl.read(bad.as_bytes()).is_none(), "{bad}");
        }
    }

    #[test]
    fn reads_openssl() {
        let json = r#"{"cveMetadata":{"cveId":"CVE-2026-95692"},"containers":{"cna":{"title":"Out-of-Bounds Read",
          "metrics":[{"format":"other","other":{"content":{"text":"Moderate"}}}],"descriptions":[{"value":"Issue summary: x"}],
          "affected":[{"versions":[{"version":"4.1.0","lessThan":"4.1.1","status":"affected"},{"version":"1.0.2","lessThan":"1.0.2zg","status":"affected"},
                                   {"version":"3.0.0","status":"unaffected"},{"version":"3.5.0","status":"affected"}]}]}}}"#;
        let found = flaws(Feed::OpenSsl.read(&archive(&[("r-main/secjson/CVE-2026-95692.json", json), ("r-main/data.json", json)])));
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].severity, found[0].ranges.len(), found[0].ranges[2].includes_end), (Severity::Medium, 3, true));
    }

    #[test]
    fn reads_exploited_and_support() {
        let kev = br#"{"vulnerabilities":[{"cveID":"CVE-2014-0160"},{"cveID":"CVE-2014-0160/../x"},{"other":1}]}"#;
        assert_eq!(Feed::Exploited.read(kev), Some(Section::Exploited(vec!["CVE-2014-0160".into()])));
        let page = br#"{"result":{"releases":[{"name":"3.15","isEol":false,"eolFrom":"2031-10-31","latest":{"name":"3.15.3","date":"2026-12-08"}},
          {"name":"2.1","isEol":true,"eolFrom":null,"latest":{"name":"2.1.3","date":"soon"}},{"name":"odd name","latest":{"name":"1"}}]}}"#;
        let Some(Section::Branches(branches)) = Feed::of(4).unwrap().read(page) else { panic!() };
        assert_eq!(branches.len(), 2);
        assert_eq!((branches[0].ends.as_deref(), branches[1].released.as_deref(), branches[1].has_ended), (Some("2031-10-31"), None, true));
        assert!(Feed::of(7).is_none());
    }

    #[test]
    fn a_range_that_does_not_add_up_drops_the_flaw() {
        for events in [r#"[{"fixed":"1"}]"#, r#"[{"introduced":"x"}]"#, r#"[{"introduced":"1"},{"fixed":"2"},{"fixed":"3"}]"#, "[]"] {
            let json = format!(r#"{{"aliases":["CVE-2026-1234"],"summary":"s","affected":[{{"ranges":[{{"type":"SEMVER","events":{events}}}]}}]}}"#);
            assert!(advisory(&Value::read(json.as_bytes()).unwrap(), Product::Curl).is_none(), "{events}");
        }
    }
}
