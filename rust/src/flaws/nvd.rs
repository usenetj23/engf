
use super::feeds::{first_sentence, is_cve, names_another_system, severity};
use super::version::Version;
use super::{write_finding, Severity};
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_VALUES: usize = 8_000_000;
const MAXIMUM_PRODUCTS: usize = 40;

struct Cpe {
    part: String,
    vendor: String,
    product: String,
    version: String,
    update: String,
    edition: String,
    system: String,
}

fn is_open(field: &str) -> bool {
    field == "*" || field == "-"
}

impl Cpe {
    fn read(text: &str) -> Option<Cpe> {
        let mut fields = vec![String::new()];
        let mut is_escaped = false;
        for letter in text.strip_prefix("cpe:2.3:")?.chars() {
            if letter == ':' && !is_escaped {
                fields.push(String::new());
            } else if let Some(field) = fields.last_mut() {
                field.push(letter);
            }
            is_escaped = letter == '\\' && !is_escaped;
        }
        let mut fields = fields.into_iter();
        let mut next = || fields.next();
        let (part, vendor, product, version, update) = (next()?, next()?, next()?, next()?, next()?);
        let (_edition, _language, edition, system) = (next()?, next()?, next()?, next()?);
        Some(Cpe { part, vendor, product, version, update, edition, system })
    }

    fn fits_mac(&self) -> Match {
        let system = self.system.as_str();
        let others = ["windows", "linux", "android", "iphone", "ipad", "ios", "chrome_os", "chromeos", "freebsd", "solaris", "tvos", "watchos", "visionos"];
        if is_open(system) || matches!(system, "macos" | "mac_os_x" | "mac_os" | "mac" | "macosx" | "node.js") {
            Match::Yes
        } else if others.iter().any(|other| system.starts_with(other)) {
            Match::No
        } else {
            Match::Maybe
        }
    }

    fn is_mac_system(&self) -> bool {
        self.part == "o" && self.vendor == "apple" && matches!(self.product.as_str(), "macos" | "mac_os_x" | "mac_os")
    }
}


#[derive(Debug, PartialEq, Eq)]
pub struct Candidate {
    pub vendor: String,
    pub product: String,
    pub is_sure: bool,
    score: u8,
    versions: usize,
}

fn letters(text: &str) -> String {
    text.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

pub fn products(bytes: &[u8], name: &str, bundle: &str) -> Option<Vec<Candidate>> {
    let answer = Value::read_up_to(MAXIMUM_VALUES, bytes)?;
    let name = letters(name);
    let bundle: Vec<String> = bundle.split('.').map(letters).filter(|part| !part.is_empty()).collect();
    let has_bundle = !bundle.is_empty();
    let mut found: std::collections::BTreeMap<(String, String), usize> = std::collections::BTreeMap::new();
    let Some(Value::List(items)) = answer.get("products") else { return None };
    for item in items.iter().filter_map(|item| item.get("cpe")) {
        let is_gone = item.get("deprecated") == Some(&Value::Bool(true));
        let Some(cpe) = item.get("cpeName").and_then(Value::text).and_then(Cpe::read) else { continue };
        if cpe.part == "a" && !is_gone && cpe.fits_mac() == Match::Yes {
            let count = found.entry((cpe.vendor, cpe.product)).or_default();
            *count = count.saturating_add(1);
        }
    }
    let mut all: Vec<Candidate> = found.into_iter().map(|((vendor, product), versions)| {
        let (maker, title) = (letters(&vendor), letters(&product));
        let is_named = title == name || format!("{maker}{title}") == name || bundle.last() == Some(&title);
        let is_maker = !maker.is_empty() && (bundle.contains(&maker) || (maker == title && !has_bundle) || (name != title && name.starts_with(&maker)));
        let score = u8::from(is_named).saturating_mul(2).saturating_add(u8::from(is_maker));
        Candidate { vendor, product, is_sure: is_named && is_maker, score, versions }
    }).collect();
    all.sort_by_key(|c| std::cmp::Reverse((c.score, c.versions)));
    if all.iter().filter(|c| c.is_sure).count() > 1 {
        all.iter_mut().for_each(|c| c.is_sure = false);
    }
    all.truncate(MAXIMUM_PRODUCTS);
    Some(all)
}

pub fn write_products(all: &[Candidate]) -> Vec<u8> {
    let mut w = Writer::default();
    w.count(all.len());
    for one in all {
        w.raw(&[u8::from(one.is_sure)]);
        w.bytes(one.vendor.as_bytes());
        w.bytes(one.product.as_bytes());
    }
    w.bytes
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match {
    No,
    Maybe,
    Yes,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Found {
    pub id: String,
    pub summary: String,
    pub severity: Severity,
    pub is_exploited: bool,
    pub is_conditional: bool,
    pub fixed_in: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub total: usize,
    pub listed: usize,
    pub found: Vec<Found>,
}

struct Program<'a> {
    vendor: &'a str,
    product: &'a str,
    version: Version,
    update: Option<&'a str>,
}

fn split_update<'a>(product: &str, version: &'a str) -> (&'a str, Option<&'a str>) {
    let at = version.find('p').filter(|_| product == "openssh");
    at.and_then(|at| version.split_at_checked(at)).map_or((version, None), |(number, update)| (number, Some(update)))
}

impl Page {
    pub fn read(bytes: &[u8], vendor: &str, product: &str, version: &str) -> Option<Page> {
        let (number, update) = split_update(product, version);
        let program = Program { vendor, product, version: Version::read(number)?, update };
        let answer = Value::read_up_to(MAXIMUM_VALUES, bytes)?;
        let Some(Value::Number(total)) = answer.get("totalResults") else { return None };
        let Some(Value::List(items)) = answer.get("vulnerabilities") else { return None };
        let found = items.iter().filter_map(|item| program.flaw(item.get("cve")?)).collect();
        Some(Page { total: *total as usize, listed: items.len(), found })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(self.total);
        w.count(self.listed);
        write_found(&mut w, &self.found);
        w.bytes
    }
}

pub fn write_found(w: &mut Writer, found: &[Found]) {
    w.count(found.len());
    for one in found {
        write_finding(w, (one.severity, one.is_exploited, one.is_conditional), &one.id, &one.summary, one.fixed_in.as_deref());
    }
}

impl Program<'_> {
    fn flaw(&self, cve: &Value) -> Option<Found> {
        let field = |name: &str| cve.get(name).and_then(Value::text);
        let id = field("id").filter(|id| is_cve(id))?;
        if field("vulnStatus") == Some("Rejected") {
            return None;
        }
        let matches = cve.get("configurations")?.list().iter().map(|one| self.configuration(one));
        let (certainty, fixed_in) = matches.max_by_key(|(certainty, _)| *certainty).filter(|(certainty, _)| *certainty != Match::No)?;
        let texts = cve.get("descriptions")?.list();
        let text = texts.iter().find(|one| one.get("lang").and_then(Value::text) == Some("en"))?.get("value")?.text()?;
        Some(Found {
            id: id.to_owned(),
            summary: first_sentence(after_introduction(text))?,
            severity: rated(cve.get("metrics")),
            is_exploited: cve.get("cisaExploitAdd").is_some(),
            is_conditional: certainty == Match::Maybe || names_another_system(&[Some(text)]) || names_a_phone(text),
            fixed_in,
        })
    }

    fn configuration(&self, value: &Value) -> (Match, Option<String>) {
        let nodes = value.get("nodes").map_or(&[][..], Value::list);
        let is_and = value.get("operator").and_then(Value::text) == Some("AND");
        let mut best = (Match::No, None);
        let mut needs = Match::Yes;
        for node in nodes {
            let entries = node.get("cpeMatch").map_or(&[][..], Value::list);
            let is_negated = node.get("negate") == Some(&Value::Bool(true));
            let own = entries.iter().map(|entry| self.entry(entry)).max_by_key(|(certainty, _)| *certainty).unwrap_or((Match::No, None));
            if own.0 != Match::No && !is_negated {
                if own.0 > best.0 {
                    best = own;
                }
            } else if is_and {
                needs = needs.min(if is_negated { Match::Maybe } else { besides(entries) });
            }
        }
        (best.0.min(needs), best.1)
    }

    fn entry(&self, entry: &Value) -> (Match, Option<String>) {
        let field = |name: &str| entry.get(name).and_then(Value::text);
        let no = (Match::No, None);
        let Some(cpe) = field("criteria").and_then(Cpe::read) else { return no };
        let is_own = cpe.part == "a" && cpe.vendor == self.vendor && cpe.product == self.product;
        let fits = cpe.fits_mac();
        if !is_own || fits == Match::No || entry.get("vulnerable") != Some(&Value::Bool(true)) {
            return no;
        }
        let bounds = [("versionStartIncluding", 0u8), ("versionStartExcluding", 1), ("versionEndIncluding", 2), ("versionEndExcluding", 3)];
        let mut certainty = if is_open(&cpe.edition) { fits } else { Match::Maybe };
        let mut has_bound = false;
        for (name, kind) in bounds {
            let Some(text) = field(name) else { continue };
            has_bound = true;
            let Some(bound) = Version::read(text) else {
                certainty = Match::Maybe;
                continue;
            };
            let holds = match kind {
                0 => self.version >= bound,
                1 => self.version > bound,
                2 => self.version <= bound,
                _ => self.version < bound,
            };
            if !holds {
                return no;
            }
            if self.update.is_some() && self.version == bound {
                certainty = Match::Maybe;
            }
        }
        if !is_open(&cpe.version) {
            let is_same = Version::read(&cpe.version.replace('\\', "")).as_ref() == Some(&self.version);
            let is_update = is_open(&cpe.update) || self.update == Some(cpe.update.as_str());
            return if is_same && is_update { (certainty, None) } else { no };
        }
        (if has_bound { certainty } else { Match::Maybe }, field("versionEndExcluding").map(str::to_owned))
    }
}

fn besides(entries: &[Value]) -> Match {
    let all: Vec<Cpe> = entries.iter().filter_map(|entry| Cpe::read(entry.get("criteria")?.text()?)).collect();
    let is_any = |entry: &Value| ["versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"].iter().all(|bound| entry.get(bound).is_none());
    let is_every_mac = |entry: &Value| {
        entry.get("criteria").and_then(Value::text).and_then(Cpe::read).is_some_and(|cpe| cpe.is_mac_system() && is_open(&cpe.version)) && is_any(entry)
    };
    if entries.iter().any(is_every_mac) {
        Match::Yes
    } else if all.iter().any(Cpe::is_mac_system) {
        Match::Maybe
    } else if !all.is_empty() && all.iter().all(|cpe| cpe.part == "o") {
        Match::No
    } else {
        Match::Maybe
    }
}

fn after_introduction(text: &str) -> &str {
    let Some((first, rest)) = text.split_once(". ") else { return text };
    let introduces = [" is a ", " is an ", " is the "].iter().filter_map(|verb| first.split_once(verb)).any(|(subject, _)| {
        subject.split_whitespace().count() <= 4 && !["There", "This", "It"].iter().any(|word| subject.starts_with(word))
    });
    if introduces && !rest.trim().is_empty() { rest } else { text }
}

fn names_a_phone(text: &str) -> bool {
    [" on Android", " for Android", " on iOS", " for iOS", " on iPad", " on ChromeOS"].iter().any(|words| text.contains(words))
}

fn rated(metrics: Option<&Value>) -> Severity {
    let of = |name: &str| {
        let first = metrics?.get(name)?.list().first()?;
        first.get("cvssData").and_then(|data| data.get("baseSeverity")).or_else(|| first.get("baseSeverity"))?.text()
    };
    severity(["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"].into_iter().find_map(of))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cve(configurations: &str, text: &str) -> String {
        format!(r#"{{"cve":{{"id":"CVE-2026-1000","vulnStatus":"Analyzed","descriptions":[{{"lang":"es","value":"Hola"}},{{"lang":"en","value":"{text}"}}],"metrics":{{"cvssMetricV31":[{{"cvssData":{{"baseSeverity":"HIGH"}}}}]}},"configurations":[{configurations}]}}}}"#)
    }

    fn page(items: &[String]) -> Vec<u8> {
        format!(r#"{{"totalResults":4806,"vulnerabilities":[{}]}}"#, items.join(",")).into_bytes()
    }

    fn node(criteria: &str, more: &str) -> String {
        format!(r#"{{"operator":"OR","negate":false,"cpeMatch":[{{"vulnerable":true,"criteria":"cpe:2.3:{criteria}"{more}}}]}}"#)
    }

    fn check(configuration: &str, text: &str) -> Option<(bool, Option<String>)> {
        let page = Page::read(&page(&[cve(configuration, text)]), "google", "chrome", "140.0.7339.80").unwrap();
        assert_eq!((page.total, page.listed), (4806, 1));
        page.found.into_iter().next().map(|f| {
            assert_eq!((f.severity, f.is_exploited, f.id.as_str()), (Severity::High, false, "CVE-2026-1000"));
            (f.is_conditional, f.fixed_in)
        })
    }

    const CHROME: &str = "a:google:chrome:*:*:*:*:*:*:*:*";

    fn one(nodes: &str) -> String {
        format!(r#"{{"nodes":[{nodes}]}}"#)
    }

    #[test]
    fn a_range_decides() {
        let fixed = |end: &str| format!(r#","versionEndExcluding":"{end}""#);
        assert_eq!(check(&one(&node(CHROME, &fixed("140.0.7339.81"))), "Bad."), Some((false, Some("140.0.7339.81".into()))));
        assert_eq!(check(&one(&node(CHROME, &fixed("140.0.7339.80"))), "Bad."), None);
        assert_eq!(check(&one(&node(CHROME, r#","versionStartExcluding":"140.0.7339.80""#)), "Bad."), None);
        assert_eq!(check(&one(&node(CHROME, r#","versionStartIncluding":"140.0.7339.80","versionEndIncluding":"141""#)), "Bad."), Some((false, None)));
        assert_eq!(check(&one(&node(CHROME, "")), "Bad."), Some((true, None)));
        assert_eq!(check(&one(&node(CHROME, r#","versionEndIncluding":"build seven""#)), "Bad."), Some((true, None)));
    }

    #[test]
    fn one_version_is_that_one_only() {
        assert_eq!(check(&one(&node("a:google:chrome:140.0.7339.80:*:*:*:*:*:*:*", "")), "Bad."), Some((false, None)));
        assert_eq!(check(&one(&node("a:google:chrome:154.0.8037.92:*:*:*:*:*:*:*", "")), "Bad."), None);
        assert_eq!(check(&one(&node("a:google:chrome:140.0.7339.80:beta:*:*:*:*:*:*", "")), "Bad."), None);
    }

    #[test]
    fn another_system_or_product_is_left_out() {
        let end = r#","versionEndExcluding":"150""#;
        assert_eq!(check(&one(&node("a:google:chrome:*:*:*:*:*:android:*:*", end)), "Bad."), None);
        assert_eq!(check(&one(&node("a:google:chrome:*:*:*:*:*:macos:*:*", end)), "Bad."), Some((false, Some("150".into()))));
        assert_eq!(check(&one(&node("a:google:chrome:*:*:*:*:*:node.js:*:*", end)), "Bad."), Some((false, Some("150".into()))));
        assert_eq!(check(&one(&node("a:google:chrome:*:*:*:*:*:jenkins:*:*", end)), "Bad."), Some((true, Some("150".into()))));
        assert_eq!(check(&one(&node("a:google:chrome_os:*:*:*:*:*:*:*:*", end)), "Bad."), None);
        let and = |other: &str| format!(r#"{{"operator":"AND","nodes":[{},{{"operator":"OR","negate":false,"cpeMatch":[{other}]}}]}}"#, node(CHROME, end));
        let system = |name: &str| format!(r#"{{"vulnerable":false,"criteria":"cpe:2.3:{name}:-:*:*:*:*:*:*:*"}}"#);
        assert_eq!(check(&and(&system("o:microsoft:windows")), "Bad."), None);
        assert_eq!(check(&and(&format!("{},{}", system("o:microsoft:windows"), system("o:apple:macos"))), "Bad."), Some((false, Some("150".into()))));
        let old_mac = r#"{"vulnerable":false,"criteria":"cpe:2.3:o:apple:macos:*:*:*:*:*:*:*:*","versionEndExcluding":"11.0"}"#;
        assert_eq!(check(&and(old_mac), "Bad."), Some((true, Some("150".into()))));
        assert_eq!(check(&and(&system("a:adobe:flash")), "Bad."), Some((true, Some("150".into()))));
        assert_eq!(check(&one(&node(CHROME, end)), "Heap overflow in Chrome on Android."), Some((true, Some("150".into()))));
    }

    #[test]
    fn a_program_that_is_only_the_platform_is_not_flawed() {
        let plugin = node("a:maker:plugin:*:*:*:*:*:*:*:*", r#","versionEndExcluding":"2""#);
        let host = r#"{"operator":"OR","negate":false,"cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:a:google:chrome:-:*:*:*:*:*:*:*"}]}"#;
        assert_eq!(check(&format!(r#"{{"operator":"AND","nodes":[{plugin},{host}]}}"#), "Bad."), None);
    }

    #[test]
    fn what_is_no_answer_is_refused() {
        for bytes in ["", "{}", r#"{"totalResults":1}"#, r#"{"totalResults":"1","vulnerabilities":[]}"#, "<html>"] {
            assert_eq!(Page::read(bytes.as_bytes(), "google", "chrome", "140"), None);
            assert_eq!(products(bytes.as_bytes(), "Chrome", ""), None);
        }
        assert_eq!(Page::read(&page(&[]), "google", "chrome", "nightly"), None);
    }

    fn candidates(names: &[&str], name: &str, bundle: &str) -> Vec<(String, bool)> {
        let items: Vec<String> = names.iter().map(|n| format!(r#"{{"cpe":{{"deprecated":false,"cpeName":"cpe:2.3:{n}"}}}}"#)).collect();
        products(format!(r#"{{"products":[{}]}}"#, items.join(",")).as_bytes(), name, bundle).unwrap()
            .into_iter().map(|c| (format!("{}:{}", c.vendor, c.product), c.is_sure)).collect()
    }

    #[test]
    fn picks_the_product_by_name_and_maker() {
        let chrome = candidates(&["a:google:chrome_os:1:*:*:*:*:*:*:*", "a:google:chrome:1:*:*:*:*:*:*:*"], "Google Chrome", "com.google.Chrome");
        assert_eq!(chrome, [("google:chrome".into(), true), ("google:chrome_os".into(), false)]);
        let discord = ["a:discordrb_project:discordrb:1:*:*:*:*:*:*:*", "a:discordrb_project:discordrb:2:*:*:*:*:*:*:*", "a:discord:discord:1:*:*:*:*:*:*:*"];
        assert_eq!(candidates(&discord, "Discord", "com.hnc.Discord")[0], ("discord:discord".into(), true));
        assert_eq!(candidates(&["a:microsoft:visual_studio_code:1:*:*:*:*:*:*:*"], "Visual Studio Code", "com.microsoft.VSCode"), [("microsoft:visual_studio_code".into(), true)]);
        assert_eq!(candidates(&["a:iterm2:iterm2:3:*:*:*:*:*:*:*"], "iTerm", "com.googlecode.iterm2"), [("iterm2:iterm2".into(), true)]);
        assert_eq!(candidates(&["a:jq:jq:1:*:*:*:*:*:*:*"], "jq", ""), [("jq:jq".into(), true)]);
        assert_eq!(candidates(&["a:bear:bear:1:*:*:*:*:*:*:*"], "Bear", "net.shinyfrog.bear"), [("bear:bear".into(), true)]);
        assert_eq!(candidates(&["a:bear:bear:1:*:*:*:*:*:*:*"], "Bear", "net.shinyfrog.notes"), [("bear:bear".into(), false)]);
        let two = ["a:notes:notes:1:*:*:*:*:*:*:*", "a:example:notes:1:*:*:*:*:*:*:*"];
        assert!(candidates(&two, "Notes", "com.example.notes").iter().all(|(_, is_sure)| !is_sure));
        assert_eq!(candidates(&["a:someone:notes:1:*:*:*:*:*:*:*"], "Notes", "com.example.app"), [("someone:notes".into(), false)]);
        assert_eq!(candidates(&["a:x:notes:1:*:*:*:*:wordpress:*:*", "o:x:notes:1:*:*:*:*:*:*:*"], "Notes", ""), []);
    }

    #[test]
    fn openssh_keeps_its_update_apart() {
        let holds = |nodes: &str, version: &str| {
            let page = Page::read(&page(&[cve(&one(nodes), "Bad.")]), "openbsd", "openssh", version).unwrap();
            page.found.first().map(|f| f.is_conditional)
        };
        let exact = node("a:openbsd:openssh:8.5:p1:*:*:*:*:*:*", "");
        assert_eq!((holds(&exact, "8.5p1"), holds(&exact, "8.5p2"), holds(&exact, "8.6p1")), (Some(false), None, None));
        let up_to = node("a:openbsd:openssh:*:*:*:*:*:*:*:*", r#","versionEndIncluding":"9.9""#);
        assert_eq!((holds(&up_to, "9.8p1"), holds(&up_to, "9.9p2"), holds(&up_to, "10.0p1")), (Some(false), Some(true), None));
    }

    #[test]
    fn the_summary_says_what_is_wrong() {
        assert_eq!(after_introduction("Electron is a framework for apps. Prior to 41, it breaks. Update."), "Prior to 41, it breaks. Update.");
        for text in ["There is a heap overflow in Chrome. It is bad.", "Electron is a framework.", "Heap overflow in Skia. This is a bug.", "A flaw in the way the parser works is a risk. More."] {
            assert_eq!(after_introduction(text), text);
        }
    }

    #[test]
    fn a_colon_in_a_name_is_escaped() {
        let cpe = Cpe::read(r"cpe:2.3:a:c\:d:e:1.0:*:*:*:*:*:*:*").unwrap();
        assert_eq!((cpe.vendor.as_str(), cpe.product.as_str(), cpe.version.as_str()), (r"c\:d", "e", "1.0"));
        assert!(Cpe::read("cpe:2.3:a:b").is_none());
    }
}
