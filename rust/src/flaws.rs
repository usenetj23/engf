
pub mod feeds;
pub mod nvd;
pub mod osv;
pub mod program;
pub mod tar;
pub mod version;

use crate::wire::{Reader, Writer};
use version::Version;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Product {
    Python,
    Node,
    OpenSsl,
    Curl,
    OpenSsh,
}

impl Product {
    pub fn of(number: u8) -> Option<Product> {
        [Product::Python, Product::Node, Product::OpenSsl, Product::Curl, Product::OpenSsh].into_iter().find(|p| *p as u8 == number)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Severity {
    Unknown,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Range {
    pub from: String,
    pub end: Option<String>,
    pub includes_end: bool,
}

impl Range {
    fn holds(&self, version: &Version) -> bool {
        let ends_after = |end: &str| Version::read(end).is_some_and(|end| if self.includes_end { *version <= end } else { *version < end });
        Version::read(&self.from).is_some_and(|from| from <= *version) && self.end.as_deref().is_none_or(ends_after)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flaw {
    pub product: Product,
    pub id: String,
    pub summary: String,
    pub severity: Severity,
    pub is_conditional: bool,
    pub ranges: Vec<Range>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Branch {
    pub product: Product,
    pub name: String,
    pub latest: String,
    pub released: Option<String>,
    pub ends: Option<String>,
    pub has_ended: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Section {
    Flaws(Vec<Flaw>),
    Branches(Vec<Branch>),
    Exploited(Vec<String>),
}

pub(crate) fn write_text(w: &mut Writer, text: Option<&str>) {
    w.raw(&[u8::from(text.is_some())]);
    if let Some(text) = text {
        w.bytes(text.as_bytes());
    }
}

fn read_text(r: &mut Reader) -> Option<String> {
    r.bytes().and_then(|bytes| std::str::from_utf8(bytes).ok()).map(str::to_owned)
}

impl Section {
    pub fn is_empty(&self) -> bool {
        match self {
            Section::Flaws(items) => items.is_empty(),
            Section::Branches(items) => items.is_empty(),
            Section::Exploited(items) => items.is_empty(),
        }
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        match self {
            Section::Flaws(flaws) => {
                w.raw(&[0]);
                w.count(flaws.len());
                for flaw in flaws {
                    w.raw(&[flaw.product as u8, flaw.severity as u8, u8::from(flaw.is_conditional)]);
                    w.bytes(flaw.id.as_bytes());
                    w.bytes(flaw.summary.as_bytes());
                    w.count(flaw.ranges.len());
                    for range in &flaw.ranges {
                        w.bytes(range.from.as_bytes());
                        write_text(&mut w, range.end.as_deref());
                        w.raw(&[u8::from(range.includes_end)]);
                    }
                }
            }
            Section::Branches(branches) => {
                w.raw(&[1]);
                w.count(branches.len());
                for branch in branches {
                    w.raw(&[branch.product as u8, u8::from(branch.has_ended)]);
                    w.bytes(branch.name.as_bytes());
                    w.bytes(branch.latest.as_bytes());
                    write_text(&mut w, branch.released.as_deref());
                    write_text(&mut w, branch.ends.as_deref());
                }
            }
            Section::Exploited(names) => {
                w.raw(&[2]);
                w.count(names.len());
                names.iter().for_each(|name| w.bytes(name.as_bytes()));
            }
        }
        w.bytes
    }

    pub fn read(bytes: &[u8]) -> Option<Section> {
        let mut r = Reader::new(bytes);
        let section = match r.u8()? {
            0 => Section::Flaws(r.list(|r| {
                let product = Product::of(r.u8()?)?;
                let severity = match r.u8()? {
                    0 => Severity::Unknown,
                    1 => Severity::Low,
                    2 => Severity::Medium,
                    3 => Severity::High,
                    4 => Severity::Critical,
                    _ => return None,
                };
                let is_conditional = r.bool()?;
                let (id, summary) = (read_text(r)?, read_text(r)?);
                let ranges = r.list(|r| Some(Range { from: read_text(r)?, end: r.optional(read_text)?, includes_end: r.bool()? }))?;
                Some(Flaw { product, id, summary, severity, is_conditional, ranges })
            })?),
            1 => Section::Branches(r.list(|r| {
                let (product, has_ended) = (Product::of(r.u8()?)?, r.bool()?);
                Some(Branch { product, has_ended, name: read_text(r)?, latest: read_text(r)?, released: r.optional(read_text)?, ends: r.optional(read_text)? })
            })?),
            2 => Section::Exploited(r.list(read_text)?),
            _ => return None,
        };
        r.is_empty().then_some(section)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Finding {
    pub flaw: Flaw,
    pub is_exploited: bool,
    pub fixed_in: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    pub has_list: bool,
    pub branch: Option<Branch>,
    pub is_behind: bool,
    pub findings: Vec<Finding>,
}

impl Assessment {
    pub fn of(sections: &[u8], product: Product, version: &str, today: &str) -> Option<Assessment> {
        let version = Version::read(version)?;
        let mut parts = Reader::new(sections);
        let sections: Vec<Section> = parts.list(Reader::bytes)?.into_iter().filter_map(Section::read).collect();
        let exploited: std::collections::HashSet<&str> = sections
            .iter()
            .filter_map(|section| if let Section::Exploited(names) = section { Some(names) } else { None })
            .flatten()
            .map(String::as_str)
            .collect();
        let mut result = Assessment::default();
        let mut depth = 0usize;
        for section in &sections {
            match section {
                Section::Flaws(flaws) => {
                    for flaw in flaws.iter().filter(|flaw| flaw.product == product) {
                        result.has_list = true;
                        if let Some(range) = flaw.ranges.iter().find(|range| range.holds(&version)) {
                            let is_exploited = exploited.contains(flaw.id.as_str());
                            let fixed_in = range.end.clone().filter(|_| !range.includes_end);
                            result.findings.push(Finding { flaw: flaw.clone(), is_exploited, fixed_in });
                        }
                    }
                }
                Section::Branches(branches) => {
                    for branch in branches.iter().filter(|branch| branch.product == product) {
                        if let Some(found) = version.branch_depth(&branch.name).filter(|found| *found > depth) {
                            depth = found;
                            let has_ended = branch.has_ended || branch.ends.as_deref().is_some_and(|day| feeds::is_day(today) && day <= today);
                            result.is_behind = Version::read(&branch.latest).is_some_and(|latest| version < latest);
                            result.branch = Some(Branch { has_ended, ..branch.clone() });
                        }
                    }
                }
                Section::Exploited(_) => {}
            }
        }
        result.findings.sort_by_cached_key(|f| std::cmp::Reverse((f.is_exploited, !f.flaw.is_conditional, f.flaw.severity, age(&f.flaw.id))));
        result.findings.dedup_by(|a, b| a.flaw.id == b.flaw.id);
        Some(result)
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[u8::from(self.has_list), u8::from(self.is_behind), u8::from(self.branch.is_some())]);
        if let Some(branch) = &self.branch {
            w.raw(&[u8::from(branch.has_ended)]);
            w.bytes(branch.name.as_bytes());
            w.bytes(branch.latest.as_bytes());
            write_text(&mut w, branch.released.as_deref());
            write_text(&mut w, branch.ends.as_deref());
        }
        w.count(self.findings.len());
        for finding in &self.findings {
            let flaw = &finding.flaw;
            write_finding(&mut w, (flaw.severity, finding.is_exploited, flaw.is_conditional), &flaw.id, &flaw.summary, finding.fixed_in.as_deref());
        }
        w.bytes
    }
}

fn write_finding(w: &mut Writer, (severity, is_exploited, is_conditional): (Severity, bool, bool), id: &str, summary: &str, fixed_in: Option<&str>) {
    w.raw(&[severity as u8, u8::from(is_exploited), u8::from(is_conditional)]);
    w.bytes(id.as_bytes());
    w.bytes(summary.as_bytes());
    write_text(w, fixed_in);
}

fn age(id: &str) -> (u32, u32) {
    let mut numbers = id.split('-').skip(1).map(|part| part.parse().unwrap_or(0));
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flaw(id: &str, severity: Severity, is_conditional: bool, from: &str, end: Option<&str>) -> Flaw {
        let ranges = vec![Range { from: from.into(), end: end.map(Into::into), includes_end: false }];
        Flaw { product: Product::Python, id: id.into(), summary: "s".into(), severity, is_conditional, ranges }
    }

    fn joined(sections: &[Section]) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(sections.len());
        sections.iter().for_each(|section| w.bytes(&section.write()));
        w.bytes
    }

    fn lists() -> Vec<Section> {
        let branch = |name: &str, latest: &str, ends: &str| Branch {
            product: Product::Python, name: name.into(), latest: latest.into(), released: None, ends: Some(ends.into()), has_ended: false,
        };
        vec![
            Section::Flaws(vec![
                flaw("CVE-2026-9000", Severity::Critical, true, "3.15.0", Some("3.15.4")),
                flaw("CVE-2026-8000", Severity::Medium, false, "3.15.0", Some("3.15.4")),
                flaw("CVE-2026-10000", Severity::Medium, false, "0", None),
                flaw("CVE-2025-1000", Severity::Low, false, "3.15.0", Some("3.15.4")),
                flaw("CVE-2025-2000", Severity::Critical, false, "3.15.0", Some("3.15.3")),
            ]),
            Section::Exploited(vec!["CVE-2025-1000".into(), "CVE-2025-2000".into()]),
            Section::Branches(vec![branch("3.15", "3.15.4", "2031-10-31"), branch("3.1", "3.1.5", "2012-04-09"), branch("3", "3.99.0", "2026-12-25")]),
        ]
    }

    #[test]
    fn keeps_what_it_wrote() {
        for section in lists() {
            let bytes = section.write();
            assert_eq!(Section::read(&bytes).as_ref(), Some(&section));
            assert_eq!(Section::read(&bytes[..bytes.len() - 1]), None);
            assert_eq!(Section::read(&[&bytes[..], &[0]].concat()), None);
        }
    }

    #[test]
    fn exploited_first_then_certain_then_severe_then_new() {
        let found = Assessment::of(&joined(&lists()), Product::Python, "3.15.3", "2026-12-25").unwrap();
        assert_eq!(found.findings.iter().map(|f| f.flaw.id.as_str()).collect::<Vec<_>>(), ["CVE-2025-1000", "CVE-2026-10000", "CVE-2026-8000", "CVE-2026-9000"]);
        assert_eq!((found.findings[0].is_exploited, found.findings[0].fixed_in.as_deref(), found.findings[1].fixed_in.as_deref()), (true, Some("3.15.4"), None));
        assert!(found.has_list && found.is_behind);
        assert_eq!(found.branch.map(|b| (b.name, b.has_ended)), Some(("3.15".into(), false)));
    }

    #[test]
    fn support_ends_on_its_day() {
        let on = |version: &str, today: &str| Assessment::of(&joined(&lists()), Product::Python, version, today).unwrap().branch.unwrap().has_ended;
        assert!(on("3.1.5", "2026-12-25"));
        assert!(on("3.16.0", "2026-12-25"));
        assert!(!on("3.16.0", "2026-12-24"));
    }

    #[test]
    fn says_nothing_about_what_it_has_no_list_for() {
        let bytes = joined(&lists());
        assert_eq!(Assessment::of(&bytes, Product::OpenSsh, "10.6p1", "2026-12-25"), Some(Assessment::default()));
        assert_eq!(Assessment::of(&bytes, Product::Python, "unknown", "2026-12-25"), None);
        assert_eq!(Assessment::of(&[9], Product::Python, "3.15.3", "2026-12-25"), None);
    }
}
