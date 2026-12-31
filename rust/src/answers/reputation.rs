
use crate::foreign::cut;
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 32 << 20;
const MAXIMUM_REPORT: usize = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Clean,
    Suspicious,
    Malicious,
}

#[derive(Debug, PartialEq)]
pub struct Standing {
    pub status: Status,
    pub score: i64,
    pub other: i64,
    pub names: Vec<String>,
}

impl Standing {
    pub fn write(&self, w: &mut Writer) {
        w.raw(&[self.status as u8]);
        w.whole(self.score);
        w.whole(self.other);
        w.texts(&self.names);
    }
}

fn rated(malicious: bool, suspicious: bool) -> Status {
    if malicious {
        Status::Malicious
    } else if suspicious {
        Status::Suspicious
    } else {
        Status::Clean
    }
}

pub fn abuse_ipdb(bytes: &[u8]) -> Option<Standing> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let data = root.object_at("data")?;
    let score = data.get("abuseConfidenceScore")?.count();
    let network = ["isp", "usageType"].iter().filter_map(|name| data.text_at(name)).filter(|text| !text.is_empty());
    Some(Standing {
        status: rated(score >= 50, score >= 25),
        score,
        other: data.count_at("totalReports"),
        names: network.map(|text| cut(text, 60).to_owned()).collect(),
    })
}

pub fn otx(bytes: &[u8]) -> Option<Standing> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let pulses = root.object_at("pulse_info")?;
    let score = pulses.count_at("count");
    let names = pulses.objects_at("pulses").iter().take(3).filter_map(|pulse| pulse.text_at("name"));
    Some(Standing { status: rated(score >= 3, score >= 1), score, other: 0, names: names.map(str::to_owned).collect() })
}

fn by_engines(malicious: i64, suspicious: i64) -> Status {
    rated(malicious >= 3, malicious >= 1 || suspicious >= 2)
}

pub fn virus_total(bytes: &[u8]) -> Option<Standing> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let stats = root.object_at("data")?.object_at("attributes")?.object_at("last_analysis_stats")?;
    let (score, other) = (stats.count_at("malicious"), stats.count_at("suspicious"));
    Some(Standing { status: by_engines(score, other), score, other, names: Vec::new() })
}

pub fn open_cti(bytes: &[u8], ip: &str) -> Option<Standing> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let edges = root.object_at("data")?.object_at("stixCoreObjects")?.objects_at("edges");
    let nodes: Vec<Option<&Value>> = edges
        .iter()
        .map(|edge| edge.object_at("node"))
        .filter(|node| node.and_then(|node| node.text_at("pattern")).is_none_or(|pattern| mentions(pattern, ip)))
        .collect();
    let score = nodes.iter().map(|node| node.map_or(0, |node| node.count_at("x_opencti_score"))).max().unwrap_or(0);
    let names = nodes.iter().take(3).filter_map(|node| node.and_then(|node| node.text_at("name")));
    Some(Standing {
        status: rated(!nodes.is_empty() && score >= 50, !nodes.is_empty()),
        score,
        other: i64::try_from(nodes.len()).unwrap_or(i64::MAX),
        names: names.map(str::to_owned).collect(),
    })
}

fn mentions(pattern: &str, ip: &str) -> bool {
    let (pattern, ip) = (pattern.to_ascii_lowercase(), ip.to_ascii_lowercase());
    let is_part = |letter: char| letter.is_ascii_hexdigit() || matches!(letter, '.' | ':');
    let mut before = None;
    let mut rest = pattern.as_str();
    while let Some((skipped, after)) = rest.split_once(ip.as_str()).filter(|_| !ip.is_empty()) {
        before = skipped.chars().next_back().or(before);
        if !before.is_some_and(is_part) && !after.chars().next().is_some_and(is_part) {
            return true;
        }
        before = ip.chars().next_back();
        rest = after;
    }
    false
}

pub fn virus_total_report(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_REPORT, bytes)?;
    let about = root.object_at("data")?.object_at("attributes")?;
    let stats = about.object_at("last_analysis_stats")?;
    ["malicious", "suspicious", "harmless", "undetected"].iter().for_each(|name| w.whole(stats.count_at(name)));
    ["reputation", "last_analysis_date", "asn", "creation_date"].iter().for_each(|name| w.optional(about.int_at(name), Writer::whole));
    let categories = about.get("categories").and_then(Value::members).and_then(|all| all.iter().map(|(_, one)| one.text()).collect::<Option<Vec<_>>>());
    let mut categories = categories.unwrap_or_default();
    categories.sort_unstable();
    categories.dedup();
    w.texts(&categories);
    ["as_owner", "country", "network", "registrar"].iter().for_each(|name| w.optional_text(about.text_at(name)));
    let threat = about.object_at("popular_threat_classification").and_then(|all| all.text_at("suggested_threat_label"));
    for (text, letters) in [(about.text_at("meaningful_name"), 100), (threat, 100), (about.text_at("title"), 200), (about.text_at("last_final_url"), 300)] {
        w.optional_text(text.map(|text| cut(text, letters)));
    }
    let tags: Vec<&str> = about.texts_at("tags").into_iter().take(12).map(|tag| cut(tag, 40)).collect();
    w.texts(&tags);
    let votes = about.object_at("total_votes");
    ["harmless", "malicious"].iter().for_each(|name| w.whole(votes.map_or(0, |votes| votes.count_at(name))));
    w.texts(&flagged_by(about));
    Some(())
}

fn flagged_by(about: &Value) -> Vec<String> {
    let results = about.get("last_analysis_results").and_then(Value::members).filter(|all| all.iter().all(|(_, one)| one.is_object()));
    let mut flagged: Vec<(bool, String)> = results
        .unwrap_or_default()
        .iter()
        .filter_map(|(engine, entry)| {
            let category = entry.text_at("category").filter(|category| matches!(*category, "malicious" | "suspicious"))?;
            let result = entry.text_at("result").map_or(category, |result| cut(result, 40));
            Some((category == "suspicious", format!("{}: {result}", cut(engine, 40))))
        })
        .collect();
    flagged.sort_unstable();
    flagged.into_iter().take(10).map(|(_, text)| text).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standing(status: Status, score: i64, other: i64, names: &[&str]) -> Option<Standing> {
        Some(Standing { status, score, other, names: names.iter().map(|name| (*name).to_owned()).collect() })
    }

    #[test]
    fn abuse_ipdb_rates_by_its_confidence() {
        let read = |score: &str| abuse_ipdb(format!(r#"{{"data":{{"abuseConfidenceScore":{score},"totalReports":"7","isp":"Example","usageType":""}}}}"#).as_bytes());
        assert_eq!(read("24"), standing(Status::Clean, 24, 7, &["Example"]));
        assert_eq!(read("25"), standing(Status::Suspicious, 25, 7, &["Example"]));
        assert_eq!(read("50.0"), standing(Status::Malicious, 50, 7, &["Example"]));
        assert_eq!(read("null"), standing(Status::Clean, 0, 7, &["Example"]));
        for other in [&b"{}"[..], br#"{"data":[]}"#, br#"{"data":{"totalReports":1}}"#, b"<html>"] {
            assert_eq!(abuse_ipdb(other), None);
        }
    }

    #[test]
    fn otx_counts_pulses() {
        let read = |count: u8| otx(format!(r#"{{"pulse_info":{{"count":{count},"pulses":[{{"name":"a"}},{{"id":1}},{{"name":"c"}},{{"name":"d"}}]}}}}"#).as_bytes());
        assert_eq!(read(0), standing(Status::Clean, 0, 0, &["a", "c"]));
        assert_eq!(read(1).unwrap().status, Status::Suspicious);
        assert_eq!(read(3).unwrap().status, Status::Malicious);
        assert_eq!(otx(b"{\"pulse_info\":1}"), None);
    }

    #[test]
    fn virus_total_counts_engines() {
        let read = |hits: u8, other: u8| {
            virus_total(format!(r#"{{"data":{{"attributes":{{"last_analysis_stats":{{"malicious":{hits},"suspicious":{other}}}}}}}}}"#).as_bytes()).unwrap().status
        };
        assert_eq!([read(0, 1), read(0, 2), read(1, 0), read(3, 0)], [Status::Clean, Status::Suspicious, Status::Suspicious, Status::Malicious]);
    }

    #[test]
    fn open_cti_keeps_what_names_the_address() {
        let read = |edges: &str| open_cti(format!(r#"{{"data":{{"stixCoreObjects":{{"edges":[{edges}]}}}}}}"#).as_bytes(), "1.2.3.4");
        let node = |address: &str, score: u8| format!(r#"{{"node":{{"pattern":"[ipv4-addr:value = '{address}']","name":"{address}","x_opencti_score":{score}}}}}"#);
        assert_eq!(read(""), standing(Status::Clean, 0, 0, &[]));
        assert_eq!(read(&node("11.2.3.4", 90)), standing(Status::Clean, 0, 0, &[]));
        assert_eq!(read(&[node("1.2.3.4", 10), node("1.2.3.45", 90)].join(",")), standing(Status::Suspicious, 10, 1, &["1.2.3.4"]));
        assert_eq!(read(&node("1.2.3.4/32", 50)).unwrap().status, Status::Malicious);
        assert_eq!(read("{}").unwrap().status, Status::Suspicious);
    }

    #[test]
    fn an_address_is_named_whole() {
        assert!(mentions("1.2.3.45 or 1.2.3.4", "1.2.3.4") && mentions("[v = 'FE80::1']", "fe80::1"));
        for other in ["1.2.3.45", "11.2.3.4", "1.2.3.41.2.3.4", "9.1.2.3.4", "1.2.3.4.5", "", "a1.2.3.4"] {
            assert!(!mentions(other, "1.2.3.4"), "{other}");
        }
        assert!(!mentions("x", ""));
    }

    #[test]
    fn engines_that_flag_are_sorted_and_cut() {
        let results: Vec<String> = (10..30).map(|n| format!(r#""e{n}":{{"category":"{}","result":null}}"#, if n < 25 { "suspicious" } else { "malicious" })).collect();
        let about = Value::foreign(9000, format!(r#"{{"last_analysis_results":{{"z":{{"category":"harmless"}},{}}}}}"#, results.join(",")).as_bytes()).unwrap();
        let flagged = flagged_by(&about);
        assert_eq!((flagged.len(), &*flagged[0], &*flagged[5]), (10, "e25: malicious", "e10: suspicious"));
        assert!(flagged_by(&Value::foreign(99, br#"{"last_analysis_results":{"a":{"category":"malicious"},"b":1}}"#).unwrap()).is_empty());
    }
}
