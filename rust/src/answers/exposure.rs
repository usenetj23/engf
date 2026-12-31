
use crate::foreign::{cut, line, trimmed};
use crate::json::Value;
use crate::wire::Writer;
use std::collections::BTreeSet;

const MAXIMUM_BYTES: usize = 4_000_000;
const MAXIMUM_INTERNET_DB: usize = 1_000_000;
const MAXIMUM_REFUSAL: usize = 20_000;
const MAXIMUM_PORTS: usize = 60;
const MAXIMUM_FLAWS: usize = 20;

fn some(texts: Vec<&str>, count: usize, letters: usize) -> Vec<&str> {
    texts.into_iter().take(count).map(|text| cut(text, letters)).collect()
}

fn ports(root: &Value) -> Option<Vec<i64>> {
    let mut ports = root.get("ports")?.all_ints()?;
    ports.sort_unstable();
    ports.truncate(MAXIMUM_PORTS);
    Some(ports)
}

fn write_ports(ports: &[i64], w: &mut Writer) {
    w.list(ports, |w, port| w.whole(*port));
}

pub fn shodan(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    root.get("ip_str").or(root.get("ports"))?;
    write_ports(&ports(&root).unwrap_or_default(), w);
    for name in ["org", "isp"] {
        w.optional_text(root.text_at(name).map(|text| cut(text, 80)));
    }
    ["asn", "country_name", "city", "last_update"].iter().for_each(|name| w.optional_text(root.text_at(name)));
    w.texts(&some(root.texts_at("hostnames"), 8, 100));
    w.texts(&some(root.texts_at("tags"), 10, 40));
    let mut flaws: BTreeSet<&str> = root.texts_at("vulns").into_iter().collect();
    let mut products: Vec<String> = Vec::new();
    for banner in root.objects_at("data") {
        flaws.extend(banner.get("vulns").and_then(Value::members).unwrap_or_default().iter().map(|(name, _)| name.as_str()));
        let Some(product) = banner.text_at("product").filter(|_| products.len() < 10) else { continue };
        let whole = banner.text_at("version").map_or(product.to_owned(), |version| format!("{product} {version}"));
        let text = cut(trimmed(&whole), 60);
        if !text.is_empty() && !products.iter().any(|known| known == text) {
            products.push(text.to_owned());
        }
    }
    let flaws: Vec<&str> = flaws.into_iter().filter(|id| id.strip_prefix('!').unwrap_or(id).starts_with("CVE-")).take(MAXIMUM_FLAWS).collect();
    w.texts(&flaws);
    w.texts(&products);
    Some(())
}

pub fn internet_db(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_INTERNET_DB, bytes)?;
    write_ports(&ports(&root)?, w);
    w.texts(&some(root.texts_at("hostnames"), 8, 100));
    w.texts(&some(root.texts_at("tags"), 10, 40));
    let mut flaws = some(root.texts_at("vulns"), MAXIMUM_FLAWS, 40);
    flaws.retain(|id| id.starts_with("CVE-"));
    flaws.sort_unstable();
    w.texts(&flaws);
    w.texts(&some(root.texts_at("cpes"), 10, 60));
    Some(())
}

pub fn shodan_refusal(bytes: &[u8], key: &str) -> Option<String> {
    let root = Value::foreign(MAXIMUM_REFUSAL, bytes)?;
    let said = root.text_at("error")?;
    line(&if key.is_empty() { said.to_owned() } else { said.replace(key, "…") }, 160)
}

fn name(item: &Value) -> Option<&str> {
    item.text().or_else(|| ["name", "id", "cve_id"].iter().find_map(|name| item.text_at(name))).map(|text| cut(text, 80))
}

fn names<'a>(of: &'a Value, list: &str) -> impl Iterator<Item = &'a str> {
    of.get(list).and_then(Value::items).unwrap_or_default().iter().filter_map(name)
}

pub fn censys(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let result = root.object_at("result")?;
    let host = result.object_at("resource").unwrap_or(result);
    host.get("ip").or(host.get("services"))?;
    let mut services: Vec<(i64, &str, &str)> = Vec::new();
    let mut threats: Vec<&str> = Vec::new();
    let mut flaws: BTreeSet<&str> = BTreeSet::new();
    for service in host.objects_at("services").iter().take(60) {
        let Some(port) = service.int_at("port") else { continue };
        let protocol = service.text_at("protocol").or(service.text_at("service_name")).unwrap_or("UNKNOWN");
        services.push((port, cut(protocol, 30), cut(service.text_at("transport_protocol").unwrap_or(""), 10)));
        for threat in names(service, "threats") {
            if threats.len() < 10 && !threats.contains(&threat) {
                threats.push(threat);
            }
        }
        flaws.extend(names(service, "vulns"));
    }
    services.sort_by_key(|service| (service.0, service.1));
    w.list(&services, |w, (port, protocol, transport)| {
        w.whole(*port);
        w.text(protocol);
        w.text(transport);
    });
    w.texts(&threats);
    w.texts(&flaws.into_iter().take(MAXIMUM_FLAWS).collect::<Vec<_>>());
    let system = host.object_at("autonomous_system").or(host.object_at("routing"));
    w.optional(system.and_then(|system| system.int_at("asn")), Writer::whole);
    w.optional_text(system.and_then(|system| system.text_at("name")).map(|text| cut(text, 80)));
    w.optional_text(system.and_then(|system| system.text_at("bgp_prefix")));
    let location = host.object_at("location");
    ["country", "city"].iter().for_each(|name| w.optional_text(location.and_then(|place| place.text_at(name))));
    w.texts(&names(host, "labels").take(10).collect::<Vec<_>>());
    let dns = host.object_at("dns");
    let direct = dns.and_then(|dns| dns.get("names")?.all_texts());
    let hosts = direct.or_else(|| dns?.object_at("reverse_dns")?.get("names")?.all_texts());
    w.texts(&some(hosts.unwrap_or_default(), 8, 100));
    Some(())
}

pub fn urlscan(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_BYTES, bytes)?;
    let results = root.get("results")?.all_objects()?;
    w.whole(root.int_at("total").unwrap_or(i64::try_from(results.len()).unwrap_or(i64::MAX)));
    w.optional(root.int_at("search_date_limit_days"), Writer::whole);
    let latest = results.first();
    w.optional_text(latest.and_then(|scan| scan.text_at("_id")));
    let field = |part: &str, name: &str, letters| latest.and_then(|scan| line(scan.object_at(part)?.text_at(name)?, letters));
    w.optional_text(field("task", "time", 10));
    for (name, letters) in [("url", 200), ("title", 120), ("server", 60), ("asnname", 80), ("country", 2), ("ip", 45)] {
        w.optional_text(field("page", name, letters));
    }
    let mut tags: Vec<String> = Vec::new();
    for result in results.iter().take(20) {
        let given = result.object_at("task").and_then(|task| task.get("tags")?.items()).unwrap_or_default();
        for tag in given.iter().filter_map(|tag| line(tag.text()?, 40)) {
            if tags.len() < 10 && !tags.contains(&tag) {
                tags.push(tag);
            }
        }
    }
    w.texts(&tags);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_never_shows_the_key() {
        let refusal = |json: &str, key| shodan_refusal(json.as_bytes(), key);
        assert_eq!(refusal(r#"{"error":"No access\n(key abc123)"}"#, "abc123"), Some("No access (key …)".into()));
        assert_eq!(refusal(r#"{"error":"No"}"#, ""), Some("No".into()));
        assert_eq!((refusal("<html>", "k"), refusal(r#"{"error":""}"#, "k"), refusal(r#"{"error":5}"#, "k")), (None, None, None));
        assert_eq!(refusal(&format!(r#"{{"error":"{}"}}"#, "x".repeat(30_000)), "k"), None);
    }

    #[test]
    fn answers_of_another_shape_are_refused() {
        type Read = fn(&[u8], &mut Writer) -> Option<()>;
        for (read, json) in [
            (shodan as Read, "{}"), (shodan, "[]"), (internet_db, r#"{"ports":[1,"2"]}"#), (internet_db, "{}"), (censys, r#"{"result":{}}"#),
            (censys, r#"{"result":[]}"#), (urlscan, r#"{"total":1}"#), (urlscan, r#"{"results":[1]}"#), (urlscan, ""),
        ] {
            assert!(read(json.as_bytes(), &mut Writer::default()).is_none(), "{json}");
        }
    }

    #[test]
    fn long_lists_end() {
        let ports: Vec<String> = (0..500).rev().map(|n| n.to_string()).collect();
        let banners: Vec<String> = (0..50).map(|n| format!(r#"{{"product":" p{n} ","version":"1","vulns":{{"CVE-{n:03}":{{}},"x":1}}}}"#)).collect();
        let mut w = Writer::default();
        shodan(format!(r#"{{"ports":[{}],"data":[{}]}}"#, ports.join(","), banners.join(",")).as_bytes(), &mut w).unwrap();
        let mut r = crate::wire::Reader::new(&w.bytes);
        assert_eq!(r.list(crate::wire::Reader::i64).unwrap(), (0..60).collect::<Vec<_>>());
        for _ in 0..6 {
            assert_eq!(r.bool(), Some(false));
        }
        let lists: Vec<Vec<&[u8]>> = (0..4).map(|_| r.list(crate::wire::Reader::bytes).unwrap()).collect();
        assert_eq!((lists[2].len(), lists[2][19], lists[3].len(), lists[3][9]), (20, &b"CVE-019"[..], 10, &b"p9  1"[..]));
        assert!(r.is_empty());
    }
}
