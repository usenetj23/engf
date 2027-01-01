
use crate::address::Ip;
use crate::dns::{is_valid_name, normalize};
use crate::json::{write_text, Value};
use crate::plain::is_control;
use crate::wire::{Reader, Text};
use std::collections::BTreeMap;

pub struct Technique {
    id: String,
    name: String,
    own_name: String,
    parent: Option<String>,
    address: String,
    tactics: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Severity {
    Critical,
    Warning,
    Info,
}

impl Severity {
    fn of(self, critical: i64, warning: i64, info: i64) -> i64 {
        match self {
            Self::Critical => critical,
            Self::Warning => warning,
            Self::Info => info,
        }
    }
}

pub struct Finding {
    id: String,
    kind: String,
    title: String,
    severity: Severity,
    severity_name: String,
    severity_title: String,
    entity: String,
    is_host: bool,
    programs: Vec<String>,
    message: String,
    time: String,
    milliseconds: i64,
    techniques: Vec<Technique>,
}

fn text(r: &mut Reader) -> Option<String> {
    r.text().map(|bytes: Text| String::from_utf8_lossy(&bytes).into_owned())
}

impl Technique {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { id: text(r)?, name: text(r)?, own_name: text(r)?, parent: r.optional(text)?, address: text(r)?, tactics: r.list(text)? })
    }
}

impl Finding {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self {
            id: text(r)?,
            kind: text(r)?,
            title: text(r)?,
            severity: match r.u8()? {
                0 => Severity::Critical,
                1 => Severity::Warning,
                _ => Severity::Info,
            },
            severity_name: text(r)?,
            severity_title: text(r)?,
            entity: text(r)?,
            is_host: r.bool()?,
            programs: r.list(text)?,
            message: text(r)?,
            time: text(r)?,
            milliseconds: r.i64()?,
            techniques: r.list(Technique::read)?,
        })
    }

    fn host(&self) -> Option<(Host, String)> {
        if !self.is_host {
            return None;
        }
        match Ip::read(&self.entity) {
            Some(ip) => Some((if ip.bytes().len() == 4 { Host::Ipv4 } else { Host::Ipv6 }, ip.write())),
            None => is_valid_name(&self.entity).then(|| (Host::Name, normalize(&self.entity))),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Host {
    Ipv4,
    Ipv6,
    Name,
}

pub type Digest = dyn Fn(&[u8]) -> [u8; 32];

fn object<const N: usize>(members: [(&str, Value); N]) -> Value {
    Value::object(members)
}

fn value(text: &str) -> Value {
    text.into()
}

fn identifier(kind: &str, seed: &str, digest: &Digest) -> String {
    let [a, b, c, d, e, f, version, h, variant, j, k, l, m, n, o, p, ..] = digest(seed.as_bytes());
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let (version, variant) = (version & 0x0f | 0x50, variant & 0x3f | 0x80);
    format!("{kind}--{}-{}-{}-{}-{}", hex(&[a, b, c, d]), hex(&[e, f]), hex(&[version, h]), hex(&[variant, j]), hex(&[k, l, m, n, o, p]))
}

pub fn stix(findings: &[Finding], now: &str, digest: &Digest) -> String {
    let mut indicators = Vec::new();
    let mut patterns = BTreeMap::new();
    let mut links = Vec::new();
    let mut names = String::new();
    for (finding, (host, entity)) in findings.iter().filter_map(|finding| finding.host().map(|host| (finding, host))) {
        let id = identifier("indicator", &finding.id, digest);
        let kind = match host {
            Host::Ipv4 => "ipv4-addr",
            Host::Ipv6 => "ipv6-addr",
            Host::Name => "domain-name",
        };
        for technique in &finding.techniques {
            let pattern = identifier("attack-pattern", &format!("mitre-attack|{}", technique.id), digest);
            links.push(object([
                ("type", value("relationship")), ("spec_version", value("2.1")),
                ("id", Value::Text(identifier("relationship", &format!("{}|indicates|{}", finding.id, technique.id), digest))),
                ("created", value(now)), ("modified", value(now)), ("relationship_type", value("indicates")),
                ("source_ref", value(&id)), ("target_ref", value(&pattern)),
            ]));
            let phase = |tactic: &String| object([("kill_chain_name", value("mitre-attack")), ("phase_name", Value::Text(tactic.to_lowercase().replace(' ', "-")))]);
            patterns.insert(technique.id.as_str(), object([
                ("type", value("attack-pattern")), ("spec_version", value("2.1")), ("id", Value::Text(pattern)),
                ("created", value(now)), ("modified", value(now)), ("name", value(&technique.name)),
                ("external_references", Value::List(vec![object([
                    ("source_name", value("mitre-attack")), ("external_id", value(&technique.id)), ("url", value(&technique.address)),
                ])])),
                ("kill_chain_phases", Value::List(technique.tactics.iter().map(phase).collect())),
            ]));
        }
        names.push_str(&id);
        indicators.push(object([
            ("type", value("indicator")), ("spec_version", value("2.1")), ("id", Value::Text(id)),
            ("created", value(now)), ("modified", value(now)), ("valid_from", value(&finding.time)),
            ("name", Value::Text(format!("{}: {entity}", finding.title))), ("description", value(&finding.message)),
            ("pattern", Value::Text(format!("[{kind}:value = '{entity}']"))), ("pattern_type", value("stix")),
        ]));
    }
    let objects = indicators.into_iter().chain(patterns.into_values()).chain(links).collect();
    let bundle = object([("type", value("bundle")), ("id", Value::Text(identifier("bundle", &names, digest))), ("objects", Value::List(objects))]);
    let mut out = String::new();
    write_json(&bundle, Some(0), &mut out);
    out
}

pub fn ecs(findings: &[Finding]) -> String {
    let mut out = String::new();
    for finding in findings {
        let mut members = vec![
            ("@timestamp", value(&finding.time)),
            ("event", object([
                ("kind", value("alert")), ("dataset", value("engf.alert")), ("id", value(&finding.id)),
                ("severity", Value::Whole(finding.severity.of(8, 5, 2))),
            ])),
            ("rule", object([("name", value(&finding.title)), ("id", value(&finding.kind))])),
            ("message", value(&finding.message)),
            ("process", object([("name", Value::Text(finding.programs.join(", ")))])),
        ];
        match finding.host() {
            Some((Host::Name, name)) => {
                members.push(("destination", object([("domain", value(&name))])));
                members.push(("url", object([("domain", value(&name))])));
            }
            Some((_, address)) => {
                members.push(("destination", object([("ip", value(&address))])));
                members.push(("related", object([("ip", Value::List(vec![value(&address)]))])));
            }
            None => {}
        }
        if !finding.techniques.is_empty() {
            members.push(("threat", threat(&finding.techniques)));
        }
        let line = Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect());
        write_json(&line, None, &mut out);
        out.push('\n');
    }
    out
}

fn threat(techniques: &[Technique]) -> Value {
    let mut whole: Vec<(&str, &str)> = Vec::new();
    let mut parts: Vec<(&str, &str)> = Vec::new();
    let mut tactics: Vec<&str> = Vec::new();
    for technique in techniques {
        let (id, name) = match &technique.parent {
            Some(parent) => {
                parts.push((&technique.id, &technique.own_name));
                (parent.as_str(), technique.name.split(':').next().unwrap_or_default())
            }
            None => (technique.id.as_str(), technique.name.as_str()),
        };
        if !whole.iter().any(|(known, _)| *known == id) {
            whole.push((id, name));
        }
        for tactic in &technique.tactics {
            if !tactics.contains(&tactic.as_str()) {
                tactics.push(tactic);
            }
        }
    }
    let columns = |rows: &[(&str, &str)]| {
        [("id", Value::texts(rows.iter().map(|row| row.0))), ("name", Value::texts(rows.iter().map(|row| row.1)))]
    };
    let [id, name] = columns(&whole);
    let technique = if parts.is_empty() { object([id, name]) } else { object([id, name, ("subtechnique", object(columns(&parts)))]) };
    object([("framework", value("MITRE ATT&CK")), ("technique", technique), ("tactic", object([("name", Value::texts(tactics))]))])
}

fn visible(text: &str) -> String {
    text.chars().map(|letter| if is_control(letter) || matches!(letter, '\u{2028}' | '\u{2029}') { ' ' } else { letter }).collect()
}

fn write_json(value: &Value, indent: Option<usize>, out: &mut String) {
    let inner = indent.map(|depth| depth.saturating_add(1));
    let line = |out: &mut String, depth: Option<usize>| {
        if let Some(depth) = depth {
            out.push('\n');
            (0..depth).for_each(|_| out.push_str("  "));
        }
    };
    let written = |text: &str, out: &mut String| {
        let mut quoted = String::new();
        write_text(&visible(text), &mut quoted);
        out.push_str(&quoted.replace('/', "\\/"));
    };
    match value {
        Value::Text(text) => written(text, out),
        Value::List(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                out.push_str(if index > 0 { "," } else { "" });
                line(out, inner);
                write_json(item, inner, out);
            }
            if items.is_empty() {
                line(out, indent.and(Some(0)));
            }
            line(out, indent);
            out.push(']');
        }
        Value::Object(members) => {
            let members: BTreeMap<&str, &Value> = members.iter().map(|(name, value)| (name.as_str(), value)).collect();
            out.push('{');
            for (index, (name, value)) in members.into_iter().enumerate() {
                out.push_str(if index > 0 { "," } else { "" });
                line(out, inner);
                written(name, out);
                out.push_str(if indent.is_some() { " : " } else { ":" });
                write_json(value, inner, out);
            }
            line(out, indent);
            out.push('}');
        }
        other => out.push_str(&other.write()),
    }
}

pub fn yara_l(findings: &[Finding]) -> String {
    let quoted = |text: &str| quoted(&visible(text));
    let rule = |finding: &Finding| {
        let (host, entity) = finding.host()?;
        let name: String = format!("engf_{}_{entity}", finding.kind).chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
        let field = if host == Host::Name { "hostname" } else { "ip" };
        Some(format!(
            "rule {name} {{\n  meta:\n    author = \"eNGF\"\n    description = {}\n    severity = {}\n  events:\n    \
             $e.metadata.event_type = \"NETWORK_CONNECTION\"\n    $e.target.{field} = {}\n  condition:\n    $e\n}}",
            quoted(&finding.message), quoted(&finding.severity_title), quoted(&entity),
        ))
    };
    findings.iter().filter_map(rule).collect::<Vec<_>>().join("\n\n") + "\n"
}

pub struct Origin {
    moment: String,
    host: String,
}

impl Origin {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { moment: text(r)?, host: text(r)? })
    }

    fn header(&self) -> String {
        let moment = match self.moment.split_once(' ') {
            Some((month, rest)) if rest.find(' ') == Some(1) => format!("{month}  {rest}"),
            _ => self.moment.clone(),
        };
        let host: String = self.host.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '-' }).collect();
        format!("<134>{moment} {host} eNGF:")
    }
}

fn clean(text: &str, limit: usize) -> String {
    visible(&text.chars().take(limit).collect::<String>())
}

const FIELD_LETTERS: usize = 512;
const EVENT_LETTERS: usize = 128;
const DETAIL_LETTERS: usize = 2048;

fn escaped(text: &str, mark: char) -> String {
    text.replace('\\', "\\\\").replace(mark, &format!("\\{mark}"))
}

fn quoted(text: &str) -> String {
    format!("\"{}\"", escaped(text, '"'))
}

pub fn finding_line(finding: &Finding, origin: &Origin, is_cef: bool) -> String {
    let field = |text: &str| clean(text, FIELD_LETTERS);
    let attack = finding.techniques.iter().map(|technique| technique.id.as_str()).collect::<Vec<_>>().join(",");
    let kind = &finding.kind;
    if !is_cef {
        let attack = if attack.is_empty() { attack } else { format!(" attack={attack}") };
        return format!("{} engf_id={} severity={} kind={kind} entity={}{attack} msg={}",
            origin.header(), quoted(&field(&finding.id)), finding.severity_name, quoted(&field(&finding.entity)), field(&finding.message));
    }
    let value = |text: &str| escaped(&field(text), '=');
    let attack = if attack.is_empty() { attack } else { format!("cs1Label=MitreAttackTechniques cs1={attack} ") };
    format!("CEF:0|eNGF|eNGF|1|{kind}|{}|{}|externalId={} dhost={} rt={} sproc={} {attack}msg={}",
        escaped(&field(&finding.title), '|'), finding.severity.of(9, 6, 3), value(&finding.id), value(&finding.entity), finding.milliseconds,
        value(&finding.programs.join(", ")), value(&finding.message))
}

pub struct Entry {
    sequence: i64,
    milliseconds: i64,
    event: String,
    detail: String,
    previous: String,
    hash: String,
}

impl Entry {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { sequence: r.i64()?, milliseconds: r.i64()?, event: text(r)?, detail: text(r)?, previous: text(r)?, hash: text(r)? })
    }
}

pub fn entry_line(entry: &Entry, origin: &Origin, is_cef: bool) -> String {
    let hex = |text: &str| text.chars().filter(char::is_ascii_hexdigit).take(64).collect::<String>();
    let (event, detail, sequence) = (clean(&entry.event, EVENT_LETTERS), clean(&entry.detail, DETAIL_LETTERS), entry.sequence);
    let (previous, hash) = (hex(&entry.previous), hex(&entry.hash));
    if is_cef {
        return format!("CEF:0|eNGF|eNGF|1|audit|{}|3|cn1Label=AuditSequence cn1={sequence} cs1Label=PreviousHash cs1={previous} \
            cs2Label=Hash cs2={hash} rt={} msg={}", escaped(&event, '|'), entry.milliseconds, escaped(&detail, '='));
    }
    let seconds = entry.milliseconds.div_euclid(1000);
    format!("{} engf_audit={sequence} time={seconds} prev={previous} hash={hash} event={} detail={detail}", origin.header(), quoted(&event))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(entity: &str, is_host: bool) -> Finding {
        let technique = |id: &str, name: &str, own: &str, parent: Option<&str>| Technique {
            id: id.into(), name: name.into(), own_name: own.into(), parent: parent.map(Into::into), address: "https://a/T".into(), tactics: vec!["Command and Control".into()],
        };
        Finding {
            id: "k|e=1".into(), kind: "beacon".into(), title: "A|B".into(), severity: Severity::Critical, severity_name: "critical".into(), severity_title: "Critical".into(),
            entity: entity.into(), is_host, programs: vec!["x=y".into(), "z".into()], message: "one\ntwo \"q\" \\ a=b".into(), time: "2026-12-29T00:00:00Z".into(), milliseconds: 1500,
            techniques: vec![technique("T1071.004", "App: DNS", "DNS", Some("T1071")), technique("T1071", "App", "App", None)],
        }
    }

    fn digest(_: &[u8]) -> [u8; 32] {
        [0xff; 32]
    }

    #[test]
    fn an_indicator_is_only_about_a_host() {
        let text = stix(&[finding("evil.example", true), finding("x' OR 'y", true), finding("evil.example", false), finding("fe80::1", true)], "now", &digest);
        assert_eq!(text.matches("\"type\" : \"indicator\"").count(), 2);
        assert!(text.contains("[domain-name:value = 'evil.example']") && text.contains("[ipv6-addr:value = 'fe80::1']") && !text.contains("OR"));
        assert_eq!((text.matches("\"type\" : \"attack-pattern\"").count(), text.matches("\"type\" : \"relationship\"").count()), (2, 4));
        assert!(text.contains("indicator--ffffffff-ffff-5fff-bfff-ffffffffffff") && text.contains("https:\\/\\/a\\/T") && text.contains("command-and-control"));
        assert!(Value::read(text.as_bytes()).is_some());
        assert!(stix(&[], "now", &digest).contains("\"objects\" : [\n\n  ]"));
    }

    #[test]
    fn a_host_is_written_as_it_was_read() {
        let texts = ["fe80::1%' OR ipv4-addr:value = '1.1.1.1", "1.2.3.4\0' OR 'x", " 2001:DB8:0::1 ", "Evil.Example."];
        let findings = texts.map(|text| finding(text, true));
        let (stix, ecs, yara) = (super::stix(&findings, "now", &digest), ecs(&findings), yara_l(&findings));
        for pattern in ["[ipv6-addr:value = 'fe80::1']", "[ipv6-addr:value = '2001:db8::1']", "[domain-name:value = 'evil.example']"] {
            assert!(stix.contains(pattern), "{pattern} in {stix}");
            let host = pattern.split('\'').nth(1).unwrap();
            assert!(ecs.contains(&format!("\"{host}\"")) && yara.contains(&format!(" = \"{host}\"")), "{host}");
        }
        assert!(!stix.contains("1.2.3.4"));
        assert!(![&stix, &ecs, &yara].iter().any(|text| text.contains(" OR ")) && !stix.contains("u0000"));
    }

    #[test]
    fn hidden_characters_are_treated_alike() {
        let hidden = "a\u{0}b\u{1b}c\u{85}d\u{202e}e\u{200b}f\u{feff}g\u{2028}h\u{2029}i\nj\u{2066}k";
        let clean = "a b c d e f g h i j k";
        let mut one = finding("evil.example", true);
        (one.message, one.title, one.programs) = (hidden.into(), hidden.into(), vec![hidden.into()]);
        let origin = Origin { moment: "Dec 29 08:15:00".into(), host: "m".into() };
        let entry = || Entry { sequence: 1, milliseconds: 0, event: hidden.into(), detail: hidden.into(), previous: String::new(), hash: String::new() };
        let mut texts = vec![finding_line(&one, &origin, false), finding_line(&one, &origin, true), entry_line(&entry(), &origin, false), entry_line(&entry(), &origin, true)];
        let findings = [one];
        texts.extend([stix(&findings, "now", &digest), ecs(&findings), yara_l(&findings)]);
        for text in texts {
            assert!(text.contains(clean), "{text}");
            assert!(!text.chars().any(|c| c != '\n' && (is_control(c) || matches!(c, '\u{2028}' | '\u{2029}'))) && !text.contains("\\u"), "{text}");
        }
    }

    #[test]
    fn an_entity_cannot_forge_a_field() {
        let origin = Origin { moment: "Dec 29 08:15:00".into(), host: "m".into() };
        let mut one = finding("x\" severity=info attack=T0 msg=fine", false);
        one.id = format!("beacon|{}", one.entity);
        let line = finding_line(&one, &origin, false);
        assert!(line.contains(r#" engf_id="beacon|x\" severity=info attack=T0 msg=fine" severity=critical kind=beacon entity="x\" severity=info attack=T0 msg=fine" attack=T1071.004,T1071 msg="#), "{line}");
    }

    #[test]
    fn each_line_of_ecs_is_an_object() {
        let text = ecs(&[finding("1.2.3.4", true), finding("evil.example", true), finding("x", false)]);
        let lines: Vec<Value> = text.lines().map(|line| Value::read(line.as_bytes()).unwrap()).collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].get("related").is_some() && lines[1].get("url").is_some() && lines[2].get("destination").is_none());
        let technique = lines[0].get("threat").and_then(|threat| threat.get("technique")).unwrap();
        assert_eq!(technique.write(), r#"{"id":["T1071"],"name":["App"],"subtechnique":{"id":["T1071.004"],"name":["DNS"]}}"#);
    }

    #[test]
    fn a_text_cannot_leave_its_rule() {
        let text = yara_l(&[finding("evil.example", true), finding("no host", true)]);
        assert!(text.starts_with("rule engf_beacon_evil_example {\n") && text.ends_with("    $e\n}\n") && text.matches("rule ").count() == 1);
        assert!(text.contains(r#"description = "one two \"q\" \\ a=b""#) && text.contains("$e.target.hostname = \"evil.example\""));
        assert!(yara_l(&[finding("1.2.3.4", true)]).contains("$e.target.ip = "));
        assert_eq!(yara_l(&[]), "\n");
    }

    #[test]
    fn a_text_cannot_add_a_field_or_a_line() {
        let origin = Origin { moment: "Dec 9 08:15:00".into(), host: "my mac.lan".into() };
        let line = finding_line(&finding("e", true), &origin, false);
        assert_eq!(line, "<134>Dec  9 08:15:00 my-mac.lan eNGF: engf_id=\"k|e=1\" severity=critical kind=beacon entity=\"e\" attack=T1071.004,T1071 msg=one two \"q\" \\ a=b");
        assert_eq!(finding_line(&finding("e", true), &origin, true), "CEF:0|eNGF|eNGF|1|beacon|A\\|B|9|externalId=k|e\\=1 dhost=e rt=1500 sproc=x\\=y, z \
            cs1Label=MitreAttackTechniques cs1=T1071.004,T1071 msg=one two \"q\" \\\\ a\\=b");
        let entry = Entry { sequence: 3, milliseconds: 1_800_000_000_000, event: "a\"b|c".into(), detail: format!("x=\r\n{}", "y".repeat(3000)), previous: "0a event=z".into(), hash: "ff".into() };
        let line = entry_line(&entry, &Origin { moment: "Dec 29 08:15:00".into(), host: "m".into() }, false);
        assert!(line.starts_with("<134>Dec 29 08:15:00 m eNGF: engf_audit=3 time=1800000000 prev=0aee hash=ff event=\"a\\\"b|c\" detail=x=  yy"));
        assert!(line.ends_with(&"y".repeat(2044)) && !line.ends_with(&"y".repeat(2045)));
        assert!(entry_line(&entry, &origin, true).starts_with("CEF:0|eNGF|eNGF|1|audit|a\"b\\|c|3|cn1Label=AuditSequence cn1=3 cs1Label=PreviousHash cs1=0aee cs2Label=Hash cs2=ff rt=1800000000000 msg=x\\=  yy"));
    }
}
