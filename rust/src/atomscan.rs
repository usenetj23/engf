
use crate::json::Value;
use crate::openhash::{clean, is_sha256, seconds};
use crate::wire::Writer;

pub const MAXIMUM_BYTES: usize = 4 << 20;
const MAXIMUM_LINES: usize = 4096;
const MAXIMUM_FINDINGS: usize = 3;

const EXIT_BENIGN: i32 = 0;
const EXIT_HOSTILE: i32 = 1;
const EXIT_SUSPICIOUS: i32 = 2;
const EXIT_FAILED: i32 = 3;
const EXIT_RULES_MISSING: i32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Benign,
    DualUse,
    Suspicious,
    Hostile,
    Unclear,
    RulesMissing,
    Failed,
}

#[derive(Debug, PartialEq)]
pub struct Scan {
    pub verdict: Verdict,
    pub is_reviewed: bool,
    pub reason: Option<String>,
    pub findings: Vec<String>,
    pub rules_at: Option<i64>,
}

impl Scan {
    pub fn read(output: &[u8], exit_code: i32, sha256: &[u8]) -> Option<Scan> {
        if output.len() > MAXIMUM_BYTES || !is_sha256(sha256) {
            return None;
        }
        let records: Vec<Value> = output
            .split(|b| *b == b'\n')
            .take(MAXIMUM_LINES)
            .filter_map(|line| Value::read(line).filter(|v| v.get("decision").is_some()))
            .collect();
        let is_ours = |record: &&Value| record.get("sha256").and_then(Value::text).is_some_and(|h| h.as_bytes().eq_ignore_ascii_case(sha256));
        let Some(record) = records.iter().find(is_ours) else {
            return match exit_code {
                EXIT_RULES_MISSING => Some(Scan::bare(Verdict::RulesMissing, None)),
                EXIT_FAILED => Some(Scan::bare(Verdict::Failed, None)),
                _ => None,
            };
        };
        let rules_at = record.get("traits_at").and_then(Value::text).and_then(seconds);
        let field = |name| record.get(name).and_then(Value::text);
        let stated = match field("decision")? {
            "allow" | "block" => Scan::stated(record),
            "unavailable" => (Verdict::Failed, false),
            _ => (Verdict::Unclear, false),
        };
        let (verdict, is_reviewed) = weigh(stated, exit_code);
        if matches!(verdict, Verdict::RulesMissing | Verdict::Failed) {
            return Some(Scan::bare(verdict, rules_at));
        }
        let findings = record.get("findings").map_or(&[][..], Value::list);
        let described = findings.iter().filter_map(|f| ["desc", "id"].iter().find_map(|name| f.get(name)?.text().and_then(clean)));
        Some(Scan {
            verdict,
            is_reviewed,
            reason: field("reason").and_then(clean),
            findings: if verdict == Verdict::Benign { Vec::new() } else { described.take(MAXIMUM_FINDINGS).collect() },
            rules_at,
        })
    }

    fn bare(verdict: Verdict, rules_at: Option<i64>) -> Scan {
        Scan { verdict, is_reviewed: false, reason: None, findings: Vec::new(), rules_at }
    }

    fn stated(record: &Value) -> (Verdict, bool) {
        let ruling = match record.get("label").and_then(Value::text) {
            Some("good") => Some(Verdict::Benign),
            Some("bad") => Some(Verdict::Hostile),
            Some("dual-use") => Some(Verdict::DualUse),
            _ => None,
        };
        let severity = match record.get("severity").and_then(Value::text) {
            Some("benign") => Verdict::Benign,
            Some("dual-use") => Verdict::DualUse,
            Some("suspicious") => Verdict::Suspicious,
            Some("hostile") => Verdict::Hostile,
            _ => Verdict::Unclear,
        };
        (ruling.unwrap_or(severity), ruling.is_some())
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[self.verdict as u8, u8::from(self.is_reviewed), u8::from(self.reason.is_some())]);
        if let Some(reason) = &self.reason {
            w.bytes(reason.as_bytes());
        }
        w.count(self.findings.len());
        self.findings.iter().for_each(|finding| w.bytes(finding.as_bytes()));
        w.raw(&[u8::from(self.rules_at.is_some())]);
        w.raw(&self.rules_at.unwrap_or(0).to_le_bytes());
        w.bytes
    }
}

fn weigh((verdict, is_reviewed): (Verdict, bool), exit_code: i32) -> (Verdict, bool) {
    if verdict == Verdict::Hostile {
        return (verdict, is_reviewed);
    }
    let agrees = match exit_code {
        EXIT_RULES_MISSING => return (Verdict::RulesMissing, false),
        EXIT_FAILED => return (Verdict::Failed, false),
        EXIT_BENIGN => verdict == Verdict::Benign,
        EXIT_SUSPICIOUS => matches!(verdict, Verdict::Suspicious | Verdict::DualUse),
        EXIT_HOSTILE => false,
        _ => return (Verdict::Failed, false),
    };
    match (agrees, verdict, exit_code) {
        (true, _, _) | (false, Verdict::Failed, _) => (verdict, is_reviewed),
        (false, _, EXIT_HOSTILE) => (Verdict::Hostile, false),
        (false, _, EXIT_SUSPICIOUS) => (Verdict::Suspicious, false),
        _ => (Verdict::Unclear, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "4997e59e134f01f8b7fbd7ff94e71fe61ee46d6646f404a3344f758c4a5a31f8";

    fn line(fields: &str) -> String {
        format!(r#"{{"path":"/Applications/X.app/Contents/MacOS/X","sha256":"{HASH}",{fields}}}"#).replace('\n', " ")
    }

    fn read(fields: &str, exit_code: i32) -> Option<Scan> {
        Scan::read(line(fields).as_bytes(), exit_code, HASH.as_bytes())
    }

    fn verdict(fields: &str, exit_code: i32) -> Verdict {
        read(fields, exit_code).unwrap().verdict
    }

    #[test]
    fn reads_a_scanned_program() {
        let scan = read(
            r#""decision":"block","purl":null,"severity":"hostile","fires_at":12,"cutoff":6000,"likelihood":0.99,"reason":"Opens a\nreverse shell",
               "findings":[{"id":"objectives/c2/backdoor::a","crit":5,"file":"x"},{"id":"b","desc":"Hides itself"},{"crit":1},{"id":"c"},{"id":"d"}],
               "engine_version":"3.0.0","traits_version":"e9489","traits_at":"2026-12-11T12:55:23Z","schema":5,"new":[{"x":1}]"#,
            EXIT_HOSTILE,
        );
        let expected = Scan {
            verdict: Verdict::Hostile,
            is_reviewed: false,
            reason: Some("Opens a reverse shell".into()),
            findings: vec!["objectives/c2/backdoor::a".into(), "Hides itself".into(), "c".into()],
            rules_at: Some(1_796_993_723),
        };
        assert_eq!(scan, Some(expected));
    }

    #[test]
    fn exit_code_four_is_never_clean() {
        let scan = read(r#""decision":"allow","severity":"benign","reason":"known good","traits_at":"2026-12-11T12:55:23Z""#, EXIT_RULES_MISSING).unwrap();
        assert_eq!(scan, Scan::bare(Verdict::RulesMissing, Some(1_796_993_723)));
        assert_eq!(verdict(r#""decision":"block","severity":"suspicious""#, EXIT_RULES_MISSING), Verdict::RulesMissing);
        assert_eq!(verdict(r#""decision":"block","severity":"hostile""#, EXIT_RULES_MISSING), Verdict::Hostile);
        assert_eq!(Scan::read(b"", EXIT_RULES_MISSING, HASH.as_bytes()).unwrap().verdict, Verdict::RulesMissing);
    }

    #[test]
    fn a_clean_verdict_needs_the_exit_code_to_agree() {
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, EXIT_BENIGN), Verdict::Benign);
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, EXIT_SUSPICIOUS), Verdict::Suspicious);
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, EXIT_HOSTILE), Verdict::Hostile);
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, 9), Verdict::Failed);
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, -2), Verdict::Failed);
        assert_eq!(verdict(r#""decision":"block","severity":"suspicious""#, EXIT_BENIGN), Verdict::Unclear);
        assert_eq!(verdict(r#""decision":"allow","severity":"dual-use""#, EXIT_SUSPICIOUS), Verdict::DualUse);
        assert_eq!(verdict(r#""decision":"allow","severity":"brand-new""#, EXIT_BENIGN), Verdict::Unclear);
        assert_eq!(verdict(r#""decision":"unanalyzed","severity":"benign""#, EXIT_BENIGN), Verdict::Unclear);
        assert_eq!(verdict(r#""decision":"unavailable","reason":"broken""#, EXIT_FAILED), Verdict::Failed);
        assert_eq!(verdict(r#""decision":"allow","severity":"benign""#, EXIT_FAILED), Verdict::Failed);
    }

    #[test]
    fn a_persons_ruling_stands_above_the_engine() {
        let scan = read(r#""decision":"allow","severity":"suspicious","label":"dual-use""#, EXIT_SUSPICIOUS).unwrap();
        assert_eq!((scan.verdict, scan.is_reviewed), (Verdict::DualUse, true));
        let scan = read(r#""decision":"allow","severity":"suspicious","label":"good","findings":[{"id":"a"}]"#, EXIT_BENIGN).unwrap();
        assert_eq!((scan.verdict, scan.is_reviewed, scan.findings.len()), (Verdict::Benign, true, 0));
    }

    #[test]
    fn only_the_line_about_the_file_counts() {
        let other = format!(r#"{{"sha256":"{}","decision":"block","severity":"hostile"}}"#, "0".repeat(64));
        let output = format!("warning: not json\n{other}\n{}\n\n", line(r#""decision":"allow","severity":"benign""#));
        assert_eq!(Scan::read(output.as_bytes(), EXIT_BENIGN, HASH.as_bytes()).unwrap().verdict, Verdict::Benign);
        assert!(Scan::read(other.as_bytes(), EXIT_BENIGN, HASH.as_bytes()).is_none());
        assert!(Scan::read(b"<html>", EXIT_BENIGN, HASH.as_bytes()).is_none());
        assert!(Scan::read(line(r#""decision":"allow""#).as_bytes(), EXIT_BENIGN, b"abc").is_none());
        assert!(read(r#""severity":"benign""#, EXIT_BENIGN).is_none());
        assert_eq!(Scan::read(b"", EXIT_FAILED, HASH.as_bytes()).unwrap().verdict, Verdict::Failed);
    }

    #[test]
    fn output_over_the_cap_is_refused() {
        let mut output = line(r#""decision":"allow","severity":"benign""#).into_bytes();
        output.resize(MAXIMUM_BYTES + 1, b' ');
        assert!(Scan::read(&output, EXIT_BENIGN, HASH.as_bytes()).is_none());
    }

    #[test]
    fn writes_what_swift_reads() {
        let scan = Scan { verdict: Verdict::Suspicious, is_reviewed: true, reason: Some("r".into()), findings: vec!["f".into()], rules_at: Some(7) };
        let bytes = scan.write();
        assert_eq!(bytes.first().copied(), Some(Verdict::Suspicious as u8));
        assert_eq!(bytes.get(1..3), Some(&[1, 1][..]));
    }
}
