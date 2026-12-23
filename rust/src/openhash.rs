
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 1 << 20;
const MAXIMUM_FINDINGS: usize = 3;
const MAXIMUM_LETTERS: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    Benign,
    DualUse,
    Suspicious,
    Hostile,
    Unclear,
    NoRecord,
    Busy,
    Unavailable,
}

#[derive(Debug, PartialEq)]
pub struct Answer {
    pub verdict: Verdict,
    pub is_reviewed: bool,
    pub reason: Option<String>,
    pub package: Option<String>,
    pub findings: Vec<String>,
    pub analyzed_at: Option<i64>,
}

impl Answer {
    pub fn read(json: &[u8], sha256: &[u8]) -> Option<Answer> {
        if json.len() > MAXIMUM_BYTES || !is_sha256(sha256) {
            return None;
        }
        let value = Value::read(json)?;
        let record = if let Value::List(records) = &value { records.first()? } else { &value };
        if !record.get("sha256")?.text()?.as_bytes().eq_ignore_ascii_case(sha256) {
            return None;
        }
        let field = |name| record.get(name).and_then(Value::text);
        let none = |verdict| Answer { verdict, is_reviewed: false, reason: None, package: None, findings: Vec::new(), analyzed_at: None };
        match field("status")? {
            "analyzed" => {}
            "unanalyzed" => return Some(none(Verdict::NoRecord)),
            "unavailable" if matches!(field("cause"), Some("saturated" | "mixed")) => return Some(none(Verdict::Busy)),
            "unavailable" => return Some(none(Verdict::Unavailable)),
            _ => return None,
        }
        let ruling = match field("label") {
            Some("good") => Some(Verdict::Benign),
            Some("bad") => Some(Verdict::Hostile),
            Some("dual-use") => Some(Verdict::DualUse),
            _ => None,
        };
        let verdict = ruling.unwrap_or(match field("severity") {
            Some("benign") => Verdict::Benign,
            Some("dual-use") => Verdict::DualUse,
            Some("suspicious") => Verdict::Suspicious,
            Some("hostile") => Verdict::Hostile,
            _ => Verdict::Unclear,
        });
        let findings = record.get("findings").map_or(&[][..], Value::list);
        let described = findings.iter().filter_map(|f| ["desc", "id"].iter().find_map(|name| f.get(name)?.text().and_then(clean)));
        Some(Answer {
            verdict,
            is_reviewed: ruling.is_some(),
            reason: field("reason").and_then(clean),
            package: field("purl").and_then(clean),
            findings: if verdict == Verdict::Benign { Vec::new() } else { described.take(MAXIMUM_FINDINGS).collect() },
            analyzed_at: field("analyzed_at").and_then(seconds),
        })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[self.verdict as u8, u8::from(self.is_reviewed)]);
        for text in [&self.reason, &self.package] {
            w.raw(&[u8::from(text.is_some())]);
            if let Some(text) = text {
                w.bytes(text.as_bytes());
            }
        }
        w.count(self.findings.len());
        self.findings.iter().for_each(|finding| w.bytes(finding.as_bytes()));
        w.raw(&[u8::from(self.analyzed_at.is_some())]);
        w.raw(&self.analyzed_at.unwrap_or(0).to_le_bytes());
        w.bytes
    }
}

pub fn is_sha256(text: &[u8]) -> bool {
    text.len() == 64 && text.iter().all(u8::is_ascii_hexdigit)
}

pub(crate) fn clean(text: &str) -> Option<String> {
    let is_hidden = |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    let plain: String = text.chars().filter(|c| !is_hidden(*c)).map(|c| if c.is_control() { ' ' } else { c }).collect();
    let words: Vec<&str> = plain.split_whitespace().collect();
    let line: String = words.join(" ").chars().take(MAXIMUM_LETTERS).collect();
    (!line.is_empty()).then_some(line)
}

pub(crate) fn seconds(text: &str) -> Option<i64> {
    let (date, time) = text.strip_suffix('Z')?.split_once('T')?;
    let time = time.split('.').next()?;
    let part = |text: &str, length: usize, range: std::ops::RangeInclusive<i64>| {
        let is_number = text.len() == length && text.bytes().all(|b| b.is_ascii_digit());
        is_number.then(|| text.parse().ok()).flatten().filter(|n| range.contains(n))
    };
    let [year, month, day] = <[&str; 3]>::try_from(date.split('-').collect::<Vec<_>>()).ok()?;
    let [hour, minute, second] = <[&str; 3]>::try_from(time.split(':').collect::<Vec<_>>()).ok()?;
    let (year, month) = (part(year, 4, 1970..=9999)?, part(month, 2, 1..=12)?);
    let is_leap = |year: i64| year.rem_euclid(4) == 0 && (year.rem_euclid(100) != 0 || year.rem_euclid(400) == 0);
    let length = |month: i64| match month {
        2 => if is_leap(year) { 29 } else { 28 },
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    let day = part(day, 2, 1..=length(month))?;
    let years: i64 = (1970..year).map(|year| if is_leap(year) { 366 } else { 365 }).sum();
    let days = years.checked_add((1..month).map(length).sum())?.checked_add(day)?.checked_sub(1)?;
    let clock = part(hour, 2, 0..=23)?.checked_mul(3600)?.checked_add(part(minute, 2, 0..=59)?.checked_mul(60)?)?;
    days.checked_mul(86_400)?.checked_add(clock)?.checked_add(part(second, 2, 0..=60)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "4997e59e134f01f8b7fbd7ff94e71fe61ee46d6646f404a3344f758c4a5a31f8";

    fn read(fields: &str) -> Option<Answer> {
        Answer::read(format!(r#"{{"sha256":"{HASH}",{fields}}}"#).as_bytes(), HASH.as_bytes())
    }

    fn verdict(fields: &str) -> Verdict {
        read(fields).unwrap().verdict
    }

    #[test]
    fn reads_a_known_program() {
        let answer = read(
            r#""purl":"pkg:npm/axios@1.22.0","severity":"suspicious","fires_at":3,"cutoff":6000,"likelihood":0.5,"reason":"Posts\n data",
               "findings":[{"id":"a/b","crit":5,"desc":"Pipes fetch to shell"},{"id":"c/d","crit":4},{"crit":1},{"id":"e"},{"id":"f"}],
               "analyzed_at":"2026-12-11T12:55:23Z","schema":4,"new":{"x":[1]},"status":"analyzed""#,
        );
        let expected = Answer {
            verdict: Verdict::Suspicious,
            is_reviewed: false,
            reason: Some("Posts data".into()),
            package: Some("pkg:npm/axios@1.22.0".into()),
            findings: vec!["Pipes fetch to shell".into(), "c/d".into(), "e".into()],
            analyzed_at: Some(1_796_993_723),
        };
        assert_eq!(answer, Some(expected));
    }

    #[test]
    fn only_a_stated_verdict_counts() {
        assert_eq!(verdict(r#""severity":"benign","status":"analyzed""#), Verdict::Benign);
        assert_eq!(verdict(r#""severity":"hostile","status":"analyzed""#), Verdict::Hostile);
        assert_eq!(verdict(r#""severity":"dual-use","status":"analyzed""#), Verdict::DualUse);
        for unclear in [r#""severity":"unknown","#, r#""severity":"brand-new","#, r#""severity":1,"#, ""] {
            assert_eq!(verdict(&format!(r#"{unclear}"status":"analyzed""#)), Verdict::Unclear);
        }
        assert_eq!(verdict(r#""severity":"benign","status":"unanalyzed""#), Verdict::NoRecord);
        assert_eq!(verdict(r#""status":"unavailable","cause":"saturated""#), Verdict::Busy);
        assert_eq!(verdict(r#""status":"unavailable","cause":"no_workers""#), Verdict::Unavailable);
        assert!(read(r#""severity":"benign","status":"later""#).is_none() && read(r#""severity":"benign""#).is_none());
    }

    #[test]
    fn a_persons_ruling_stands_above_the_engine() {
        for (label, expected) in [("good", Verdict::Benign), ("bad", Verdict::Hostile), ("dual-use", Verdict::DualUse)] {
            let answer = read(&format!(r#""severity":"suspicious","label":"{label}","status":"analyzed""#)).unwrap();
            assert_eq!((answer.verdict, answer.is_reviewed), (expected, true));
        }
        let other = read(r#""severity":"suspicious","label":"maybe","status":"analyzed""#).unwrap();
        assert_eq!((other.verdict, other.is_reviewed), (Verdict::Suspicious, false));
    }

    #[test]
    fn findings_of_a_benign_program_are_left_out() {
        assert!(read(r#""severity":"benign","findings":[{"id":"a"}],"status":"analyzed""#).unwrap().findings.is_empty());
    }

    #[test]
    fn an_answer_about_something_else_is_refused() {
        let other = format!(r#"{{"sha256":"{}","severity":"benign","status":"analyzed"}}"#, "0".repeat(64));
        assert!(Answer::read(other.as_bytes(), HASH.as_bytes()).is_none());
        assert!(Answer::read(br#"{"severity":"benign","status":"analyzed"}"#, HASH.as_bytes()).is_none());
        assert!(Answer::read(br#"{"error":{"code":"invalid_sha256"}}"#, HASH.as_bytes()).is_none());
        assert!(Answer::read(b"[]", HASH.as_bytes()).is_none() && Answer::read(b"<html>", HASH.as_bytes()).is_none());
        let listed = format!(r#"[{{"sha256":"{}","severity":"benign","status":"analyzed"}}]"#, HASH.to_uppercase());
        assert_eq!(Answer::read(listed.as_bytes(), HASH.as_bytes()).unwrap().verdict, Verdict::Benign);
        assert!(!is_sha256(b"abc") && !is_sha256(&[b'g'; 64]) && is_sha256(HASH.as_bytes()));
    }

    #[test]
    fn text_is_cut_and_cleaned() {
        assert_eq!(clean("  a\u{202e}b\r\n\u{0}c  "), Some("ab c".into()));
        assert_eq!(clean(" \n\u{200b}"), None);
        assert_eq!(clean(&"ż".repeat(500)).unwrap().chars().count(), MAXIMUM_LETTERS);
    }

    #[test]
    fn reads_times() {
        assert_eq!(seconds("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(seconds("2000-02-29T00:00:00.123Z"), Some(951_782_400));
        assert_eq!(seconds("2026-12-11T12:55:23Z"), Some(1_796_993_723));
        for broken in ["", "2026-12-11", "2026-13-01T00:00:00Z", "2025-02-29T00:00:00Z", "2026-12-11T24:00:00Z", "2026-12-11T12:55:23+01:00", "+026-12-11T12:55:23Z"] {
            assert_eq!(seconds(broken), None, "{broken}");
        }
    }
}
