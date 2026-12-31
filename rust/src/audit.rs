
use crate::ffi::digest::Digest;
use crate::json::Value;
use crate::saved::number::exact;
use crate::wire::Writer;

pub const START: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub sequence: i64,
    pub time: i64,
    pub event: String,
    pub detail: String,
    pub previous: String,
    pub hash: String,
}

impl Entry {
    pub fn after(sequence: i64, previous: &str, time: i64, event: &str, detail: &str) -> Entry {
        let entry = Entry {
            sequence: sequence.saturating_add(1),
            time,
            event: event.to_owned(),
            detail: detail.to_owned(),
            previous: previous.to_owned(),
            hash: String::new(),
        };
        Entry { hash: entry.expected_hash(), ..entry }
    }

    pub fn read(line: &[u8]) -> Option<Entry> {
        let value = Value::read_saved(line)?;
        let whole = |name| exact(value.get(name)?).and_then(|number| i64::try_from(number).ok());
        let text = |name| value.text_at(name).map(str::to_owned);
        Some(Entry {
            sequence: whole("sequence")?,
            time: whole("time")?,
            event: text("event")?,
            detail: text("detail")?,
            previous: text("previous")?,
            hash: text("hash")?,
        })
    }

    pub fn line(&self) -> String {
        self.with_hash(&self.hash)
    }

    fn with_hash(&self, hash: &str) -> String {
        let members = [
            ("detail", Value::from(self.detail.as_str())),
            ("event", Value::from(self.event.as_str())),
            ("hash", Value::from(hash)),
            ("previous", Value::from(self.previous.as_str())),
            ("sequence", Value::Whole(self.sequence)),
            ("time", Value::Whole(self.time)),
        ];
        Value::object(members).write_with_slashes()
    }

    fn expected_hash(&self) -> String {
        let mut digest = Digest::default();
        digest.add(self.with_hash("").as_bytes());
        digest.hex()
    }

    pub fn follows(&self, sequence: i64, previous: &str) -> bool {
        sequence.checked_add(1) == Some(self.sequence) && self.previous == previous && self.hash == self.expected_hash()
    }

    pub fn write(&self, w: &mut Writer) {
        w.whole(self.sequence);
        w.whole(self.time);
        for text in [&self.event, &self.detail, &self.previous, &self.hash] {
            w.text(text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_has_the_bytes_it_always_had() {
        let first = Entry::after(0, START, 1_800_000_000, "finding", "critical spoof|żółw/\"x\"\n\u{2028}\u{7f}");
        assert_eq!(first.line(), RECORDED);
        assert_eq!(Entry::read(RECORDED.as_bytes()), Some(first.clone()));
        assert!(first.follows(0, START));
        let second = Entry::after(first.sequence, &first.hash, 1, "", "");
        assert!(second.follows(1, &first.hash));
        assert_eq!(second.sequence, 2);
    }

    const RECORDED: &str = include_str!("audit_line.txt");

    #[test]
    fn a_changed_line_does_not_follow() {
        let entry = Entry::after(4, START, 7, "a", "b");
        assert!(entry.follows(4, START) && !entry.follows(3, START) && !entry.follows(4, "") && !entry.follows(i64::MAX, START));
        let changes: [fn(&mut Entry); 5] =
            [|e| e.time += 1, |e| e.event.push('x'), |e| e.detail.push('x'), |e| e.sequence += 1, |e| e.hash.push('0')];
        for change in changes {
            let mut other = entry.clone();
            change(&mut other);
            assert!(!other.follows(4, START), "{other:?}");
            assert!(!other.follows(5, START), "{other:?}");
        }
        assert_eq!(Entry::after(i64::MAX, START, 0, "", "").sequence, i64::MAX);
    }

    #[test]
    fn what_is_no_line_is_not_read() {
        let line = Entry::after(0, START, 0, "a", "b").line();
        assert!(Entry::read(line.replace("}", r#","more":[1]}"#).as_bytes()).is_some());
        assert!(Entry::read(line.replace(r#""time":0"#, r#""time":0.0"#).as_bytes()).is_some());
        for (old, new) in [(r#""time":0"#, r#""time":0.5"#), (r#""time":0"#, r#""time":"0""#), (r#""event":"a""#, r#""event":null"#), (r#""event":"a","#, ""),
            (r#""detail":"b""#, r#""detail":"\ud800""#), ("}", ""), ("\"sequence\":1", "\"sequence\":9223372036854775808")] {
            assert!(line.contains(old) && Entry::read(line.replacen(old, new, 1).as_bytes()).is_none(), "{new}");
        }
        for none in ["", "[]", "{}", "null"] {
            assert_eq!(Entry::read(none.as_bytes()), None);
        }
    }
}
