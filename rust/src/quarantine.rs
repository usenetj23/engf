
use crate::openhash::clean;
use crate::wire::Writer;

const MAXIMUM_BYTES: usize = 1024;
const MAXIMUM_AGENT_LETTERS: usize = 64;
const MAXIMUM_HEX_DIGITS: usize = 16;
const MAXIMUM_SECONDS: i64 = 100_000_000_000;

#[derive(Debug, PartialEq, Eq)]
pub struct Quarantine {
    pub agent: Option<String>,
    pub seconds: Option<i64>,
}

impl Quarantine {
    pub fn read(value: &[u8]) -> Option<Quarantine> {
        if value.len() > MAXIMUM_BYTES {
            return None;
        }
        let text = std::str::from_utf8(value).ok()?.trim_end_matches(['\0', '\n']);
        let mut fields = text.split(';');
        hex(fields.next()?)?;
        let seconds = match fields.next() {
            Some(time) => Some(hex(time)?).filter(|seconds| *seconds > 0 && *seconds < MAXIMUM_SECONDS),
            None => None,
        };
        let agent = fields.next().and_then(clean).map(|name| name.chars().take(MAXIMUM_AGENT_LETTERS).collect());
        Some(Quarantine { agent, seconds })
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[u8::from(self.agent.is_some())]);
        if let Some(agent) = &self.agent {
            w.bytes(agent.as_bytes());
        }
        w.raw(&[u8::from(self.seconds.is_some())]);
        w.raw(&self.seconds.unwrap_or(0).to_le_bytes());
        w.bytes
    }
}

fn hex(field: &str) -> Option<i64> {
    if field.is_empty() || field.len() > MAXIMUM_HEX_DIGITS || !field.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(field, 16).ok().and_then(|value| i64::try_from(value).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_agent_and_time() {
        let found = Quarantine::read(b"0083;6762f1a0;Safari;0D3C7A4E-1C9B-4F4A-9E2B-1D0F3C2A9B11").unwrap();
        assert_eq!(found, Quarantine { agent: Some("Safari".into()), seconds: Some(0x6762_f1a0) });
    }

    #[test]
    fn missing_fields_are_none() {
        assert_eq!(Quarantine::read(b"0081;0;;").unwrap(), Quarantine { agent: None, seconds: None });
        assert_eq!(Quarantine::read(b"0081").unwrap(), Quarantine { agent: None, seconds: None });
        assert_eq!(Quarantine::read(b"0082;6762f1a0").unwrap().seconds, Some(0x6762_f1a0));
        assert_eq!(Quarantine::read(b"0082;7fffffffffffffff;Safari").unwrap().seconds, None);
    }

    #[test]
    fn refuses_what_is_not_an_attribute() {
        assert!(Quarantine::read(b"").is_none());
        assert!(Quarantine::read(b"zz;6762f1a0;Safari").is_none());
        assert!(Quarantine::read(b"0083;not-hex;Safari").is_none());
        assert!(Quarantine::read(b"0083;ffffffffffffffffff;Safari").is_none());
        assert!(Quarantine::read(&[0xff, 0xfe]).is_none());
        assert!(Quarantine::read(&[b'0'; 2000]).is_none());
    }

    #[test]
    fn cleans_and_cuts_the_agent() {
        let found = Quarantine::read("0083;1;Saf\u{202e}ari\n\tX;id".as_bytes()).unwrap();
        assert_eq!(found.agent.as_deref(), Some("Safari X"));
        let long = format!("0083;1;{};id", "a".repeat(300));
        assert_eq!(Quarantine::read(long.as_bytes()).unwrap().agent.unwrap().len(), MAXIMUM_AGENT_LETTERS);
    }

    #[test]
    fn writes_what_swift_reads() {
        let bytes = Quarantine { agent: Some("Safari".into()), seconds: Some(7) }.write();
        assert_eq!(bytes, [&[1u8][..], &6u32.to_le_bytes(), b"Safari", &[1], &7i64.to_le_bytes()].concat());
        assert_eq!(Quarantine { agent: None, seconds: None }.write(), [&[0u8, 0][..], &0i64.to_le_bytes()].concat());
    }
}
