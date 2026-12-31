
use crate::address::{Ip, BROADCAST, LOOPBACK, MULTICAST};
use crate::wire::Reader;
use std::collections::HashMap;

pub const INCOMING: u8 = 1;
pub const TCP: u8 = 2;
pub const LOCAL: u8 = 4;
pub const OWN_SUBNET: u8 = 8;
pub const DENIED: u8 = 16;
pub const WATCHED: u8 = 32;

#[derive(Clone, Debug)]
pub struct Row<'a> {
    pub key: u64,
    pub program: u32,
    pub flags: u8,
    pub address: &'a str,
    pub service: u16,
    pub port: u16,
    pub count: i64,
    pub sent: u64,
    pub first: f64,
    pub last: f64,
}

impl<'a> Row<'a> {
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            key: r.u64()?,
            program: r.u32()?,
            flags: r.u8()?,
            address: std::str::from_utf8(r.bytes()?).ok()?,
            service: r.u16()?,
            port: r.u16()?,
            count: r.i64()?,
            sent: r.u64()?,
            first: r.f64()?,
            last: r.f64()?,
        })
    }

    pub fn is(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

#[derive(Clone, Default)]
pub struct Cursors(HashMap<u64, (i64, u64)>);

impl Cursors {
    pub fn forget(&mut self, keys: &[u64]) {
        for key in keys {
            self.0.remove(key);
        }
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    pub fn skip(&mut self, key: u64, count: i64) {
        if let Some((counted, _)) = self.0.get_mut(&key) {
            *counted = counted.saturating_add(count);
        }
    }

    pub fn is_unmoved(&self, row: &Row) -> bool {
        self.0.get(&row.key) == Some(&(row.count, row.sent))
    }

    pub fn gained(&mut self, row: &Row, window: f64) -> Option<(u64, u64)> {
        let (count, sent) = match self.0.insert(row.key, (row.count, row.sent)) {
            Some((count, sent)) if row.count >= count => (row.count.saturating_sub(count), row.sent.checked_sub(sent)?),
            Some(_) => return None,
            None if row.last - row.first <= window && !crate::due::is_ahead(row.first, row.last) => (row.count.max(1), row.sent),
            None => (1, 0),
        };
        (count > 0 || sent > 0).then_some((u64::try_from(count).unwrap_or(0), sent))
    }
}

pub struct Opened<'a> {
    pub address: &'a str,
    pub ip: Ip,
    pub port: u16,
    pub count: u64,
    pub at: f64,
}

pub fn opened<'a>(row: &Row<'a>, cursors: &mut Cursors, window: f64) -> Option<Opened<'a>> {
    if row.is(INCOMING) || cursors.is_unmoved(row) {
        return None;
    }
    let (count, _) = cursors.gained(row, window)?;
    let ip = Ip::read(row.address).filter(|ip| ip.kind() & (LOOPBACK | MULTICAST | BROADCAST) == 0 && ip.bytes().iter().any(|b| *b != 0))?;
    (count > 0).then_some(Opened { address: row.address, ip, port: row.service, count, at: row.last })
}

pub fn read(block: &[u8]) -> Option<(Vec<&[u8]>, Vec<Row<'_>>)> {
    let r = &mut Reader::new(block);
    Some((r.list(Reader::bytes)?, r.list(Row::read)?))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn row(key: u64, address: &str, count: i64, sent: u64, at: f64) -> Row<'_> {
        Row { key, program: 0, flags: TCP, address, service: 443, port: 443, count, sent, first: at, last: at }
    }

    #[test]
    fn a_connection_counts_by_what_it_did() {
        let mut cursors = Cursors::default();
        let mut see = |count, sent, first, last| cursors.gained(&Row { first, last, ..row(1, "192.0.2.1", count, sent, 0.0) }, 60.0);
        assert_eq!(see(4, 100, 0.0, 60.0), Some((4, 100)));
        assert_eq!(see(4, 100, 0.0, 60.0), None);
        assert_eq!(see(9, 250, 0.0, 70.0), Some((5, 150)));
        assert_eq!(see(9, 260, 0.0, 70.0), Some((0, 10)));
        assert_eq!((see(3, 270, 0.0, 70.0), see(4, 10, 0.0, 70.0), see(5, 11, 0.0, 70.0)), (None, None, Some((1, 1))));
        let mut cursors = Cursors::default();
        assert!(!cursors.is_unmoved(&row(1, "", 0, 0, 0.0)));
        assert_eq!(cursors.gained(&Row { last: 60.1, ..row(1, "", 800, 9, 0.0) }, 60.0), Some((1, 0)), "older than the window");
        assert_eq!(cursors.gained(&Row { first: 90_000.0, ..row(4, "", 201, 9, 0.0) }, 60.0), Some((1, 0)), "began before the clock was set back");
        assert!(cursors.is_unmoved(&row(1, "", 800, 9, 5.0)) && !cursors.is_unmoved(&row(1, "", 800, 8, 5.0)));
        assert_eq!(cursors.gained(&row(2, "", 0, 0, 0.0), 60.0), Some((1, 0)));
        assert_eq!(cursors.gained(&row(3, "", i64::MIN, 0, f64::NAN), 60.0), Some((1, 0)));
        assert_eq!(cursors.gained(&row(3, "", i64::MAX, u64::MAX, 0.0), 60.0), Some((i64::MAX as u64, u64::MAX)));
        cursors.skip(1, 5);
        cursors.skip(77, 5);
        assert!(cursors.is_unmoved(&row(1, "", 805, 9, 5.0)) && !cursors.is_unmoved(&row(77, "", 5, 0, 0.0)));
        cursors.skip(1, -5);
        cursors.forget(&[2, 9]);
        assert!(cursors.is_unmoved(&row(1, "", 800, 9, 5.0)) && !cursors.is_unmoved(&row(2, "", 0, 0, 0.0)));
        cursors.clear();
        assert!(!cursors.is_unmoved(&row(1, "", 800, 9, 5.0)));
    }

    #[test]
    fn hosts_that_opened_connections() {
        let is_counted = |address, flags, count| {
            let mut cursors = Cursors::default();
            opened(&Row { flags, ..row(1, address, count, 5, 0.0) }, &mut cursors, 60.0).is_some()
        };
        assert!(is_counted("192.168.1.5", 0, 1) && is_counted("2001:db8::1", DENIED | LOCAL, 1));
        assert!(!is_counted("192.168.1.5", INCOMING, 1));
        for address in ["", "nonsense", "127.0.0.1", "::1", "224.0.0.251", "ff02::1", "255.255.255.255", "0.0.0.0", "::"] {
            assert!(!is_counted(address, 0, 1), "{address}");
        }
        let mut cursors = Cursors::default();
        assert!(opened(&row(1, "192.0.2.1", 2, 5, 0.0), &mut cursors, 60.0).is_some_and(|opened| opened.count == 2 && opened.port == 443));
        assert!(opened(&row(1, "192.0.2.1", 2, 9, 0.0), &mut cursors, 60.0).is_none(), "only bytes");
        assert!(opened(&Row { last: 7.0, ..row(1, "192.0.2.1", 3, 9, 0.0) }, &mut cursors, 60.0).is_some_and(|opened| opened.count == 1 && opened.at == 7.0));
    }

    #[test]
    fn a_broken_block_gives_nothing() {
        assert!(read(&[0; 8]).is_some_and(|(programs, rows)| programs.is_empty() && rows.is_empty()));
        for block in [&[][..], &[0; 7], &[255; 60], &[0, 0, 0, 0, 1, 0, 0, 0, 1]] {
            assert!(read(block).is_none());
        }
    }
}
