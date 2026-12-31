
use crate::ffi::sqlite::statements::{PLAIN_TABLES, PORT_OF_FILE};
use crate::ffi::sqlite::{Bound, Database};
use crate::wire::Writer;

const LONGEST: usize = 128;

pub fn port(registry: &[u8], path: &[u8]) -> Option<Vec<u8>> {
    let path = std::str::from_utf8(path).ok()?;
    let database = Database::open_foreign(registry).ok()?;
    let mut tables = 0;
    database.each(PLAIN_TABLES, &[], |row| tables = row.whole(0)).ok()?;
    if tables != 2 {
        return None;
    }
    let mut found = None;
    database.each(PORT_OF_FILE, &[Bound::Text(path)], |row| {
        let mut text = |column| row.bytes(column).filter(|text| (1..=LONGEST).contains(&text.len())).map(|text| String::from_utf8_lossy(text).into_owned());
        found = text(0).zip(text(1)).map(|(name, version)| {
            let mut w = Writer::default();
            w.text(&name);
            w.text(&version);
            w.whole(row.only_whole(2));
            w.whole(row.only_whole(3));
            w.bytes
        });
    }).ok()?;
    found
}
