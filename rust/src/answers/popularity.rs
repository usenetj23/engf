
use crate::foreign::cut;
use crate::json::Value;
use crate::wire::Writer;

const MAXIMUM_SANS: usize = 64_000;
const MAXIMUM_TRANCO: usize = 200_000;

pub fn sans(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_SANS, bytes)?;
    let counts = root.object_at("data")?;
    w.text(counts.text_at("date").unwrap_or(""));
    ["records", "targets", "sources"].iter().for_each(|name| w.whole(counts.int_at(name).unwrap_or(0)));
    let services = root.object_at("services");
    let stated = |transport: &str, name: &str| services?.object_at(transport)?.text_at(name).filter(|text| !text.is_empty() && *text != "---");
    ["service", "name"].iter().for_each(|name| w.optional_text(stated("tcp", name).or_else(|| stated("udp", name))));
    Some(())
}

pub fn tranco(bytes: &[u8], w: &mut Writer) -> Option<()> {
    let root = Value::foreign(MAXIMUM_TRANCO, bytes)?;
    let ranks = root.get("ranks")?.all_objects()?;
    let mut days: Vec<(&str, i64)> = ranks.iter().filter_map(|day| Some((cut(day.text_at("date")?, 10), day.int_at("rank").filter(|rank| *rank > 0)?))).collect();
    days.sort_by(|a, b| b.0.cmp(a.0));
    w.list(&days, |w, (date, rank)| {
        w.text(date);
        w.whole(*rank);
    });
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Reader;

    #[test]
    fn a_port_without_a_service_has_none() {
        let mut w = Writer::default();
        sans(br#"{"data":{"date":"2026-12-01","records":5,"sources":"x"},"services":{"tcp":{"service":"---","name":0},"udp":{"service":"snmp"}}}"#, &mut w).unwrap();
        let mut r = Reader::new(&w.bytes);
        assert_eq!((r.bytes(), r.i64(), r.i64(), r.i64()), (Some(&b"2026-12-01"[..]), Some(5), Some(0), Some(0)));
        assert_eq!((r.optional(Reader::bytes), r.optional(Reader::bytes)), (Some(Some(&b"snmp"[..])), Some(None)));
        assert!(sans(b"{}", &mut w).is_none() && sans(&vec![b' '; 70_000], &mut w).is_none());
    }

    #[test]
    fn ranks_come_newest_first() {
        let mut w = Writer::default();
        tranco(br#"{"ranks":[{"date":"2026-12-01","rank":9},{"date":"2026-12-03T00","rank":7},{"date":"2026-12-04","rank":0},{"rank":1}]}"#, &mut w).unwrap();
        let days = Reader::new(&w.bytes).list(|r| Some((r.bytes()?, r.i64()?)));
        assert_eq!(days, Some(vec![(&b"2026-12-03"[..], 7), (&b"2026-12-01"[..], 9)]));
        assert!(tranco(br#"{"ranks":[1]}"#, &mut w).is_none());
    }
}
