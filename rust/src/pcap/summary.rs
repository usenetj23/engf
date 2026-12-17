
use super::block::Block;
use super::packet::{decode, Address, Label};
use super::walk::walk;
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

const MOST_PACKETS: i64 = 100_000;
const SHORTEST_TEXT: usize = 6;
const LONGEST_TEXT: usize = 120;

type Flow = (Address, Address, u16, u16, Label);

#[derive(Default)]
struct Texts<'a> {
    found: Vec<&'a [u8]>,
    seen: HashSet<&'a [u8]>,
}

impl<'a> Texts<'a> {
    fn read(&mut self, payload: &'a [u8], most: usize) {
        for run in payload.split(|byte| !(0x20..=0x7e).contains(byte)).filter(|run| run.len() >= SHORTEST_TEXT) {
            if self.found.len() >= most {
                return;
            }
            let text = run.get(..LONGEST_TEXT).unwrap_or(run);
            if self.seen.insert(text) {
                self.found.push(text);
            }
        }
    }
}

pub fn summarize(bytes: &[u8], most_texts: usize, most_flows: usize) -> Block {
    let mut cut = 0usize;
    let mut span: Option<(f64, f64)> = None;
    let mut flows: HashMap<Flow, (u64, u64)> = HashMap::new();
    let mut texts = Texts::default();
    let walked = walk(bytes, MOST_PACKETS, |record| {
        if record.body.len() < record.original {
            cut = cut.saturating_add(1);
        }
        if let Some(stamp) = record.stamp {
            span = Some(span.map_or((stamp, stamp), |(first, last)| (first.min(stamp), last.max(stamp))));
        }
        let Some(packet) = decode(record.body, record.link) else { return };
        let flow = (packet.source, packet.target, packet.source_port, packet.target_port, packet.label);
        let (packets, bytes) = flows.entry(flow).or_default();
        *packets = packets.saturating_add(1);
        *bytes = bytes.saturating_add(record.body.len().max(record.original) as u64);
        texts.read(record.body.get(packet.payload).unwrap_or(&[]), most_texts);
    });

    let mut flows: Vec<_> = flows
        .into_iter()
        .map(|((source, target, from, to, label), (packets, bytes))| {
            (Reverse(packets), Reverse(bytes), source.text(), target.text(), from, to, label.text())
        })
        .collect();
    flows.sort_unstable();
    flows.truncate(most_flows);

    let mut out = Block::default();
    out.count(walked.count);
    out.count(cut);
    out.optional(span, |b, (first, last)| {
        b.f64(first);
        b.f64(last);
    });
    out.flag(walked.truncated);
    out.list(&flows, |b, (packets, bytes, source, target, from, to, label)| {
        b.text(source);
        b.text(target);
        b.u16(*from);
        b.u16(*to);
        b.text(label);
        b.u64(packets.0);
        b.u64(bytes.0);
    });
    out.list(&texts.found, |b, text| b.text(text));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texts_are_cut_and_kept_once() {
        let long = [b'a'; 200];
        let payload = [&b"short\0longer\0longer\x7f"[..], &long, b"\n123456"].concat();
        let mut texts = Texts::default();
        texts.read(&payload, 60);
        assert_eq!(texts.found, [&b"longer"[..], &long[..120], b"123456"]);
        let mut few = Texts::default();
        few.read(&payload, 1);
        assert_eq!(few.found.len(), 1);
        few.read(&payload, 0);
        assert_eq!(few.found.len(), 1);
    }
}
