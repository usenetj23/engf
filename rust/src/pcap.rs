
pub mod block;
mod http;
pub mod layers;
pub mod packet;
pub mod sessions;
pub mod signals;
pub mod summary;
pub mod walk;
pub mod write;

use block::Block;
use packet::decode;

pub fn packets(bytes: &[u8], most: i64) -> Block {
    let mut list = Block::default();
    let mut listed = 0u32;
    let walked = walk::walk(bytes, most, |record| {
        let Some(packet) = decode(record.body, record.link) else { return };
        let Some(transport) = packet.transport else { return };
        listed = listed.saturating_add(1);
        list.optional(record.stamp, Block::f64);
        list.text(packet.source.text());
        list.text(packet.target.text());
        list.u8(transport as u8);
        list.u16(packet.source_port);
        list.u16(packet.target_port);
        list.range(record.start, &packet.payload);
        list.optional(packet.icmp, |b, (kind, code)| {
            b.u8(kind);
            b.u8(code);
        });
        list.optional(packet.flags, Block::u8);
        list.range(record.start, &(0..record.body.len()));
        list.u32(record.link);
        list.count(record.number);
    });
    let mut out = Block::default();
    out.count(walked.count);
    out.flag(walked.truncated);
    out.u32(listed);
    out.append(&list);
    out
}
