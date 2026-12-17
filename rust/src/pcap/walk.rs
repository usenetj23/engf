
use super::packet::is_interpretable;

const SECTION: u32 = 0x0a0d_0d0a;
pub const EPOCH_1970: f64 = -978_307_200.0;

pub struct Record<'a> {
    pub number: usize,
    pub stamp: Option<f64>,
    pub link: u32,
    pub start: usize,
    pub body: &'a [u8],
    pub original: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Walked {
    pub count: usize,
    pub truncated: bool,
}

#[derive(Clone, Copy)]
struct Order {
    is_big: bool,
}

impl Order {
    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let value = *bytes.get(at..)?.first_chunk()?;
        Some(if self.is_big { u32::from_be_bytes(value) } else { u32::from_le_bytes(value) })
    }

    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let value = *bytes.get(at..)?.first_chunk()?;
        Some(if self.is_big { u16::from_be_bytes(value) } else { u16::from_le_bytes(value) })
    }

    fn size(self, bytes: &[u8], at: usize) -> Option<usize> {
        self.u32(bytes, at).map(|value| value as usize)
    }
}

const BIG: Order = Order { is_big: true };
const LITTLE: Order = Order { is_big: false };

fn is_enough(count: usize, most: i64) -> bool {
    i64::try_from(count).unwrap_or(i64::MAX) >= most
}

pub fn walk<'a>(bytes: &'a [u8], most: i64, visit: impl FnMut(&Record<'a>)) -> Walked {
    let magic = if bytes.len() >= 24 { BIG.u32(bytes, 0) } else { None };
    match magic {
        Some(0xa1b2_c3d4) => classic(bytes, BIG, 1e6, most, visit),
        Some(0xd4c3_b2a1) => classic(bytes, LITTLE, 1e6, most, visit),
        Some(0xa1b2_3c4d) => classic(bytes, BIG, 1e9, most, visit),
        Some(0x4d3c_b2a1) => classic(bytes, LITTLE, 1e9, most, visit),
        Some(SECTION | 0x1a2b_3c4d | 0x4d3c_2b1a) => sections(bytes, most, visit),
        _ => Walked { count: 0, truncated: true },
    }
}

fn classic<'a>(bytes: &'a [u8], order: Order, scale: f64, most: i64, mut visit: impl FnMut(&Record<'a>)) -> Walked {
    let link = order.u32(bytes, 20).unwrap_or(u32::MAX);
    let mut truncated = !is_interpretable(link);
    let (mut offset, mut count) = (24usize, 0usize);
    while let Some(header) = bytes.get(offset..).and_then(|rest| rest.first_chunk::<16>()) {
        let [seconds, fraction, included, original] = [0, 4, 8, 12].map(|at| order.u32(header, at).unwrap_or(0));
        let start = offset.saturating_add(16);
        let Some(body) = bytes.get(start..start.saturating_add(included as usize)) else { break };
        count = count.saturating_add(1);
        let stamp = EPOCH_1970 + (f64::from(seconds) + f64::from(fraction) / scale);
        visit(&Record { number: count, stamp: Some(stamp), link, start, body, original: original as usize });
        offset = start.saturating_add(body.len());
        if is_enough(count, most) {
            truncated = true;
            break;
        }
    }
    Walked { count, truncated: truncated || offset != bytes.len() }
}

struct Link {
    kind: u32,
    scale: f64,
}

fn interface(block: &[u8], order: Order) -> (Link, bool) {
    let mut link = Link { kind: order.u16(block, 8).unwrap_or(0).into(), scale: 1e-6 };
    let options = block.get(..block.len().saturating_sub(4)).unwrap_or(&[]);
    let mut at = 16usize;
    while let Some(code) = order.u16(options, at).filter(|_| at.saturating_add(4) <= options.len()) {
        let length = usize::from(order.u16(options, at.saturating_add(2)).unwrap_or(0));
        let start = at.saturating_add(4);
        let Some(value) = options.get(start..start.saturating_add(length)) else { return (link, false) };
        if let (9, Some(raw)) = (code, value.first()) {
            let exponent = -f64::from(raw & 0x7f);
            link.scale = if raw & 0x80 != 0 { 2f64.powf(exponent) } else { 10f64.powf(exponent) };
        }
        at = start.saturating_add(length.next_multiple_of(4));
    }
    (link, true)
}

fn sections<'a>(bytes: &'a [u8], most: i64, mut visit: impl FnMut(&Record<'a>)) -> Walked {
    let (mut offset, mut count, mut truncated, mut order) = (0usize, 0usize, false, LITTLE);
    let mut is_partial = false;
    let mut links: Vec<Link> = Vec::new();
    while let Some(head) = bytes.get(offset..).and_then(|rest| rest.first_chunk::<12>()) {
        if BIG.u32(head, 0) == Some(SECTION) {
            order = match BIG.u32(head, 8) {
                Some(0x1a2b_3c4d) => BIG,
                Some(0x4d3c_2b1a) => LITTLE,
                _ => break,
            };
            links.clear();
        }
        let total = order.size(head, 4).filter(|total| *total >= 12);
        let Some(block) = total.and_then(|total| bytes.get(offset..offset.saturating_add(total))) else { break };
        match order.u32(head, 0) {
            Some(1) => {
                let (link, is_whole) = interface(block, order);
                links.push(link);
                truncated |= !is_whole;
            }
            Some(kind @ (3 | 6)) => match packet(block, kind == 6, order, &links) {
                Some((link, stamp, at, body, original)) => {
                    count = count.saturating_add(1);
                    is_partial |= !is_interpretable(link);
                    visit(&Record { number: count, stamp, link, start: offset.saturating_add(at), body, original });
                    truncated |= is_enough(count, most);
                }
                None => truncated = true,
            },
            _ => {}
        }
        offset = offset.saturating_add(block.len());
        if truncated {
            break;
        }
    }
    Walked { count, truncated: truncated || is_partial || offset != bytes.len() }
}

type Body<'a> = (u32, Option<f64>, usize, &'a [u8], usize);

fn packet<'a>(block: &'a [u8], is_enhanced: bool, order: Order, links: &[Link]) -> Option<Body<'a>> {
    let at = if is_enhanced { 28 } else { 12 };
    let data = block.get(..block.len().checked_sub(4)?)?.get(at..)?;
    if !is_enhanced {
        let original = order.size(block, 8)?;
        return Some((links.first()?.kind, None, at, data.get(..original.min(data.len()))?, original));
    }
    let link = links.get(order.size(block, 8)?)?;
    let ticks = u64::from(order.u32(block, 12)?) << 32 | u64::from(order.u32(block, 16)?);
    #[allow(clippy::cast_precision_loss)]
    let stamp = EPOCH_1970 + ticks as f64 * link.scale;
    Some((link.kind, Some(stamp), at, data.get(..order.size(block, 20)?)?, order.size(block, 24)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let total = (body.len() as u32 + 12).to_be_bytes();
        [&kind.to_be_bytes()[..], &total, body, &total].concat()
    }

    fn section() -> Vec<u8> {
        block(SECTION, &[0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255])
    }

    fn read(bytes: &[u8], most: i64) -> (Walked, Vec<(Option<f64>, usize, usize)>) {
        let mut seen = vec![];
        let walked = walk(bytes, most, |record| seen.push((record.stamp, record.start, record.body.len())));
        (walked, seen)
    }

    #[test]
    fn interfaces_have_their_own_clock() {
        let link = block(1, &[0, 101, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0x81, 0, 0, 0]);
        let packet = block(6, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, 9, 7, 7, 0, 0]);
        let file = [section(), link, packet].concat();
        let (walked, seen) = read(&file, 10);
        assert_eq!(walked, Walked { count: 1, truncated: false });
        assert_eq!(seen, [(Some(EPOCH_1970 + 1.5), 28 + 28 + 28, 2)]);
        assert!(read(&file, 1).0.truncated);
    }

    #[test]
    fn false_lengths_end_the_walk() {
        let link = block(1, &[0, 101, 0, 0, 0, 0, 0, 0]);
        for bad in [block(6, &[]), block(3, &[]), block(6, &[255; 24]), vec![0, 0, 0, 5, 0, 0, 0, 11, 0, 0, 0, 11], vec![0, 0, 0, 5, 255, 255, 255, 255, 0, 0, 0, 0]] {
            let (walked, seen) = read(&[section(), link.clone(), bad].concat(), 10);
            assert_eq!((walked, seen.len()), (Walked { count: 0, truncated: true }, 0));
        }
        assert_eq!(read(&[0; 64], 10).0, Walked { count: 0, truncated: true });
    }
}
