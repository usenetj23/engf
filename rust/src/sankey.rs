
use std::collections::BTreeMap;

pub const REST: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Flow {
    pub bytes: u64,
    pub keys: [u32; 3],
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Node {
    pub bytes: u64,
    pub top: f64,
    pub height: f64,
    pub column: u32,
    pub key: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Link {
    pub bytes: u64,
    pub start: [f64; 2],
    pub end: [f64; 2],
    pub from: u32,
    pub to: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Frame {
    pub limits: [u32; 3],
    pub reserved: u32,
    pub height: f64,
    pub gap: f64,
    pub least: f64,
}

type Sums = BTreeMap<u32, u64>;

fn add<K: Ord>(sums: &mut BTreeMap<K, u64>, key: K, bytes: u64) {
    let sum = sums.entry(key).or_default();
    *sum = sum.saturating_add(bytes);
}

fn kept(flows: &[Flow], column: usize, limit: u32) -> Vec<u32> {
    let mut sums = Sums::new();
    for flow in flows {
        if let Some(key) = flow.keys.get(column).filter(|key| **key != REST) {
            add(&mut sums, *key, flow.bytes);
        }
    }
    let mut keys: Vec<(u32, u64)> = sums.into_iter().filter(|(_, bytes)| *bytes > 0).collect();
    keys.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let limit = limit as usize;
    if keys.len() > limit.saturating_add(1) {
        keys.truncate(limit);
    }
    keys.into_iter().map(|(key, _)| key).collect()
}

fn column(index: u32, order: &[u32], sums: &Sums, frame: &Frame) -> Vec<Node> {
    let shown: Vec<(u32, u64)> =
        order.iter().copied().chain([REST]).filter_map(|key| sums.get(&key).map(|bytes| (key, *bytes))).filter(|(_, bytes)| *bytes > 0).collect();
    let count = shown.len() as f64;
    let total = shown.iter().fold(0.0, |sum, (_, bytes)| sum + *bytes as f64);
    let room = (frame.height - frame.gap * (count - 1.0) - frame.least * count).max(0.0);
    let mut top = 0.0;
    shown
        .into_iter()
        .map(|(key, bytes)| {
            let height = frame.least + room * bytes as f64 / total;
            let node = Node { bytes, top, height, column: index, key };
            top += height + frame.gap;
            node
        })
        .collect()
}

pub fn diagram(flows: &[Flow], frame: &Frame) -> (Vec<Node>, Vec<Link>) {
    let length = |value: f64| if value.is_finite() { value.max(0.0) } else { 0.0 };
    let frame = &Frame { height: length(frame.height), gap: length(frame.gap), least: length(frame.least), ..*frame };
    let [first, second, third] = frame.limits;
    let orders = [kept(flows, 0, first), kept(flows, 1, second), kept(flows, 2, third)];
    let mut sums = [Sums::new(), Sums::new(), Sums::new()];
    let mut pairs: [BTreeMap<(u32, u32), u64>; 2] = Default::default();
    for flow in flows.iter().filter(|flow| flow.bytes > 0) {
        let mut keys = flow.keys;
        for ((key, order), sum) in keys.iter_mut().zip(&orders).zip(&mut sums) {
            if !order.contains(key) {
                *key = REST;
            }
            add(sum, *key, flow.bytes);
        }
        let [a, b, c] = keys;
        let [left, right] = &mut pairs;
        add(left, (a, b), flow.bytes);
        add(right, (b, c), flow.bytes);
    }
    let columns: Vec<Vec<Node>> = (0_u32..).zip(orders.iter().zip(&sums)).map(|(i, (order, sum))| column(i, order, sum, frame)).collect();
    let mut links = Vec::new();
    let mut start = 0_usize;
    for (sides, pairs) in columns.windows(2).zip(&pairs) {
        let [from, to] = sides else { continue };
        ribbons(from, to, start, pairs, &mut links);
        start = start.saturating_add(from.len());
    }
    (columns.into_iter().flatten().collect(), links)
}

fn ribbons(from: &[Node], to: &[Node], first: usize, pairs: &BTreeMap<(u32, u32), u64>, links: &mut Vec<Link>) {
    let mut filled: Vec<f64> = to.iter().map(|node| node.top).collect();
    for (i, left) in from.iter().enumerate() {
        let mut top = left.top;
        for ((k, right), filled) in to.iter().enumerate().zip(&mut filled) {
            let Some(bytes) = pairs.get(&(left.key, right.key)).copied().filter(|bytes| *bytes > 0) else { continue };
            let start = top + left.height * bytes as f64 / left.bytes as f64;
            let end = *filled + right.height * bytes as f64 / right.bytes as f64;
            links.push(Link {
                bytes,
                start: [top, start],
                end: [*filled, end],
                from: first.saturating_add(i) as u32,
                to: first.saturating_add(from.len()).saturating_add(k) as u32,
            });
            top = start;
            *filled = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: Frame = Frame { limits: [2, 2, 2], reserved: 0, height: 100.0, gap: 5.0, least: 2.0 };

    fn flow(a: u32, b: u32, c: u32, bytes: u64) -> Flow {
        Flow { bytes, keys: [a, b, c], reserved: 0 }
    }

    #[test]
    fn every_column_has_all_bytes_and_the_whole_height() {
        let flows: Vec<Flow> = (0..40).map(|i| flow(i % 5, i % 3, i, u64::from(i) * 10)).collect();
        let total: u64 = flows.iter().map(|f| f.bytes).sum();
        let (nodes, links) = diagram(&flows, &FRAME);
        for column in 0..3 {
            let own: Vec<&Node> = nodes.iter().filter(|n| n.column == column).collect();
            assert_eq!(own.iter().map(|n| n.bytes).sum::<u64>(), total);
            let last = own.last().unwrap();
            assert!((last.top + last.height - 100.0).abs() < 1e-6);
        }
        assert_eq!(links.iter().filter(|l| nodes[l.from as usize].column == 0).map(|l| l.bytes).sum::<u64>(), total);
    }

    #[test]
    fn ribbons_fill_their_nodes() {
        let flows: Vec<Flow> = (0..40).map(|i| flow(i % 5, i % 3, i, u64::from(i) * 10)).collect();
        let (nodes, links) = diagram(&flows, &FRAME);
        for (i, node) in nodes.iter().enumerate() {
            let out: f64 = links.iter().filter(|l| l.from as usize == i).map(|l| l.start[1] - l.start[0]).sum();
            let inward: f64 = links.iter().filter(|l| l.to as usize == i).map(|l| l.end[1] - l.end[0]).sum();
            assert!(node.column == 2 || (out - node.height).abs() < 1e-6);
            assert!(node.column == 0 || (inward - node.height).abs() < 1e-6);
        }
    }

    #[test]
    fn the_rest_is_last_and_one_alone_keeps_its_name() {
        let (nodes, _) = diagram(&[flow(1, 1, 1, 50), flow(2, 1, 1, 9), flow(3, 1, 1, 8), flow(4, 1, 1, 7)], &FRAME);
        assert_eq!(nodes.iter().filter(|n| n.column == 0).map(|n| n.key).collect::<Vec<_>>(), [1, 2, REST]);
        let (nodes, _) = diagram(&[flow(1, 1, 1, 50), flow(2, 1, 1, 9), flow(3, 1, 1, 8)], &FRAME);
        assert_eq!(nodes.iter().filter(|n| n.column == 0).map(|n| n.key).collect::<Vec<_>>(), [1, 2, 3]);
    }

    #[test]
    fn takes_anything() {
        assert_eq!(diagram(&[], &FRAME), (vec![], vec![]));
        assert_eq!(diagram(&[flow(1, 1, 1, 0)], &FRAME), (vec![], vec![]));
        let (nodes, links) = diagram(&[flow(1, REST, 1, u64::MAX), flow(1, REST, 2, u64::MAX)], &Frame { height: 0.0, ..FRAME });
        assert!(nodes.iter().all(|n| n.height.is_finite()) && links.iter().all(|l| l.end[1].is_finite()));
    }

    #[test]
    fn lengths_that_are_no_number_give_places_that_are() {
        let flows = [flow(1, 1, 1, 10), flow(2, 1, 2, 5)];
        for frame in [Frame { height: f64::NAN, ..FRAME }, Frame { gap: f64::INFINITY, ..FRAME }, Frame { least: -3.0, ..FRAME }] {
            let (nodes, links) = diagram(&flows, &frame);
            assert!(nodes.iter().all(|n| n.top.is_finite() && n.height.is_finite() && n.height >= 0.0));
            assert!(links.iter().all(|l| l.start.iter().chain(&l.end).all(|v| v.is_finite()) && l.start[0] <= l.start[1] && l.end[0] <= l.end[1]));
        }
    }
}
