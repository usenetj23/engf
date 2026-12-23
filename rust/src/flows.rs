
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;

pub const RESOLUTIONS: [u32; 4] = [10, 60, 3_600, 86_400];

pub const MAX_FLOWS_PER_BUCKET: usize = 20_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub received: u64,
    pub sent: u64,
    pub opened: u32,
}

impl Cell {
    fn add(&mut self, other: Cell) {
        self.received = self.received.saturating_add(other.received);
        self.sent = self.sent.saturating_add(other.sent);
        self.opened = self.opened.saturating_add(other.opened);
    }
    pub fn total(&self) -> u64 {
        self.received.saturating_add(self.sent)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub resolution: u32,
    pub opened: u32,
    pub start: i64,
    pub flow: u64,
    pub received: u64,
    pub sent: u64,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Split {
    pub groups: Vec<u32>,
    pub cells: Vec<Vec<Cell>>,
}

type Bucket = HashMap<u64, Cell>;

#[derive(Default)]
pub struct FlowStore {
    tables: [BTreeMap<i64, Bucket>; 4],
    dirty: HashSet<(usize, i64, u64)>,
}

pub fn key(id: &[u8]) -> u64 {
    id.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3))
}

pub(crate) fn table(resolution: u32) -> Option<usize> {
    RESOLUTIONS.iter().position(|r| *r == resolution)
}

impl FlowStore {
    pub fn record(&mut self, flow: u64, starts: [i64; 4], cell: Cell) {
        if cell == Cell::default() {
            return;
        }
        for (index, start) in starts.into_iter().enumerate() {
            if self.add(index, start, flow, cell) {
                self.dirty.insert((index, start, flow));
            }
        }
    }

    fn add(&mut self, index: usize, start: i64, flow: u64, cell: Cell) -> bool {
        let Some(table) = self.tables.get_mut(index) else { return false };
        let bucket = table.entry(start).or_default();
        if bucket.len() >= MAX_FLOWS_PER_BUCKET && !bucket.contains_key(&flow) {
            return false;
        }
        bucket.entry(flow).or_default().add(cell);
        true
    }

    pub fn load(&mut self, rows: &[Row]) {
        for row in rows {
            if let Some(index) = table(row.resolution) {
                self.add(index, row.start, row.flow, Cell { received: row.received, sent: row.sent, opened: row.opened });
            }
        }
    }

    pub fn take_dirty(&mut self, out: &mut [Row]) -> usize {
        let keys: Vec<(usize, i64, u64)> = self.dirty.iter().take(out.len()).copied().collect();
        let mut written: usize = 0;
        for (index, start, flow) in keys {
            self.dirty.remove(&(index, start, flow));
            let cell = self.tables.get(index).and_then(|t| t.get(&start)).and_then(|b| b.get(&flow));
            let (Some(cell), Some(resolution), Some(slot)) = (cell, RESOLUTIONS.get(index), out.get_mut(written)) else { continue };
            *slot = Row { resolution: *resolution, opened: cell.opened, start, flow, received: cell.received, sent: cell.sent };
            written = written.saturating_add(1);
        }
        if self.dirty.is_empty() {
            self.dirty.shrink_to_fit();
        }
        written
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    pub fn mark_dirty(&mut self, rows: &[Row]) {
        for row in rows {
            let Some(index) = table(row.resolution) else { continue };
            let held = self.tables.get(index).and_then(|t| t.get(&row.start)).is_some_and(|b| b.contains_key(&row.flow));
            if held {
                self.dirty.insert((index, row.start, row.flow));
            }
        }
    }

    pub fn prune(&mut self, resolution: u32, before: i64) {
        let Some(index) = table(resolution) else { return };
        if let Some(table) = self.tables.get_mut(index) {
            *table = table.split_off(&before);
        }
        self.dirty.retain(|(i, start, _)| *i != index || *start >= before);
    }

    pub fn remove(&mut self, flows: &[u64]) {
        let gone: HashSet<u64> = flows.iter().copied().collect();
        for table in &mut self.tables {
            for bucket in table.values_mut() {
                bucket.retain(|flow, _| !gone.contains(flow));
            }
            table.retain(|_, bucket| !bucket.is_empty());
        }
        self.dirty.retain(|(_, _, flow)| !gone.contains(flow));
    }

    pub fn clear(&mut self) {
        *self = FlowStore::default();
    }

    pub fn row_count(&self) -> usize {
        self.tables.iter().flat_map(|t| t.values()).map(HashMap::len).fold(0, usize::saturating_add)
    }

    pub fn sums(&self, resolution: u32, starts: Range<i64>, flows: &[u64]) -> Vec<Cell> {
        let mut sums: HashMap<u64, Cell> = flows.iter().map(|flow| (*flow, Cell::default())).collect();
        let table = table(resolution).and_then(|i| self.tables.get(i)).filter(|_| starts.start < starts.end);
        for (flow, cell) in table.into_iter().flat_map(|t| t.range(starts.clone())).flat_map(|(_, bucket)| bucket) {
            if let Some(sum) = sums.get_mut(flow) {
                sum.add(*cell);
            }
        }
        flows.iter().map(|flow| sums.get(flow).copied().unwrap_or_default()).collect()
    }

    pub fn split(&self, resolution: u32, edges: &[i64], flows: &[u64], members: &[u32], limit: usize) -> Split {
        let count = edges.len().saturating_sub(1);
        let (Some(first), Some(last)) = (edges.first(), edges.last()) else { return Split::default() };
        let Some(table) = table(resolution).and_then(|i| self.tables.get(i)) else { return Split::default() };
        if count == 0 || first >= last {
            return Split::default();
        }
        let group_of: HashMap<u64, u32> = flows.iter().copied().zip(members.iter().copied()).collect();
        let mut by_group: HashMap<u32, Vec<Cell>> = HashMap::new();
        for (start, bucket) in table.range(*first..*last) {
            let column = edges.partition_point(|edge| edge <= start).saturating_sub(1);
            for (flow, cell) in bucket {
                let Some(group) = group_of.get(flow) else { continue };
                let cells = by_group.entry(*group).or_insert_with(|| vec![Cell::default(); count]);
                if let Some(slot) = cells.get_mut(column) {
                    slot.add(*cell);
                }
            }
        }
        let mut ranked: Vec<(u64, u32, Vec<Cell>)> = by_group
            .into_iter()
            .map(|(group, cells)| (cells.iter().fold(0, |sum: u64, c| sum.saturating_add(c.total())), group, cells))
            .filter(|(total, _, _)| *total > 0)
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut result = Split::default();
        let mut rest = vec![Cell::default(); count];
        for (position, (_, group, cells)) in ranked.into_iter().enumerate() {
            if position < limit {
                result.groups.push(group);
                result.cells.push(cells);
            } else {
                for (sum, cell) in rest.iter_mut().zip(cells) {
                    sum.add(cell);
                }
            }
        }
        result.cells.push(rest);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cell(received: u64, sent: u64) -> Cell {
        Cell { received, sent, opened: 0 }
    }

    fn store(samples: &[(u64, i64, u64, u64)]) -> FlowStore {
        let mut store = FlowStore::default();
        for (flow, start, received, sent) in samples {
            store.record(*flow, [*start, 0, 0, 0], cell(*received, *sent));
        }
        store
    }

    #[test]
    fn sums_start_with_the_period() {
        let store = store(&[(1, 10, 5, 1), (1, 20, 7, 2), (1, 30, 1, 1), (2, 20, 9, 9), (3, 10, 4, 4)]);
        assert_eq!(store.sums(10, 20..i64::MAX, &[3, 1, 2, 8]), [cell(0, 0), cell(8, 3), cell(9, 9), cell(0, 0)]);
        assert_eq!(store.sums(10, 10..30, &[1]), [cell(12, 3)]);
        assert_eq!(store.sums(10, core::ops::Range { start: 30, end: 10 }, &[1]), [cell(0, 0)]);
        assert_eq!(store.sums(11, 20..i64::MAX, &[1]), [cell(0, 0)]);
        assert!(store.sums(10, 20..i64::MAX, &[]).is_empty());
    }

    #[test]
    fn openings_are_counted_without_bytes() {
        let mut store = FlowStore::default();
        store.record(1, [0; 4], Cell { opened: 2, ..Cell::default() });
        store.record(1, [10, 0, 0, 0], Cell { opened: 1, received: 5, sent: 0 });
        assert_eq!(store.sums(10, 0..i64::MAX, &[1]), [Cell { received: 5, sent: 0, opened: 3 }]);
        assert_eq!(store.sums(10, 10..i64::MAX, &[1]), [Cell { received: 5, sent: 0, opened: 1 }]);
        let mut out = [Row::default(); 8];
        let written = store.take_dirty(&mut out);
        assert_eq!(out[..written].iter().map(|r| r.opened).sum::<u32>(), 12);
    }

    #[test]
    fn key_is_the_published_fnv_1a() {
        assert_eq!(key(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(key(b"a"), 0xaf63_dc4c_8601_ec8c);
        assert_eq!(key(b"foobar"), 0x8594_4171_f739_67e8);
    }

    #[test]
    fn splits_by_group_and_column() {
        let s = store(&[(1, 0, 10, 1), (2, 0, 5, 0), (1, 10, 7, 0), (3, 10, 100, 0), (9, 10, 999, 0)]);
        let split = s.split(10, &[0, 10, 20], &[1, 2, 3], &[0, 0, 1], 5);
        assert_eq!(split.groups, vec![1, 0]);
        assert_eq!(split.cells, vec![vec![cell(0, 0), cell(100, 0)], vec![cell(15, 1), cell(7, 0)], vec![cell(0, 0); 2]]);
    }

    #[test]
    fn groups_past_the_limit_are_summed() {
        let s = store(&[(1, 0, 30, 0), (2, 0, 20, 0), (3, 0, 10, 0), (4, 0, 5, 5)]);
        let split = s.split(10, &[0, 10], &[1, 2, 3, 4], &[0, 1, 2, 3], 2);
        assert_eq!(split.groups, vec![0, 1]);
        assert_eq!(split.cells[2], vec![cell(15, 5)]);
    }

    #[test]
    fn wide_columns_hold_several_buckets_and_the_end_is_left_out() {
        let s = store(&[(1, 0, 1, 0), (1, 10, 2, 0), (1, 20, 4, 0), (1, 40, 8, 0)]);
        let split = s.split(10, &[0, 20, 40], &[1], &[0], 1);
        assert_eq!(split.cells[0], vec![cell(3, 0), cell(4, 0)]);
    }

    #[test]
    fn odd_input_gives_nothing() {
        let s = store(&[(1, 0, 1, 0)]);
        for edges in [&[][..], &[0][..], &[10, 0][..], &[5, 5][..]] {
            assert_eq!(s.split(10, edges, &[1], &[0], 1), Split::default());
        }
        assert_eq!(s.split(7, &[0, 10], &[1], &[0], 1), Split::default());
        assert_eq!(s.split(10, &[0, 10], &[1], &[], 1).groups, Vec::<u32>::new());
    }

    #[test]
    fn dirty_rows_come_once_and_loaded_rows_never() {
        let mut s = store(&[(1, 0, 1, 2), (1, 0, 1, 0)]);
        s.load(&[Row { resolution: 60, start: 60, flow: 5, received: 1, sent: 1, opened: 1 }, Row { resolution: 7, flow: 5, received: 1, ..Row::default() }]);
        let mut out = [Row::default(); 3];
        let mut rows = Vec::new();
        loop {
            let n = s.take_dirty(&mut out);
            if n == 0 { break }
            rows.extend_from_slice(&out[..n]);
        }
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|r| r.flow == 1 && r.received == 2 && r.sent == 2));
        assert_eq!(s.dirty_count(), 0);
        assert_eq!(s.row_count(), 5);
    }

    #[test]
    fn prune_remove_and_clear() {
        let mut s = store(&[(1, 0, 1, 0), (1, 10, 1, 0), (2, 10, 1, 0)]);
        s.prune(10, 10);
        assert_eq!(s.split(10, &[0, 10, 20], &[1, 2], &[0, 0], 1).cells[0], vec![cell(0, 0), cell(2, 0)]);
        s.remove(&[1]);
        assert_eq!(s.split(10, &[0, 10, 20], &[1, 2], &[0, 0], 1).cells[0], vec![cell(0, 0), cell(1, 0)]);
        s.clear();
        assert_eq!((s.row_count(), s.dirty_count()), (0, 0));
    }

    #[test]
    fn one_bucket_has_a_ceiling() {
        let mut s = FlowStore::default();
        for flow in 0..(MAX_FLOWS_PER_BUCKET as u64 + 100) {
            s.record(flow, [0, 0, 0, 0], cell(1, 0));
        }
        assert_eq!(s.row_count(), MAX_FLOWS_PER_BUCKET * 4);
        s.record(0, [0, 0, 0, 0], cell(u64::MAX, 0));
        let mut out = vec![Row::default(); MAX_FLOWS_PER_BUCKET * 4];
        assert_eq!(s.take_dirty(&mut out), MAX_FLOWS_PER_BUCKET * 4);
        assert!(out.iter().any(|r| r.flow == 0 && r.received == u64::MAX));
    }

    #[test]
    fn failed_rows_come_back_unless_removed() {
        let mut s = FlowStore::default();
        s.record(7, [0, 0, 0, 0], Cell { received: 10, sent: 0, opened: 1 });
        s.record(8, [0, 0, 0, 0], Cell { received: 10, sent: 0, opened: 1 });
        let mut out = vec![Row::default(); 16];
        let n = s.take_dirty(&mut out);
        let failed: Vec<Row> = out.iter().take(n).copied().collect();
        s.remove(&[8]);
        s.record(7, [0, 0, 0, 0], Cell { received: 5, sent: 0, opened: 0 });
        let _ = s.take_dirty(&mut out);
        s.mark_dirty(&failed);
        let again = s.take_dirty(&mut out);
        assert_eq!(again, 4);
        assert!(out.iter().take(again).all(|r| r.flow == 7 && r.received == 15));
    }

}
