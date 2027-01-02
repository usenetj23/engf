
use crate::flows::{table, RESOLUTIONS};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub const ALL: u32 = u32::MAX;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cell {
    pub received: u64,
    pub sent: u64,
    pub connections: i64,
    pub denied: i64,
}

impl Cell {
    fn add(&mut self, other: Cell) {
        self.received = self.received.wrapping_add(other.received);
        self.sent = self.sent.wrapping_add(other.sent);
        self.connections = self.connections.saturating_add(other.connections);
        self.denied = self.denied.saturating_add(other.denied);
    }

    fn merged(self, other: Cell) -> Cell {
        Cell {
            received: self.received.max(other.received),
            sent: self.sent.max(other.sent),
            connections: self.connections.max(other.connections),
            denied: self.denied.max(other.denied),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub cell: Cell,
    pub start: i64,
    pub resolution: u32,
    pub app: u32,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Column {
    pub received: u64,
    pub sent: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnusualUpload {
    pub sent: u64,
    pub usual: u64,
    pub most: u64,
    pub start: i64,
    pub app: u32,
}

const DAY: u32 = 86_400;
const HALF_DAY: i64 = 43_200;
const HOUR: u32 = 3_600;
const MINUTE: u32 = 60;
const KNOWN_DAYS: usize = 7;
const LEAST_SENT: u64 = 100 << 20;
const TIMES_USUAL: u64 = 10;
const TIMES_MOST: u64 = 2;

type Bucket = BTreeMap<u32, Cell>;

#[derive(Clone, Default)]
pub struct Ledger {
    tables: [BTreeMap<i64, Arc<Bucket>>; 4],
    dirty: BTreeSet<(usize, i64, u32)>,
}

impl Ledger {
    pub fn record(&mut self, app: u32, starts: [i64; 4], cell: Cell) {
        for (index, start) in starts.into_iter().enumerate() {
            self.add(index, start, app, cell, true);
        }
    }

    pub fn add_rows(&mut self, rows: &[Row], changed: bool) {
        for row in rows {
            if let Some(index) = table(row.resolution) {
                self.add(index, row.start, row.app, row.cell, changed);
            }
        }
    }

    fn add(&mut self, index: usize, start: i64, app: u32, cell: Cell, changed: bool) {
        let Some(table) = self.tables.get_mut(index) else { return };
        Arc::make_mut(table.entry(start).or_default()).entry(app).or_default().add(cell);
        if changed {
            self.dirty.insert((index, start, app));
        }
    }

    pub fn take_dirty(&mut self, out: &mut [Row]) -> usize {
        let mut written: usize = 0;
        while let Some(slot) = out.get_mut(written) {
            let Some((index, start, app)) = self.dirty.pop_first() else { break };
            let cell = self.tables.get(index).and_then(|t| t.get(&start)).and_then(|b| b.get(&app));
            let (Some(cell), Some(resolution)) = (cell, RESOLUTIONS.get(index)) else { continue };
            *slot = Row { cell: *cell, start, resolution: *resolution, app };
            written = written.saturating_add(1);
        }
        written
    }

    pub fn dirty_count(&self) -> usize {
        self.dirty.len()
    }

    pub fn mark_dirty(&mut self, rows: &[Row]) {
        for row in rows {
            let Some(index) = table(row.resolution) else { continue };
            let held = self.tables.get(index).and_then(|t| t.get(&row.start)).is_some_and(|b| b.contains_key(&row.app));
            if held {
                self.dirty.insert((index, row.start, row.app));
            }
        }
    }

    pub fn row_count(&self) -> usize {
        self.tables.iter().flat_map(|t| t.values()).map(|b| b.len()).fold(0, usize::saturating_add)
    }

    pub fn rows(&self) -> impl Iterator<Item = Row> + '_ {
        RESOLUTIONS.iter().zip(&self.tables).flat_map(|(resolution, table)| {
            table.iter().flat_map(|(start, bucket)| {
                bucket.iter().map(|(app, cell)| Row { cell: *cell, start: *start, resolution: *resolution, app: *app })
            })
        })
    }

    pub fn prune(&mut self, resolution: u32, before: i64) {
        if let Some(table) = table(resolution).and_then(|i| self.tables.get_mut(i)) {
            *table = table.split_off(&before);
        }
    }

    fn buckets(&self, resolution: u32) -> Option<&BTreeMap<i64, Arc<Bucket>>> {
        table(resolution).and_then(|i| self.tables.get(i))
    }

    fn between(&self, resolution: u32, first: i64, last: i64) -> impl Iterator<Item = (i64, &Bucket)> {
        let table = self.buckets(resolution).filter(|_| first <= last);
        table.into_iter().flat_map(move |t| t.range(first..=last)).map(|(start, bucket)| (*start, &**bucket))
    }

    pub fn cell(&self, resolution: u32, start: i64, app: u32) -> Option<Cell> {
        sum(self.buckets(resolution)?.get(&start)?, app)
    }

    pub fn cells(&self, resolution: u32, starts: &[i64], app: u32) -> Vec<Cell> {
        starts.iter().map(|start| self.cell(resolution, *start, app).unwrap_or_default()).collect()
    }

    pub fn periods(&self, resolution: u32, starts: &[i64], app: u32) -> Vec<Cell> {
        let mut sums = vec![Cell::default(); starts.len()];
        let Some(first) = starts.first() else { return sums };
        let middle = if resolution == DAY { HALF_DAY } else { 0 };
        for (start, bucket) in self.between(resolution, first.saturating_sub(middle), i64::MAX) {
            let period = starts.partition_point(|s| *s <= start.saturating_add(middle)).saturating_sub(1);
            if let (Some(slot), Some(cell)) = (sums.get_mut(period), sum(bucket, app)) {
                slot.add(cell);
            }
        }
        sums
    }

    pub fn apps(&self, resolution: u32, first: i64, last: i64) -> Vec<Row> {
        let mut sums = Bucket::new();
        for (app, cell) in self.between(resolution, first, last).flat_map(|(_, bucket)| bucket) {
            sums.entry(*app).or_default().add(*cell);
        }
        sums.into_iter().filter(|(_, cell)| *cell != Cell::default()).map(|(app, cell)| Row { cell, app, ..Row::default() }).collect()
    }

    pub fn bucket_sums(&self, resolution: u32, first: i64) -> Vec<Row> {
        self.between(resolution, first, i64::MAX)
            .filter_map(|(start, bucket)| sum(bucket, ALL).map(|cell| Row { cell, start, resolution, app: ALL }))
            .collect()
    }

    pub fn unusual_uploads(&self, edges: &[i64]) -> Vec<UnusualUpload> {
        let [starts @ .., end] = edges else { return Vec::new() };
        let Some((day, earlier)) = starts.split_last() else { return Vec::new() };
        let last = end.saturating_sub(1);
        let mut starts = earlier.to_vec();
        starts.extend([day.saturating_sub(i64::from(HOUR)).saturating_add(1), *day]);
        self.apps(MINUTE, *day, last).into_iter().filter(|row| row.cell.sent >= LEAST_SENT).filter_map(|row| {
            let mut days: Vec<u64> = self.periods(HOUR, &starts, row.app).iter().take(earlier.len()).map(|c| c.sent).filter(|sent| *sent > 0).collect();
            days.sort_unstable();
            let most = *days.last().filter(|_| days.len() >= KNOWN_DAYS)?;
            let middle = days.len() / 2;
            let usual = if days.len() % 2 == 1 { *days.get(middle)? } else { days.get(middle.checked_sub(1)?)?.midpoint(*days.get(middle)?) };
            let limit = LEAST_SENT.max(usual.saturating_mul(TIMES_USUAL)).max(most.saturating_mul(TIMES_MOST));
            let mut sum: u64 = 0;
            let start = self.between(MINUTE, *day, last).find_map(|(start, bucket)| {
                sum = sum.saturating_add(bucket.get(&row.app)?.sent);
                (sum >= limit).then_some(start)
            })?;
            Some(UnusualUpload { sent: row.cell.sent, usual, most, start, app: row.app })
        }).collect()
    }

    pub fn columns(&self, resolution: u32, edges: &[i64], groups: &[u32], group_count: usize) -> Vec<Option<Vec<Column>>> {
        let mut found: Vec<Option<Vec<Column>>> = std::iter::repeat_with(|| None).take(group_count).collect();
        let count = edges.len().saturating_sub(1);
        let (Some(first), Some(end)) = (edges.first(), edges.last()) else { return found };
        let Some(last) = end.checked_sub(1) else { return found };
        for (start, bucket) in self.between(resolution, *first, last) {
            let Some(column) = edges.iter().position(|edge| *edge > start).and_then(|next| next.checked_sub(1)) else { continue };
            for (app, cell) in bucket.iter().filter(|(_, c)| c.received > 0 || c.sent > 0) {
                let Some(group) = groups.get(*app as usize).and_then(|g| found.get_mut(*g as usize)) else { continue };
                let columns = group.get_or_insert_with(|| std::iter::repeat_with(Column::default).take(count).collect());
                if let Some(slot) = columns.get_mut(column) {
                    slot.received = slot.received.wrapping_add(cell.received);
                    slot.sent = slot.sent.wrapping_add(cell.sent);
                }
            }
        }
        found
    }

    pub fn roll(&mut self, fine: u32, coarse: u32, starts: &[i64], targets: &[i64], limit: i64) -> usize {
        let (Some(from), Some(index)) = (self.buckets(fine), table(coarse)) else { return 0 };
        let mut sums: BTreeMap<(i64, u32), Cell> = BTreeMap::new();
        for (start, target) in starts.iter().zip(targets).filter(|(_, target)| **target < limit) {
            for (app, cell) in from.get(start).into_iter().flat_map(|bucket| bucket.iter()) {
                sums.entry((*target, *app)).or_default().add(*cell);
            }
        }
        let Some(table) = self.tables.get_mut(index) else { return 0 };
        let mut changed: usize = 0;
        for ((start, app), sum) in sums {
            let have = table.get(&start).and_then(|b| b.get(&app)).copied().unwrap_or_default();
            let merged = have.merged(sum);
            if merged != have {
                Arc::make_mut(table.entry(start).or_default()).insert(app, merged);
                self.dirty.insert((index, start, app));
                changed = changed.saturating_add(1);
            }
        }
        changed
    }
}

fn sum(bucket: &Bucket, app: u32) -> Option<Cell> {
    if app != ALL {
        return bucket.get(&app).copied();
    }
    bucket.values().copied().reduce(|mut sum, cell| {
        sum.add(cell);
        sum
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(received: u64, sent: u64) -> Cell {
        Cell { received, sent, ..Cell::default() }
    }

    fn ledger(rows: &[(u32, i64, u32, u64)]) -> Ledger {
        let mut ledger = Ledger::default();
        for (resolution, start, app, received) in rows {
            ledger.add_rows(&[Row { cell: bytes(*received, 0), start: *start, resolution: *resolution, app: *app }], false);
        }
        ledger
    }

    #[test]
    fn a_copy_keeps_what_it_had() {
        let mut a = Ledger::default();
        a.record(1, [0; 4], bytes(5, 1));
        let copy = a.clone();
        a.record(1, [0; 4], bytes(5, 1));
        a.prune(60, 1);
        assert_eq!((copy.cell(10, 0, 1), copy.cell(60, 0, ALL)), (Some(bytes(5, 1)), Some(bytes(5, 1))));
        assert_eq!((a.cell(10, 0, 1), a.cell(60, 0, ALL)), (Some(bytes(10, 2)), None));
    }

    #[test]
    fn changed_rows_come_once_without_pruned_ones() {
        let mut l = ledger(&[(10, 0, 9, 1)]);
        l.record(1, [0; 4], bytes(1, 0));
        l.prune(10, 1);
        let mut out = [Row::default(); 2];
        assert_eq!((l.dirty_count(), l.take_dirty(&mut out), l.take_dirty(&mut out), l.take_dirty(&mut out)), (4, 2, 1, 0));
        assert_eq!((l.row_count(), l.rows().count()), (3, 3));
    }

    #[test]
    fn periods_have_no_end_and_odd_ranges_give_nothing() {
        let l = ledger(&[(60, 0, 1, 1), (60, 60, 1, 2), (60, 120, 2, 4), (60, 900, 1, 8)]);
        assert_eq!(l.periods(60, &[60, 120], ALL), vec![bytes(2, 0), bytes(12, 0)]);
        assert_eq!(l.periods(60, &[60, 120], 1), vec![bytes(2, 0), bytes(8, 0)]);
        assert!(l.periods(60, &[], ALL).is_empty() && l.apps(60, 10, 0).is_empty() && l.apps(7, 0, 900).is_empty());
        for edges in [&[][..], &[60][..], &[120, 0][..], &[i64::MIN, i64::MIN][..]] {
            assert_eq!(l.columns(60, edges, &[0, 0, 0], 1), vec![None]);
        }
    }

    const MB: u64 = 1 << 20;

    #[test]
    fn a_day_belongs_where_its_middle_is() {
        let l = ledger(&[(super::DAY, 0, 1, 1), (super::DAY, 86_400, 1, 2)]);
        assert_eq!(l.periods(super::DAY, &[18_000, 104_400], ALL), vec![bytes(1, 0), bytes(2, 0)]);
    }

    const DAY: i64 = 86_400;

    fn uploads(days: &[u64], minutes: &[u64]) -> Ledger {
        let mut l = Ledger::default();
        for (back, sent) in days.iter().rev().enumerate() {
            l.add(2, (99 - back as i64) * DAY + 7_200, 1, bytes(0, sent * MB), false);
        }
        for (minute, sent) in minutes.iter().enumerate() {
            let start = 100 * DAY + 60 * minute as i64;
            l.record(1, [start, start, 100 * DAY, 0], bytes(0, sent * MB));
        }
        l
    }

    fn unusual(days: &[u64], minutes: &[u64]) -> Vec<(u64, u64, u64, i64)> {
        let edges: Vec<i64> = (40..=101).map(|day| day * DAY).collect();
        let found = uploads(days, minutes).unusual_uploads(&edges);
        found.iter().map(|u| (u.sent / MB, u.usual / MB, u.most / MB, (u.start - 100 * DAY) / 60)).collect()
    }

    #[test]
    fn an_upload_is_unusual_against_the_usual_and_the_highest_day() {
        assert_eq!(unusual(&[1, 2, 3, 4, 5, 6, 40], &[50, 50, 50]), vec![(150, 4, 40, 1)]);
        assert_eq!(unusual(&[2, 2, 2, 4, 4, 4, 4, 2], &[200]), vec![(200, 3, 4, 0)]);
        assert!(unusual(&[1; 7], &[99]).is_empty() && unusual(&[20; 7], &[199]).is_empty());
        assert!(unusual(&[1, 1, 1, 1, 1, 1, 80], &[159]).is_empty());
        assert_eq!(unusual(&[1, 1, 1, 1, 1, 1, 80], &[160]).len(), 1);
    }

    #[test]
    fn an_upload_needs_a_week_of_days_with_uploads() {
        assert!(unusual(&[1; 6], &[900]).is_empty() && unusual(&[1, 1, 0, 1, 1, 1, 1], &[900]).is_empty());
        let mut old = vec![1; 7];
        old.extend([0; 60]);
        assert!(unusual(&old, &[900]).is_empty());
        for edges in [&[][..], &[0][..], &[100 * DAY, 101 * DAY][..], &[101 * DAY, 100 * DAY][..], &[i64::MIN, i64::MIN][..], &[i64::MAX; 9][..]] {
            assert!(uploads(&[1; 7], &[900]).unusual_uploads(edges).is_empty());
        }
    }

    #[test]
    fn a_journey_keeps_the_finding() {
        for hours in [-9, 9] {
            let mut l = uploads(&[1; 9], &[]);
            l.add(3, 100 * DAY, 1, bytes(0, 200 * MB), false);
            l.record(1, [100 * DAY + 36_000, 100 * DAY + 36_000, 100 * DAY + 36_000, 100 * DAY], bytes(0, 200 * MB));
            let edges: Vec<i64> = (40..=101).map(|day| day * DAY + hours * 3_600).collect();
            assert_eq!(l.unusual_uploads(&edges).iter().map(|u| (u.sent / MB, u.most / MB)).collect::<Vec<_>>(), vec![(200, 1)], "{hours}");
        }
    }

    #[test]
    fn an_upload_right_after_a_midnight_within_an_hour_counts() {
        let mut l = uploads(&[1; 9], &[]);
        l.record(1, [100 * DAY + 1_860, 100 * DAY + 1_860, 100 * DAY, 100 * DAY], bytes(0, 200 * MB));
        let edges: Vec<i64> = (40..=101).map(|day| day * DAY + 1_800).collect();
        assert_eq!(l.unusual_uploads(&edges).iter().map(|u| (u.sent / MB, u.start)).collect::<Vec<_>>(), vec![(200, 100 * DAY + 1_860)]);
    }

    #[test]
    fn the_moment_of_an_upload_stays_while_it_grows() {
        assert_eq!(unusual(&[1; 7], &[60, 60]).first().map(|u| u.3), unusual(&[1; 7], &[60, 60, 500, 1]).first().map(|u| u.3));
    }

    #[test]
    fn columns_by_group() {
        let l = ledger(&[(60, 0, 0, 1), (60, 60, 1, 2), (60, 120, 2, 4), (60, 180, 0, 8)]);
        let found = l.columns(60, &[0, 120, 180], &[1, 1, u32::MAX], 2);
        assert_eq!(found, vec![None, Some(vec![Column { received: 3, sent: 0 }, Column::default()])]);
    }

    #[test]
    fn rolling_up_only_raises_and_only_once() {
        let mut l = ledger(&[(60, 0, 1, 5), (60, 60, 1, 5), (60, 3_600, 1, 5), (3_600, 0, 2, 7)]);
        l.add_rows(&[Row { cell: bytes(3, 9), start: 0, resolution: 3_600, app: 1 }], false);
        let (starts, targets) = ([0, 60, 3_600, 9], [0, 0, 3_600, 0]);
        assert_eq!(l.roll(60, 3_600, &starts, &targets, 3_600), 1);
        assert_eq!((l.cell(3_600, 0, 1), l.cell(3_600, 0, 2), l.cell(3_600, 3_600, 1)), (Some(bytes(10, 9)), Some(bytes(7, 0)), None));
        assert_eq!((l.roll(60, 3_600, &starts, &targets, 3_600), l.dirty_count()), (0, 1));
    }

    #[test]
    fn failed_rows_are_written_again_with_their_current_values() {
        let mut l = Ledger::default();
        let starts = [0, 0, 0, 0];
        l.record(1, starts, Cell { received: 100, ..Cell::default() });
        let mut out = [Row::default(); 8];
        let n = l.take_dirty(&mut out);
        let failed: Vec<Row> = out.iter().take(n).copied().collect();
        l.record(1, starts, Cell { received: 50, ..Cell::default() });
        let _ = l.take_dirty(&mut out);
        l.mark_dirty(&failed);
        let again = l.take_dirty(&mut out);
        assert_eq!(again, failed.len());
        assert!(out.iter().take(again).all(|r| r.cell.received == 150));
    }

    #[test]
    fn failed_rows_of_cleared_buckets_stay_gone() {
        let mut l = Ledger::default();
        l.record(1, [0, 0, 0, 0], Cell { received: 1, ..Cell::default() });
        let mut out = [Row::default(); 8];
        let n = l.take_dirty(&mut out);
        let failed: Vec<Row> = out.iter().take(n).copied().collect();
        l = Ledger::default();
        l.mark_dirty(&failed);
        assert_eq!(l.dirty_count(), 0);
    }

}
