
use std::f64::consts::{FRAC_PI_2, PI};

const MOST_ROWS: u32 = 5;
const GAP: f64 = 34.0;
const MOST_SPREAD: f64 = 1.5;
const FILL: f64 = 0.86;
const EDGE: f64 = 0.62;

pub const ANYWHERE: u32 = 0;
pub const LEFT: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Group {
    pub nodes: u32,
    pub side: u32,
    pub width: f64,
    pub height: f64,
    pub depth: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Sector {
    pub start: f64,
    pub end: f64,
    pub inner: f64,
    pub outer: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Place {
    pub x: f64,
    pub y: f64,
}

struct Block {
    group: Group,
    columns: u32,
    arc: f64,
}

impl Block {
    fn new(group: Group, rows: u32, stretch: f64) -> Self {
        let columns = group.nodes.max(1).div_ceil(rows.max(1));
        let step = (group.width / stretch).max(group.height);
        Self { group, columns, arc: f64::from(columns) * step }
    }

    fn rows(&self) -> u32 {
        self.group.nodes.max(1).div_ceil(self.columns.max(1))
    }

    fn reach(&self) -> f64 {
        f64::from(self.rows().saturating_sub(1)) * self.group.depth
    }
}

pub fn layout(groups: &[Group], least: f64, stretch: f64) -> (Vec<Sector>, Vec<Place>) {
    let stretch = if stretch.is_finite() { stretch.clamp(1.0, 2.0) } else { 1.0 };
    let is_halved = groups.iter().any(|g| g.side == LEFT) && groups.iter().any(|g| g.side != LEFT && g.side != ANYWHERE);
    let room = if is_halved { PI } else { PI * 2.0 };
    let halves: &[&dyn Fn(&Group) -> bool] = if is_halved { &[&|g| g.side != LEFT, &|g| g.side == LEFT] } else { &[&|_| true] };

    let mut best: Option<(f64, f64, u32)> = None;
    for rows in 1..=MOST_ROWS {
        let blocks: Vec<Block> = groups.iter().map(|g| Block::new(*g, rows, stretch)).collect();
        let needed = halves.iter().map(|half| blocks.iter().filter(|b| half(&b.group)).map(|b| b.arc + GAP).sum::<f64>()).fold(0.0, f64::max);
        let radius = least.max(needed / room);
        let outer = radius + blocks.iter().map(Block::reach).fold(0.0, f64::max);
        if best.is_none_or(|(least_outer, _, _)| outer < least_outer) {
            best = Some((outer, radius, rows));
        }
    }
    let (_, radius, rows) = best.unwrap_or((least, least, 1));
    if radius <= 0.0 {
        return (vec![Sector::default(); groups.len()], Vec::new());
    }

    let mut sectors = vec![Sector::default(); groups.len()];
    let mut places: Vec<Vec<Place>> = vec![Vec::new(); groups.len()];
    for (number, half) in halves.iter().enumerate() {
        let members: Vec<(usize, Block)> = groups.iter().enumerate().filter(|(_, g)| half(g)).map(|(i, g)| (i, Block::new(*g, rows, stretch))).collect();
        let taken: f64 = members.iter().map(|(_, b)| b.arc / radius).sum();
        let spread = if taken > 0.0 { (room * FILL / taken).clamp(1.0, MOST_SPREAD).min(room / taken) } else { 1.0 };
        let gap = (room - taken * spread).max(0.0) / f64::from(u32::try_from(members.len()).unwrap_or(1).max(1));
        let first = members.first().map_or(0.0, |(_, b)| b.arc / radius * spread);
        let mut angle = match (is_halved, number) {
            (false, _) => -FRAC_PI_2 - first / 2.0,
            (true, 0) => -FRAC_PI_2 + gap / 2.0,
            (true, _) => FRAC_PI_2 + gap / 2.0,
        };
        for (index, block) in &members {
            let width = block.arc / radius * spread;
            let sector = Sector {
                start: angle,
                end: angle + width,
                inner: radius - block.group.depth * EDGE,
                outer: radius + block.reach() + block.group.depth * EDGE,
            };
            if let (Some(slot), Some(list)) = (sectors.get_mut(*index), places.get_mut(*index)) {
                *slot = sector;
                *list = nodes(block, &sector, radius, stretch);
            }
            angle += width + gap;
        }
    }
    (sectors, places.into_iter().flatten().collect())
}

fn nodes(block: &Block, sector: &Sector, radius: f64, stretch: f64) -> Vec<Place> {
    let cell = (sector.end - sector.start) / f64::from(block.columns.max(1));
    let middle = (sector.start + sector.end) / 2.0;
    let rows = block.rows();
    (0..block.group.nodes)
        .map(|node| {
            let row = node.checked_div(block.columns).unwrap_or(0);
            let column = node.checked_rem(block.columns).unwrap_or(0);
            let count = block.group.nodes.saturating_sub(row.saturating_mul(block.columns)).min(block.columns);
            let is_odd = (block.columns.saturating_sub(count).wrapping_add(row)) % 2 == 1;
            let shift = if rows < 2 { 0.0 } else if is_odd { 0.25 } else { -0.25 };
            let angle = middle + (f64::from(column) - (f64::from(count) - 1.0) / 2.0 + shift) * cell;
            let distance = radius + f64::from(row) * block.group.depth;
            Place { x: angle.cos() * distance * stretch, y: angle.sin() * distance }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(nodes: u32, side: u32) -> Group {
        Group { nodes, side, width: 90.0, height: 44.0, depth: 56.0 }
    }

    #[test]
    fn no_two_nodes_share_a_place() {
        for (count, stretch) in [(1, 1.0), (3, 1.6), (8, 1.4), (12, 1.0)] {
            let groups: Vec<Group> = (0..count).map(|i| group(i * 3 % 8 + 1, ANYWHERE)).collect();
            let (sectors, places) = layout(&groups, 180.0, stretch);
            assert_eq!(sectors.len(), groups.len());
            assert_eq!(places.len(), groups.iter().map(|g| g.nodes as usize).sum::<usize>());
            for (i, a) in places.iter().enumerate() {
                for b in places.iter().skip(i + 1) {
                    assert!((a.x - b.x).hypot(a.y - b.y) > 36.0, "{count} groups: {a:?} {b:?}");
                }
            }
        }
    }

    #[test]
    fn sectors_follow_each_other_without_touching() {
        let groups = [group(4, ANYWHERE), group(1, ANYWHERE), group(9, ANYWHERE), group(2, ANYWHERE)];
        let (sectors, _) = layout(&groups, 100.0, 1.3);
        for pair in sectors.windows(2) {
            assert!(pair[0].end < pair[1].start);
        }
        assert!(sectors[3].end < sectors[0].start + PI * 2.0);
        assert!(((sectors[0].start + sectors[0].end) / 2.0 + FRAC_PI_2).abs() < 1e-9);
    }

    #[test]
    fn halves_keep_to_their_side() {
        let groups = [group(5, LEFT), group(6, 2), group(1, LEFT), group(3, 2)];
        let (_, places) = layout(&groups, 150.0, 1.2);
        for (i, place) in places.iter().enumerate() {
            let is_left = i < 5 || i == 11;
            assert_eq!(place.x < 0.0, is_left, "{i} {place:?}");
        }
        let (sectors, _) = layout(&[group(5, LEFT), group(5, LEFT)], 150.0, 1.2);
        assert!((sectors[1].start - sectors[0].start - PI).abs() < 1e-9);
    }

    #[test]
    fn takes_anything() {
        assert_eq!(layout(&[], 100.0, 1.0), (Vec::new(), Vec::new()));
        assert_eq!(layout(&[group(0, ANYWHERE)], 100.0, f64::NAN).1.len(), 0);
        assert_eq!(layout(&[group(300, ANYWHERE)], 0.0, 9.0).1.len(), 300);
    }
}
