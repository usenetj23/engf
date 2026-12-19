
use std::collections::BinaryHeap;

const LONGEST_SIDE: f64 = 3.0;
const MOST_TRIANGLES: usize = 400_000;
const LONGEST_RING: usize = 20_000;
const CUT: f64 = 179.99;
const POLE: f64 = 89.9;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Vertex {
    pub longitude: f32,
    pub latitude: f32,
    pub country: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Side {
    pub from: [f32; 2],
    pub to: [f32; 2],
    pub country: u32,
}

#[derive(Default)]
pub struct Mesh {
    pub corners: Vec<Vertex>,
    pub sides: Vec<Side>,
    rings: Vec<Ring>,
}

struct Ring {
    corners: std::ops::Range<usize>,
    low: [f32; 2],
    high: [f32; 2],
}

type Point = [f64; 2];
type Triangle = [Point; 3];

fn cross(a: Point, b: Point, c: Point) -> f64 {
    (b[0] - a[0]) * (c[1] - a[1]) - (b[1] - a[1]) * (c[0] - a[0])
}

fn length(a: Point, b: Point) -> f64 {
    (b[0] - a[0]).hypot(b[1] - a[1])
}

fn middle(a: Point, b: Point) -> Point {
    [(a[0] + b[0]) / 2.0, (a[1] + b[1]) / 2.0]
}

fn is_valid(p: Point) -> bool {
    p[0].is_finite() && p[1].is_finite() && p[0].abs() <= 180.0 && p[1].abs() <= 90.0
}

impl Mesh {
    pub fn new(points: &[[f64; 2]], rings: &[[u32; 2]]) -> Self {
        let mut mesh = Self::default();
        let mut rest = points;
        for [count, country] in rings {
            let Some((ring, after)) = rest.split_at_checked(*count as usize) else { break };
            rest = after;
            let first = mesh.corners.len();
            mesh.add(ring, *country);
            mesh.close(first);
        }
        mesh
    }

    fn close(&mut self, first: usize) {
        let corners = first..self.corners.len();
        let Some(own) = self.corners.get(corners.clone()).filter(|c| !c.is_empty()) else { return };
        let (mut low, mut high) = ([f32::INFINITY; 2], [f32::NEG_INFINITY; 2]);
        for v in own {
            low = [low[0].min(v.longitude), low[1].min(v.latitude)];
            high = [high[0].max(v.longitude), high[1].max(v.latitude)];
        }
        self.rings.push(Ring { corners, low, high });
    }

    #[must_use]
    #[allow(clippy::cast_possible_truncation)]
    pub fn country_at(&self, longitude: f64, latitude: f64) -> Option<u32> {
        let (x, y) = (longitude as f32, latitude as f32);
        let near = self.rings.iter().rev().filter(|r| r.low[0] <= x && x <= r.high[0] && r.low[1] <= y && y <= r.high[1]);
        let p = [longitude, latitude];
        for ring in near {
            for triangle in self.corners.get(ring.corners.clone()).unwrap_or_default().as_chunks::<3>().0 {
                let [a, b, c] = triangle;
                let [pa, pb, pc] = [a, b, c].map(|v| [f64::from(v.longitude), f64::from(v.latitude)]);
                let sides = [cross(pa, pb, p), cross(pb, pc, p), cross(pc, pa, p)];
                if sides.iter().all(|s| *s >= 0.0) || sides.iter().all(|s| *s <= 0.0) {
                    return Some(a.country);
                }
            }
        }
        None
    }

    fn add(&mut self, ring: &[Point], country: u32) {
        let mut outline: Vec<Point> = Vec::with_capacity(ring.len());
        for p in ring.iter().filter(|p| is_valid(**p)) {
            if outline.last() != Some(p) {
                outline.push(*p);
            }
        }
        if outline.len() > 1 && outline.first() == outline.last() {
            outline.pop();
        }
        if outline.len() < 3 || outline.len() > LONGEST_RING {
            return;
        }
        let next = outline.iter().cycle().skip(1);
        for (a, b) in outline.iter().zip(next).filter(|(a, b)| !is_cut(**a, **b)) {
            self.side(*a, *b, country);
        }
        for triangle in triangles(outline) {
            self.triangle(triangle, country);
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn side(&mut self, a: Point, b: Point, country: u32) {
        let mut open = vec![(a, b)];
        while let Some((a, b)) = open.pop() {
            if length(a, b) > LONGEST_SIDE && self.sides.len() < MOST_TRIANGLES {
                let m = middle(a, b);
                open.push((m, b));
                open.push((a, m));
            } else {
                self.sides.push(Side { from: a.map(|v| v as f32), to: b.map(|v| v as f32), country });
            }
        }
    }

    #[allow(clippy::cast_possible_truncation)]
    fn triangle(&mut self, whole: Triangle, country: u32) {
        let mut open = vec![whole];
        while let Some([a, b, c]) = open.pop() {
            let (ab, bc, ca) = (length(a, b), length(b, c), length(c, a));
            let longest = ab.max(bc).max(ca);
            if longest > LONGEST_SIDE && self.corners.len() / 3 < MOST_TRIANGLES {
                let [a, b, c] = if longest <= ab { [a, b, c] } else if longest <= bc { [b, c, a] } else { [c, a, b] };
                let m = middle(a, b);
                open.push([a, m, c]);
                open.push([m, b, c]);
            } else {
                self.corners.extend([a, b, c].map(|p| Vertex { longitude: p[0] as f32, latitude: p[1] as f32, country }));
            }
        }
    }
}

fn is_cut(a: Point, b: Point) -> bool {
    (a[0].abs() > CUT && b[0].abs() > CUT) || (a[1] < -POLE && b[1] < -POLE)
}


#[derive(Clone, Copy)]
struct Corner {
    at: Point,
    previous: usize,
    next: usize,
    version: u32,
    is_left: bool,
}

#[derive(PartialEq)]
struct Ear {
    quality: f64,
    corner: usize,
    version: u32,
}

impl Eq for Ear {}

impl Ord for Ear {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.quality.total_cmp(&other.quality).then(other.corner.cmp(&self.corner))
    }
}

impl PartialOrd for Ear {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

struct Outline {
    corners: Vec<Corner>,
}

impl Outline {
    fn around(&self, corner: usize) -> Option<(Corner, Triangle)> {
        let own = *self.corners.get(corner)?;
        Some((own, [self.corners.get(own.previous)?.at, own.at, self.corners.get(own.next)?.at]))
    }

    fn ear(&self, corner: usize) -> Option<Ear> {
        let (own, [a, b, c]) = self.around(corner)?;
        let area = cross(a, b, c);
        if !own.is_left || area <= 0.0 {
            return None;
        }
        let mut at = self.corners.get(own.next)?.next;
        while at != own.previous {
            let other = self.corners.get(at)?;
            let p = other.at;
            if p != a && p != b && p != c && cross(a, b, p) >= 0.0 && cross(b, c, p) >= 0.0 && cross(c, a, p) >= 0.0 {
                return None;
            }
            at = other.next;
        }
        let longest = length(a, b).max(length(b, c)).max(length(c, a));
        Some(Ear { quality: area / (longest * longest), corner, version: own.version })
    }

    fn remove(&mut self, corner: usize) -> Option<[usize; 2]> {
        let own = *self.corners.get(corner)?;
        self.corners.get_mut(corner)?.is_left = false;
        let previous = self.corners.get_mut(own.previous)?;
        previous.next = own.next;
        previous.version = previous.version.wrapping_add(1);
        let next = self.corners.get_mut(own.next)?;
        next.previous = own.previous;
        next.version = next.version.wrapping_add(1);
        Some([own.previous, own.next])
    }
}

fn triangles(mut ring: Vec<Point>) -> Vec<Triangle> {
    let next = ring.iter().cycle().skip(1);
    let area: f64 = ring.iter().zip(next).map(|(a, b)| a[0] * b[1] - b[0] * a[1]).sum();
    if area < 0.0 {
        ring.reverse();
    }
    let count = ring.len();
    let last = count.saturating_sub(1);
    let corners = ring.iter().enumerate().map(|(i, p)| Corner {
        at: *p,
        previous: i.checked_sub(1).unwrap_or(last),
        next: if i == last { 0 } else { i.saturating_add(1) },
        version: 0,
        is_left: true,
    }).collect();
    let mut outline = Outline { corners };
    let mut queue: BinaryHeap<Ear> = (0..count).filter_map(|i| outline.ear(i)).collect();
    let mut found = Vec::with_capacity(count);
    let mut left = count;
    while left > 2 {
        let Some(ear) = queue.pop() else { break };
        let Some((own, triangle)) = outline.around(ear.corner) else { break };
        if !own.is_left || own.version != ear.version {
            continue;
        }
        found.push(triangle);
        left = left.saturating_sub(1);
        for neighbour in outline.remove(ear.corner).into_iter().flatten() {
            queue.extend(outline.ear(neighbour));
        }
        if queue.is_empty() && left > 2 {
            queue.extend((0..count).filter_map(|i| outline.ear(i)));
        }
    }
    found
}


#[must_use]
pub fn markers(places: &[Point], reach: f64, is_flat: bool) -> Vec<u32> {
    let near = reach.to_radians().cos();
    let mut leaders: Vec<(u32, [f64; 3])> = Vec::new();
    places.iter().enumerate().map(|(number, p)| {
        let own = u32::try_from(number).unwrap_or(u32::MAX);
        let at = if is_flat { [p[0], p[1], 0.0] } else { on_sphere(*p) };
        let mut best: Option<(u32, f64)> = None;
        for (leader, other) in &leaders {
            let (closeness, is_near) = if is_flat {
                let d = length([at[0], at[1]], [other[0], other[1]]);
                (-d, d <= reach)
            } else {
                let dot = at[0] * other[0] + at[1] * other[1] + at[2] * other[2];
                (dot, dot >= near)
            };
            if is_near && best.is_none_or(|(_, b)| closeness > b) {
                best = Some((*leader, closeness));
            }
        }
        if let Some((leader, _)) = best {
            return leader;
        }
        leaders.push((own, at));
        own
    }).collect()
}

fn on_sphere(p: Point) -> [f64; 3] {
    let (x, y) = (p[0].to_radians(), p[1].to_radians());
    [y.cos() * x.cos(), y.cos() * x.sin(), y.sin()]
}


const SHEET_NORTH: f64 = 84.0;
const SHEET_WIDTH: f64 = 360.0;
const SHEET_HEIGHT: f64 = 142.0;
const NEAREST: f64 = 1.0;
const FARTHEST: f64 = 400.0;
const FIT_MARGIN: f64 = 48.0;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FlatView {
    pub longitude: f64,
    pub latitude: f64,
    pub zoom: f64,
}

impl FlatView {
    pub const WORLD: Self = Self { longitude: 0.0, latitude: SHEET_NORTH - SHEET_HEIGHT / 2.0, zoom: NEAREST };
}

#[must_use]
pub fn flat_scale(width: f64, height: f64) -> f64 {
    if width > 0.0 && height > 0.0 {
        (width / SHEET_WIDTH).min(height / SHEET_HEIGHT)
    } else {
        1.0
    }
}

fn keep_covered(middle: f64, seen: f64, extent: f64) -> f64 {
    let half = seen / 2.0;
    if seen >= extent {
        return extent / 2.0;
    }
    let lowest = if middle > half { middle } else { half };
    if lowest < extent - half { lowest } else { extent - half }
}

#[must_use]
pub fn flat_clamp(view: FlatView, width: f64, height: f64) -> FlatView {
    let zoom = view.zoom.clamp(NEAREST, FARTHEST);
    let scale = flat_scale(width, height) * zoom;
    if scale.is_nan() || scale <= 0.0 {
        return FlatView { zoom, ..view };
    }
    let across = keep_covered(view.longitude + SHEET_WIDTH / 2.0, width / scale, SHEET_WIDTH);
    let down = keep_covered(SHEET_NORTH - view.latitude, height / scale, SHEET_HEIGHT);
    FlatView { longitude: across - SHEET_WIDTH / 2.0, latitude: SHEET_NORTH - down, zoom }
}

#[must_use]
pub fn flat_fit(places: &[Point], width: f64, height: f64, closest: f64) -> Option<FlatView> {
    let mut drawn = places.iter().filter(|p| is_valid(**p) && !(p[0] == 0.0 && p[1] == 0.0))
        .map(|p| [p[0] + SHEET_WIDTH / 2.0, SHEET_NORTH - p[1]]);
    let first = drawn.next()?;
    let (low, high) = drawn.fold((first, first), |(low, high), p| {
        ([low[0].min(p[0]), low[1].min(p[1])], [high[0].max(p[0]), high[1].max(p[1])])
    });
    if width <= 2.0 * FIT_MARGIN || height <= 2.0 * FIT_MARGIN {
        return Some(FlatView::WORLD);
    }
    let (wide, tall) = ((high[0] - low[0]).max(1e-6), (high[1] - low[1]).max(1e-6));
    let scale = ((width - 2.0 * FIT_MARGIN) / wide).min((height - 2.0 * FIT_MARGIN) / tall);
    let zoom = (scale / flat_scale(width, height)).max(NEAREST).min(closest.min(FARTHEST));
    let middle = [low[0] + (high[0] - low[0]) / 2.0, low[1] + (high[1] - low[1]) / 2.0];
    let view = FlatView { longitude: middle[0] - SHEET_WIDTH / 2.0, latitude: SHEET_NORTH - middle[1], zoom };
    Some(flat_clamp(view, width, height))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn area(mesh: &Mesh) -> f64 {
        mesh.corners.chunks(3).map(|t| {
            let p = |i: usize| [f64::from(t[i].longitude), f64::from(t[i].latitude)];
            cross(p(0), p(1), p(2)) / 2.0
        }).sum()
    }

    #[test]
    fn covers_a_shape_with_a_bay() {
        let ring = [[0.0, 0.0], [10.0, 0.0], [10.0, 10.0], [6.0, 10.0], [6.0, 3.0], [4.0, 3.0], [4.0, 10.0], [0.0, 10.0], [0.0, 0.0]];
        let mesh = Mesh::new(&ring, &[[9, 7]]);
        assert!((area(&mesh) - 86.0).abs() < 1e-3, "{}", area(&mesh));
        assert!(mesh.corners.iter().all(|v| v.country == 7));
        let backwards: Vec<Point> = ring.iter().rev().copied().collect();
        assert!((area(&Mesh::new(&backwards, &[[9, 7]])) - 86.0).abs() < 1e-3);
    }

    #[test]
    fn no_side_is_longer_than_the_limit() {
        let mesh = Mesh::new(&[[-60.0, -20.0], [60.0, -20.0], [60.0, 40.0], [-60.0, 40.0]], &[[4, 0]]);
        for t in mesh.corners.chunks(3) {
            let p = |i: usize| [f64::from(t[i].longitude), f64::from(t[i].latitude)];
            assert!(length(p(0), p(1)).max(length(p(1), p(2))).max(length(p(2), p(0))) <= LONGEST_SIDE + 1e-3);
        }
        assert!((area(&mesh) - 7200.0).abs() < 1.0);
        assert!(mesh.sides.iter().all(|s| (s.to[0] - s.from[0]).hypot(s.to[1] - s.from[1]) <= 3.001));
    }

    #[test]
    fn the_cut_at_the_date_line_is_no_coast() {
        let mesh = Mesh::new(&[[170.0, 60.0], [180.0, 60.0], [180.0, 70.0], [170.0, 70.0]], &[[4, 0]]);
        assert!(mesh.sides.iter().all(|s| !(s.from[0] > 179.9 && s.to[0] > 179.9)));
    }

    #[test]
    fn damaged_outlines_are_left_out() {
        assert!(Mesh::new(&[[0.0, 0.0], [1.0, 1.0]], &[[2, 0]]).corners.is_empty());
        assert!(Mesh::new(&[[0.0, 0.0]], &[[5, 0]]).corners.is_empty());
        assert!(Mesh::new(&[[0.0, 0.0], [f64::NAN, 1.0], [400.0, 2.0], [3.0, 3.0]], &[[4, 0]]).corners.is_empty());
        assert!(Mesh::new(&[[0.0, 0.0], [1.0, 1.0], [2.0, 2.0], [3.0, 3.0]], &[[4, 0]]).corners.is_empty());
    }

    #[test]
    fn finds_the_country_on_top() {
        let outer = [[0.0, 0.0], [20.0, 0.0], [20.0, 20.0], [0.0, 20.0]];
        let inner = [[5.0, 5.0], [6.0, 5.0], [6.0, 6.0], [5.0, 6.0]];
        let mesh = Mesh::new(&[outer, inner].concat(), &[[4, 0], [4, 1]]);
        assert_eq!(mesh.country_at(5.5, 5.5), Some(1));
        assert_eq!(mesh.country_at(12.0, 12.0), Some(0));
        assert_eq!(mesh.country_at(30.0, 5.0), None);
        assert_eq!(mesh.country_at(f64::NAN, 5.0), None);
    }

    #[test]
    fn near_places_share_the_marker_of_the_busiest() {
        let places = [[19.0, 52.0], [19.5, 52.0], [21.0, 52.0], [-74.0, 40.0]];
        assert_eq!(markers(&places, 1.0, true), [0, 0, 2, 3]);
        assert_eq!(markers(&places, 0.1, false), [0, 1, 2, 3]);
        assert_eq!(markers(&[[0.0, 80.0], [4.0, 80.0]], 1.0, false), [0, 0]);
        assert_eq!(markers(&[[0.0, 80.0], [4.0, 80.0]], 1.0, true), [0, 1]);
        assert_eq!(markers(&[[179.9, 0.0], [-179.9, 0.0]], 1.0, false), [0, 0]);
    }

    #[test]
    fn the_flat_map_fills_the_view() {
        assert_eq!(flat_scale(720.0, 284.0), 2.0);
        assert_eq!(flat_scale(0.0, 284.0), 1.0);
        let whole = flat_clamp(FlatView { longitude: 90.0, latitude: -40.0, zoom: 1.0 }, 720.0, 284.0);
        assert_eq!(whole, FlatView::WORLD);
        let near = flat_clamp(FlatView { longitude: 179.0, latitude: 89.0, zoom: 4.0 }, 720.0, 284.0);
        assert_eq!(near, FlatView { longitude: 135.0, latitude: 66.25, zoom: 4.0 });
        assert_eq!(flat_clamp(FlatView { longitude: 0.0, latitude: 0.0, zoom: 1000.0 }, 720.0, 284.0).zoom, 400.0);
        assert_eq!(flat_clamp(FlatView { longitude: 0.0, latitude: 0.0, zoom: 0.1 }, 720.0, 284.0).zoom, 1.0);
    }

    #[test]
    fn fitting_shows_every_place_and_no_more() {
        let europe = [[2.35, 48.86], [13.4, 52.5], [f64::NAN, 3.0], [0.0, 0.0]];
        let view = flat_fit(&europe, 720.0, 284.0, 12.0).unwrap_or(FlatView::WORLD);
        assert!((view.longitude - 7.875).abs() < 1e-9 && (view.latitude - 50.68).abs() < 1e-9);
        assert!(view.zoom > 1.0 && view.zoom <= 12.0);
        assert_eq!(flat_fit(&[[13.4, 52.5]], 720.0, 284.0, 6.0).map(|v| v.zoom), Some(6.0));
        assert_eq!(flat_fit(&[[0.0, 0.0], [200.0, 10.0]], 720.0, 284.0, 12.0), None);
        assert_eq!(flat_fit(&europe, 90.0, 284.0, 12.0), Some(FlatView::WORLD));
    }
}
