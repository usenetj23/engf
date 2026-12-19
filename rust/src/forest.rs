
use std::cmp::Ordering;

pub const WIDTH: usize = 8;
pub type Point = [f64; WIDTH];

const TREES: usize = 100;
const SAMPLE: usize = 256;
const DEPTH: usize = 8;
const SEED: u64 = 0x5EED;
const UNIT: f64 = 9_007_199_254_740_992.0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limits {
    pub score: f64,
    pub watched_score: f64,
    pub extreme_score: f64,
    pub deviation: f64,
    pub extreme_deviation: f64,
    pub volumes: u32,
    pub most: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Outlier {
    pub score: f64,
    pub deviation: f64,
    pub index: u32,
    pub feature: u32,
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[allow(clippy::cast_precision_loss)]
    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / UNIT
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = bound as u64;
        let Some(rest) = u64::MAX.checked_rem(bound) else { return 0 };
        let last = u64::MAX.saturating_sub(rest);
        loop {
            let draw = self.next();
            if draw <= last {
                return usize::try_from(draw.checked_rem(bound).unwrap_or(0)).unwrap_or(0);
            }
        }
    }
}

enum Node {
    Leaf { path: f64 },
    Split { feature: usize, threshold: f64, left: u32, right: u32 },
}

struct Forest {
    nodes: Vec<Node>,
    roots: Vec<u32>,
    normalizer: f64,
}

#[allow(clippy::cast_precision_loss, clippy::approx_constant)]
fn expected_path(count: usize) -> f64 {
    if count <= 1 {
        return 1.0;
    }
    let less = count.saturating_sub(1) as f64;
    2.0 * (less.ln() + 0.577_215_664_9) - 2.0 * less / count as f64
}

fn at(point: &Point, feature: usize) -> f64 {
    point.get(feature).copied().unwrap_or(0.0)
}

impl Forest {
    fn new(points: &[Point]) -> Forest {
        let mut sorted = points.to_vec();
        sorted.sort_unstable_by(|a, b| a.iter().zip(b).map(|(x, y)| x.total_cmp(y)).find(|o| o.is_ne()).unwrap_or(Ordering::Equal));
        let points = sorted.as_slice();
        let mut random = Random(SEED);
        let mut forest = Forest { nodes: Vec::new(), roots: Vec::new(), normalizer: expected_path(SAMPLE.min(points.len())) };
        let mut pool: Vec<Point> = Vec::with_capacity(points.len());
        let mut scratch = Vec::with_capacity(SAMPLE);
        for _ in 0..TREES {
            pool.clear();
            pool.extend_from_slice(points);
            let count = if points.len() > SAMPLE {
                for index in 0..SAMPLE {
                    let pick = index.saturating_add(random.below(pool.len().saturating_sub(index)));
                    if pick < pool.len() {
                        pool.swap(index, pick);
                    }
                }
                SAMPLE
            } else {
                points.len()
            };
            let root = forest.grow(pool.get_mut(..count).unwrap_or(&mut []), 0, &mut random, &mut scratch);
            forest.roots.push(root);
        }
        forest
    }

    fn push(&mut self, node: Node) -> u32 {
        self.nodes.push(node);
        u32::try_from(self.nodes.len().saturating_sub(1)).unwrap_or(0)
    }

    fn grow(&mut self, points: &mut [Point], depth: usize, random: &mut Random, scratch: &mut Vec<Point>) -> u32 {
        let leaf = Node::Leaf { path: expected_path(points.len()) };
        let Some(first) = points.first().copied().filter(|_| points.len() > 1 && depth < DEPTH) else { return self.push(leaf) };
        let (mut low, mut high) = (first, first);
        for point in points.iter() {
            for ((value, low), high) in point.iter().zip(&mut low).zip(&mut high) {
                if value < low {
                    *low = *value;
                }
                if value > high {
                    *high = *value;
                }
            }
        }
        let mut differing = [0; WIDTH];
        let mut count = 0usize;
        for (feature, (low, high)) in low.iter().zip(&high).enumerate() {
            if low < high {
                if let Some(slot) = differing.get_mut(count) {
                    *slot = feature;
                }
                count = count.saturating_add(1);
            }
        }
        if count == 0 {
            return self.push(leaf);
        }
        let feature = differing.get(random.below(count)).copied().unwrap_or(0);
        let threshold = at(&low, feature) + (at(&high, feature) - at(&low, feature)) * random.unit();
        scratch.clear();
        scratch.extend(points.iter().filter(|p| at(p, feature) >= threshold));
        let below = points.len().saturating_sub(scratch.len());
        if below == 0 || scratch.is_empty() {
            return self.push(leaf);
        }
        let mut next = 0usize;
        for from in 0..points.len() {
            let Some(point) = points.get(from).copied() else { continue };
            if at(&point, feature) < threshold {
                if let Some(slot) = points.get_mut(next) {
                    *slot = point;
                }
                next = next.saturating_add(1);
            }
        }
        let Some((left, right)) = points.split_at_mut_checked(below) else { return self.push(leaf) };
        for (slot, point) in right.iter_mut().zip(scratch.iter()) {
            *slot = *point;
        }
        let deeper = depth.saturating_add(1);
        let left = self.grow(left, deeper, random, scratch);
        let right = self.grow(right, deeper, random, scratch);
        self.push(Node::Split { feature, threshold, left, right })
    }

    #[allow(clippy::cast_precision_loss)]
    fn score(&self, point: &Point) -> f64 {
        let total: f64 = self.roots.iter().map(|root| {
            let (mut node, mut depth) = (*root, 0.0);
            loop {
                match self.nodes.get(node as usize) {
                    Some(Node::Split { feature, threshold, left, right }) => {
                        node = if at(point, *feature) < *threshold { *left } else { *right };
                        depth += 1.0;
                    }
                    Some(Node::Leaf { path }) => return depth + path,
                    None => return depth,
                }
            }
        }).fold(0.0, |sum, path| sum + path);
        2f64.powf(-(total / self.roots.len() as f64) / self.normalizer)
    }
}

struct Population {
    middles: Point,
    scales: Point,
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    let middle = values.len() / 2;
    let upper = values.get(middle).copied().unwrap_or(0.0);
    if values.len() % 2 == 1 { upper } else { (values.get(middle.wrapping_sub(1)).copied().unwrap_or(0.0) + upper) / 2.0 }
}

impl Population {
    #[allow(clippy::cast_precision_loss)]
    fn new(points: &[Point]) -> Population {
        let (mut middles, mut scales) = ([0.0; WIDTH], [0.0; WIDTH]);
        for (feature, (middle, scale)) in middles.iter_mut().zip(&mut scales).enumerate() {
            let mut values: Vec<f64> = points.iter().map(|point| at(point, feature)).collect();
            *middle = median(&mut values);
            let away = |point: &Point| (at(point, feature) - *middle).abs();
            let mean = points.iter().map(away).fold(0.0, |sum, value| sum + value) / points.len() as f64;
            values.clear();
            values.extend(points.iter().map(away));
            let usual = median(&mut values);
            *scale = if usual > 0.0 { usual } else { mean };
        }
        Population { middles, scales }
    }

    fn furthest(&self, point: &Point, threshold: f64, among: u32) -> Option<(u32, f64)> {
        let mut furthest: Option<(u32, f64)> = None;
        for (feature, ((value, middle), scale)) in (0u32..).zip(point.iter().zip(&self.middles).zip(&self.scales)) {
            if *scale <= 1e-9 || among >> feature & 1 == 0 {
                continue;
            }
            let away = (0.6745 * (value - middle) / scale).abs();
            if away >= threshold && furthest.is_none_or(|(_, most)| away > most) {
                furthest = Some((feature, away));
            }
        }
        furthest
    }
}

pub fn outliers(points: &[Point], watched: &[bool], limits: &Limits) -> Vec<Outlier> {
    if points.is_empty() || points.iter().flatten().any(|value| !value.is_finite()) {
        return Vec::new();
    }
    let (forest, population) = (Forest::new(points), Population::new(points));
    let mut found: Vec<Outlier> = (0u32..).zip(points).filter_map(|(index, point)| {
        let score = forest.score(point);
        if score < limits.extreme_score {
            return None;
        }
        let floor = if watched.get(index as usize) == Some(&true) { limits.watched_score } else { limits.score };
        let (feature, deviation) = population.furthest(point, limits.extreme_deviation, limits.volumes)
            .or_else(|| if score >= floor { population.furthest(point, limits.deviation, u32::MAX) } else { None })?;
        Some(Outlier { score, deviation, index, feature })
    }).collect();
    found.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(Ordering::Equal).then(a.index.cmp(&b.index)));
    found.truncate(limits.most as usize);
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits { score: 0.65, watched_score: 0.6, extreme_score: 0.6, deviation: 3.5, extreme_deviation: 8.0, volumes: 0b101_1111, most: 5 };

    fn usual(count: usize) -> Vec<Point> {
        let mut random = Random(3);
        (0..count).map(|_| [8.0 + random.unit(), 9.0 + random.unit(), 1.0 + random.unit(), 2.0, 3.0 + random.unit(), 0.0068, 7.0 + random.unit(), 0.2]).collect()
    }

    #[test]
    fn finds_the_one_that_differs_and_nothing_in_a_usual_day() {
        for count in [40, 256, 700] {
            let mut points = usual(count);
            assert!(outliers(&points, &[], &LIMITS).is_empty());
            points[17] = [22.0, 1.0, 9.0, 8.0, 12.0, 0.5, 21.0, 1.0];
            let found = outliers(&points, &[], &LIMITS);
            assert_eq!(found.iter().map(|o| o.index).collect::<Vec<_>>(), [17]);
            assert_eq!(found, outliers(&points, &[], &LIMITS));
        }
    }

    #[test]
    fn the_order_of_the_connections_changes_nothing() {
        let mut points = usual(700);
        points[17] = [22.0, 1.0, 9.0, 8.0, 12.0, 0.5, 21.0, 1.0];
        points[402] = [8.5, 9.5, 1.5, 2.0, 3.5, 0.0068, 7.5, 9.0];
        let scores = |points: &[Point]| {
            let forest = Forest::new(points);
            points.iter().map(|point| forest.score(point).to_bits()).collect::<Vec<_>>()
        };
        let forward = scores(&points);
        let reversed: Vec<Point> = points.iter().rev().copied().collect();
        let mut backward = scores(&reversed);
        backward.reverse();
        assert_eq!(forward, backward);
        let found = |points: &[Point]| outliers(points, &[], &LIMITS).iter().map(|o| points[o.index as usize][0].to_bits()).collect::<Vec<_>>();
        assert_eq!(found(&points), found(&reversed));
    }

    #[test]
    fn strange_input_is_no_finding() {
        assert!(outliers(&[], &[], &LIMITS).is_empty());
        assert!(outliers(&[[1.0; WIDTH]; 50], &[true], &LIMITS).is_empty());
        let mut points = usual(50);
        points[3][2] = f64::NAN;
        assert!(outliers(&points, &[], &LIMITS).is_empty());
        points[3][2] = 1e300;
        assert!(outliers(&points, &[], &Limits { most: 0, ..LIMITS }).is_empty());
    }
}
