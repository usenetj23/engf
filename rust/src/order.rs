
use std::cmp::Ordering;
use std::collections::HashMap;
use std::sync::Arc;

struct Row {
    id: Arc<[u8]>,
    time: f64,
}

#[derive(Default)]
pub struct Order {
    places: HashMap<Arc<[u8]>, u32>,
    rows: Vec<Option<Row>>,
    is_changed: Vec<bool>,
    free: Vec<u32>,
    listed: Vec<u32>,
    changed: Vec<u32>,
    has_removed: bool,
}

impl Order {
    pub fn len(&self) -> usize {
        self.places.len()
    }

    pub fn is_empty(&self) -> bool {
        self.places.is_empty()
    }

    pub fn find(&self, id: &[u8]) -> Option<u32> {
        self.places.get(id).copied()
    }

    pub fn put(&mut self, id: &[u8], time: f64) -> Option<u32> {
        let place = match self.find(id) {
            Some(place) => place,
            None => self.take_place(id)?,
        };
        self.rows.get_mut(place as usize)?.as_mut()?.time = time;
        let is_changed = self.is_changed.get_mut(place as usize)?;
        if !*is_changed {
            *is_changed = true;
            self.changed.push(place);
        }
        Some(place)
    }

    fn take_place(&mut self, id: &[u8]) -> Option<u32> {
        let id: Arc<[u8]> = id.into();
        let row = Some(Row { id: id.clone(), time: 0.0 });
        let place = if let Some(place) = self.free.pop() {
            *self.rows.get_mut(place as usize)? = row;
            place
        } else {
            let place = u32::try_from(self.rows.len()).ok().filter(|place| *place < u32::MAX)?;
            self.rows.push(row);
            self.is_changed.push(false);
            place
        };
        self.places.insert(id, place);
        Some(place)
    }

    pub fn remove(&mut self, id: &[u8]) -> Option<u32> {
        let place = self.places.remove(id)?;
        *self.rows.get_mut(place as usize)? = None;
        self.free.push(place);
        self.has_removed = true;
        Some(place)
    }

    pub fn refresh(&mut self) -> bool {
        if self.changed.is_empty() && !self.has_removed {
            return false;
        }
        let (rows, is_changed) = (&self.rows, &mut self.is_changed);
        let row = |place: u32| rows.get(place as usize).and_then(Option::as_ref);
        let before = |a: u32, b: u32| match (row(a), row(b)) {
            (Some(a), Some(b)) => b.time.total_cmp(&a.time).then_with(|| a.id.cmp(&b.id)),
            _ => Ordering::Equal,
        };
        let mut kept = self.listed.iter().copied().filter(|place| row(*place).is_some() && is_changed.get(*place as usize) == Some(&false)).peekable();
        let mut changed: Vec<u32> = self.changed.iter().copied().filter(|place| row(*place).is_some()).collect();
        changed.sort_unstable_by(|a, b| before(*a, *b));
        let mut merged = Vec::with_capacity(self.places.len());
        for place in changed {
            while let Some(next) = kept.next_if(|next| before(*next, place) == Ordering::Less) {
                merged.push(next);
            }
            merged.push(place);
        }
        merged.extend(kept);
        self.listed = merged;
        for place in self.changed.drain(..) {
            if let Some(flag) = is_changed.get_mut(place as usize) {
                *flag = false;
            }
        }
        self.has_removed = false;
        true
    }

    pub fn listed(&self) -> &[u32] {
        &self.listed
    }

    pub fn changed(&self) -> &[u32] {
        &self.changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(order: &Order) -> Vec<&[u8]> {
        order.listed().iter().filter_map(|p| order.rows.get(*p as usize)?.as_ref().map(|r| &*r.id)).collect()
    }

    #[test]
    fn lists_latest_first_and_settles_ties_by_id() {
        let mut order = Order::default();
        assert!(!order.refresh());
        for (id, time) in [("b", 1.0), ("a", 1.0), ("c", 3.0)] {
            order.put(id.as_bytes(), time);
        }
        assert!(order.refresh() && !order.refresh());
        assert_eq!(ids(&order), [b"c", b"a", b"b"]);
        order.put(b"b", 9.0);
        assert!(order.changed().len() == 1 && order.refresh());
        assert_eq!(ids(&order), [b"b", b"c", b"a"]);
    }

    #[test]
    fn a_freed_place_is_taken_again() {
        let mut order = Order::default();
        for id in [b"a", b"b", b"c"] {
            order.put(id, 1.0);
        }
        order.refresh();
        let place = order.remove(b"b");
        assert_eq!(order.remove(b"b"), None);
        assert_eq!(order.put(b"z", 5.0), place);
        assert_eq!(order.remove(b"z"), place);
        assert_eq!(order.put(b"y", 0.5), place);
        assert!(order.refresh());
        assert_eq!(ids(&order), [b"a", b"c", b"y"]);
        assert_eq!((order.len(), order.find(b"y"), order.find(b"z")), (3, place, None));
        order.remove(b"a");
        assert!(order.refresh());
        assert_eq!(ids(&order), [b"c", b"y"]);
    }

    #[test]
    fn equals_a_full_sort_after_any_changes() {
        let (mut order, mut plain) = (Order::default(), HashMap::new());
        let mut state = 7u64;
        let mut random = |below: u64| {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (state >> 33).checked_rem(below).unwrap_or(0)
        };
        for _ in 0..3_000 {
            for _ in 0..random(9) {
                let id = random(200).to_string();
                if random(5) == 0 {
                    assert_eq!(order.remove(id.as_bytes()).is_some(), plain.remove(&id).is_some());
                } else {
                    let time = f64::from(u32::try_from(random(50)).unwrap_or(0));
                    assert!(order.put(id.as_bytes(), time).is_some());
                    plain.insert(id, time);
                }
            }
            order.refresh();
            let mut expected: Vec<(&String, &f64)> = plain.iter().collect();
            expected.sort_by(|a, b| b.1.total_cmp(a.1).then_with(|| a.0.cmp(b.0)));
            assert_eq!(ids(&order), expected.iter().map(|(id, _)| id.as_bytes()).collect::<Vec<_>>());
        }
    }
}
