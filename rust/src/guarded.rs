
use crate::wire::{Reader, Text};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Data,
    App,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Move,
    Mount,
    Other,
}

const OPEN_SUBFOLDERS: [&[u8]; 2] = [b"/Captures/", b"/detonation/"];

pub struct Places {
    pub data: Vec<Text>,
    pub apps: Vec<Text>,
    pub parents: Vec<Text>,
}

fn is_inside(path: &[u8], folder: &[u8]) -> bool {
    path.strip_prefix(folder).is_some_and(|rest| rest.is_empty() || folder.ends_with(b"/") || rest.starts_with(b"/"))
}

pub fn usable_homes(homes: Vec<Text>) -> Vec<Text> {
    let mut homes: Vec<Text> = homes.into_iter().filter(|home| home.starts_with(b"/") && home.len() > 1).collect();
    homes.sort_unstable();
    homes.dedup();
    homes
}

pub fn joined(parts: &[&[u8]]) -> Text {
    parts.concat().into()
}

impl Places {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let (homes, extensions, app) = (usable_homes(r.list(Reader::text)?), r.list(Reader::text)?, r.text()?);
        if !r.is_empty() {
            return None;
        }
        let own = homes.iter().map(|home| joined(&[home, b"/Library/Application Support/eNGF"]));
        let shared = extensions.iter().map(|id| joined(&[b"/Library/Application Support/", id]));
        Some(Self {
            data: own.chain(shared).collect(),
            apps: vec![app],
            parents: homes.iter().flat_map(|home| [joined(&[home, b"/Library"]), joined(&[home, b"/Library/Application Support"])]).collect(),
        })
    }

    pub fn touched(&self, change: Change, path: &[u8]) -> Option<Place> {
        match change {
            Change::Mount => {
                let hides = |places: &[Text]| places.iter().any(|place| is_inside(place, path) || is_inside(path, place));
                if hides(&self.data) { Some(Place::Data) } else { hides(&self.apps).then_some(Place::App) }
            }
            Change::Move if self.parents.iter().any(|parent| **parent == *path) => Some(Place::Data),
            Change::Move | Change::Other => {
                if let Some(folder) = self.data.iter().find(|folder| is_inside(path, folder)) {
                    let rest = path.strip_prefix(&**folder).unwrap_or_default();
                    return (!OPEN_SUBFOLDERS.iter().any(|open| rest.starts_with(open))).then_some(Place::Data);
                }
                self.apps.iter().any(|app| is_inside(path, app)).then_some(Place::App)
            }
        }
    }

    pub fn first_touched(&self, change: Change, paths: &[&[u8]], is_exact: bool) -> Option<(Place, usize)> {
        let mut found = None;
        for (index, path) in paths.iter().enumerate() {
            match self.touched(change, path) {
                Some(Place::Data) => return Some((Place::Data, index)),
                Some(Place::App) => found = Some((Place::App, index)),
                None => {}
            }
        }
        if found.is_none() && !is_exact && !paths.is_empty() { Some((Place::Data, 0)) } else { found }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_end_at_components() {
        assert!(is_inside(b"/a/b", b"/a") && is_inside(b"/a", b"/a") && is_inside(b"/a", b"/"));
        assert!(!is_inside(b"/ab", b"/a") && !is_inside(b"/", b"/a"));
    }

    #[test]
    fn the_data_counts_before_the_app() {
        let places = Places { data: vec![b"/d"[..].into()], apps: vec![b"/app"[..].into()], parents: vec![] };
        assert_eq!(places.first_touched(Change::Other, &[b"/app/x", b"/d/y"], true), Some((Place::Data, 1)));
        assert_eq!(places.first_touched(Change::Other, &[b"/d/Captures/y"], true), None);
        assert_eq!(places.first_touched(Change::Other, &[b"/x"], false), Some((Place::Data, 0)));
        assert_eq!(places.first_touched(Change::Other, &[], false), None);
    }
}
