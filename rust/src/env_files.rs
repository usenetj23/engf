
use crate::guarded::joined;
use crate::key_shapes::Kinds;
use crate::wire::{Reader, Text};
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};

pub const MOST_FILES: usize = 1024;
const MOST_IN_HOME: usize = 512;
const MOST_IN_FOLDER: usize = 16;
const MOST_WAITING: usize = 4096;
pub const MOST_FOLDERS: usize = 60_000;
const MOST_FOUND: usize = 4096;
const MOST_FOUND_IN_FOLDER: usize = 64;
const MOST_FOLDERS_A_MINUTE: usize = 20_000;
const DEPTH: usize = 8;
const LONGEST: usize = 1024;

const PATTERNS: [&[u8]; 6] = [b"example", b"sample", b"template", b"dist", b"tmpl", b"defaults"];
const NOT_IN_HOME: [&[u8]; 6] = [b"Library", b"Applications", b"Movies", b"Music", b"Pictures", b"Public"];
const NOWHERE: [&[u8]; 7] = [b"node_modules", b"bower_components", b"venv", b"site-packages", b"__pycache__", b"DerivedData", b"Pods"];
const BUNDLES: [&[u8]; 6] = [b".app", b".framework", b".bundle", b".xcodeproj", b".xcassets", b".photoslibrary"];

pub fn is_env_name(name: &[u8]) -> bool {
    let Some((start, rest)) = name.split_at_checked(4) else { return false };
    if !start.eq_ignore_ascii_case(b".env") {
        return false;
    }
    let is_pattern = |part: &[u8]| PATTERNS.iter().any(|pattern| pattern.eq_ignore_ascii_case(part));
    rest.is_empty() || rest.strip_prefix(b".").is_some_and(|rest| !rest.is_empty() && !rest.split(|byte| *byte == b'.').any(is_pattern))
}

fn is_searched(name: &[u8], depth: usize) -> bool {
    depth <= DEPTH
        && !name.is_empty()
        && !name.starts_with(b".")
        && !(depth == 1 && NOT_IN_HOME.contains(&name))
        && !NOWHERE.contains(&name)
        && !BUNDLES.iter().any(|end| name.ends_with(end))
}

fn below<'a>(path: &'a [u8], folder: &[u8]) -> Option<&'a [u8]> {
    path.strip_prefix(folder)?.strip_prefix(b"/")
}

pub fn is_within(path: &[u8], place: &[u8]) -> bool {
    path == place || below(path, place).is_some()
}

pub fn is_less_than_a_home(place: &[u8], homes: &[Home]) -> bool {
    place.len() > 1 && !place.ends_with(b"/") && !homes.iter().any(|home| is_within(&home.path, place))
}

fn parent(path: &[u8]) -> &[u8] {
    path.iter().rposition(|byte| *byte == b'/').and_then(|end| path.get(..end)).unwrap_or_default()
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Stamp {
    pub device: u64,
    pub number: u64,
    pub size: i64,
    pub seconds: i64,
    pub nanoseconds: i64,
    pub owner: u64,
}

pub struct Home {
    pub path: Text,
    pub device: u64,
    pub owner: u64,
}

impl Home {
    pub fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { path: r.text()?, device: r.u64()?, owner: r.u64()? })
    }

    fn holds(&self, path: &[u8]) -> bool {
        below(path, &self.path).is_some()
    }
}

#[derive(Clone)]
pub struct Entry {
    pub stamp: Stamp,
    pub kinds: Kinds,
    pub place: Text,
    home: Text,
}

#[derive(Default)]
pub struct EnvFiles {
    homes: Vec<Home>,
    known: BTreeMap<Text, Entry>,
    places: BTreeMap<Text, Text>,
    waiting: BTreeSet<Text>,
    has_lost: bool,
    was_cut: bool,
    minute: f64,
    spent: usize,
}

impl EnvFiles {
    pub fn set_homes(&mut self, homes: Vec<Home>) {
        self.homes = homes.into_iter().filter(|home| home.path.starts_with(b"/") && home.path.len() > 1).collect();
        self.homes.sort_by(|a, b| a.path.cmp(&b.path));
        self.homes.dedup_by(|a, b| a.path == b.path);
        let homes = &self.homes;
        self.known.retain(|_, entry| homes.iter().any(|home| home.path == entry.home));
        self.waiting.retain(|path| homes.iter().any(|home| home.holds(path)));
        self.places.retain(|path, _| homes.iter().any(|home| home.holds(path)));
        if homes.is_empty() {
            (self.has_lost, self.was_cut) = (false, false);
        }
    }

    pub fn homes(&self) -> &[Home] {
        &self.homes
    }

    fn home(&self, path: &[u8]) -> Option<&Home> {
        self.homes.iter().filter(|home| home.holds(path)).max_by_key(|home| home.path.len())
    }

    fn depth(&self, path: &[u8]) -> Option<usize> {
        let mut depth = 0_usize;
        let mut names = below(path, &self.home(path)?.path)?.split(|byte| *byte == b'/').peekable();
        while let Some(name) = names.next() {
            if names.peek().is_some() {
                depth = depth.saturating_add(1);
                if !is_searched(name, depth) {
                    return None;
                }
            }
        }
        Some(depth)
    }

    pub fn is_wanted(&self, path: &[u8]) -> bool {
        path.len() <= LONGEST && path.rsplit(|byte| *byte == b'/').next().is_some_and(is_env_name) && self.depth(path).is_some()
    }

    pub fn searched_depth(&self, path: &[u8]) -> Option<usize> {
        if path.len() >= LONGEST {
            return None;
        }
        if self.homes.iter().any(|home| *home.path == *path) {
            return Some(0);
        }
        let depth = self.depth(path)?.saturating_add(1);
        is_searched(path.rsplit(|byte| *byte == b'/').next()?, depth).then_some(depth)
    }

    pub fn is_elsewhere(&self, path: &[u8], mounts: &[Text]) -> bool {
        mounts.iter().map(|mount| mount.strip_prefix(b"/System/Volumes/Data").filter(|rest| rest.len() > 1).unwrap_or(mount)).any(|mount| {
            is_within(path, mount) && !self.homes.iter().any(|home| is_within(&home.path, mount))
        })
    }

    pub fn folders_around<'a>(&self, path: &'a [u8]) -> Vec<&'a [u8]> {
        let home = self.home(path);
        let mut folders = Vec::new();
        let mut folder = parent(path);
        while home.map_or_else(|| folder.iter().filter(|byte| **byte == b'/').count() > 2, |home| home.holds(folder)) {
            folders.push(folder);
            folder = parent(folder);
        }
        folders
    }

    pub fn note(&mut self, path: &[u8], stamp: Stamp, kinds: Kinds, project: Option<&[u8]>) -> bool {
        let known = self.known.get(path);
        let home = known.map_or_else(|| self.home(path).filter(|_| self.is_wanted(path)), |known| self.homes.iter().find(|home| home.path == known.home));
        let Some(home) = home.filter(|home| kinds != 0 && home.device == stamp.device && home.owner == stamp.owner) else { return self.forget(path) };
        let around = self.folders_around(path);
        let found = project.filter(|project| around.contains(project)).or_else(|| around.first().copied()).unwrap_or(path);
        let place = known.map(|known| &known.place).or_else(|| self.places.get(path)).map(|place| &**place).filter(|place| is_within(path, place) && is_within(place, found)).unwrap_or(found);
        let entry = Entry { stamp, kinds, place: place.into(), home: home.path.clone() };
        if let Some(known) = self.known.get_mut(path) {
            *known = entry;
            return false;
        }
        if !self.has_room(path) {
            if self.waiting.len() < MOST_WAITING || self.waiting.contains(path) {
                self.waiting.insert(path.into());
            } else {
                self.has_lost = true;
            }
            return false;
        }
        self.waiting.remove(path);
        self.places.remove(path);
        self.known.insert(path.into(), entry);
        true
    }

    fn has_room(&self, path: &[u8]) -> bool {
        let home = self.home(path).map(|home| &home.path);
        let count = |is_counted: &dyn Fn(&Text, &Entry) -> bool| self.known.iter().filter(|(path, entry)| is_counted(path, entry)).count();
        self.known.len() < MOST_FILES
            && count(&|_, entry| Some(&entry.home) == home) < MOST_IN_HOME
            && count(&|other, _| parent(other) == parent(path)) < MOST_IN_FOLDER
    }

    pub fn forget(&mut self, path: &[u8]) -> bool {
        self.waiting.remove(path);
        let Some(entry) = self.known.remove(path) else { return false };
        if self.places.len() < MOST_WAITING {
            self.places.insert(path.into(), entry.place);
        }
        true
    }

    pub fn take_ready(&mut self) -> Option<Text> {
        if self.waiting.is_empty() || self.known.len() >= MOST_FILES {
            return None;
        }
        let ready = self.waiting.iter().find(|path| self.has_room(path))?.clone();
        self.waiting.remove(&ready);
        Some(ready)
    }

    pub fn searched(&mut self, is_cut: Option<bool>) {
        match is_cut {
            None => self.has_lost = false,
            Some(is_cut) => self.was_cut = is_cut,
        }
    }

    pub fn misses_files(&self) -> bool {
        self.has_lost || self.was_cut || !self.waiting.is_empty()
    }

    pub fn allowance(&mut self, now: f64) -> usize {
        if now - self.minute >= 60.0 || now < self.minute {
            (self.minute, self.spent) = (now, 0);
        }
        MOST_FOLDERS_A_MINUTE.saturating_sub(self.spent)
    }

    pub fn spend(&mut self, folders: usize) {
        self.spent = self.spent.saturating_add(folders);
    }

    pub fn find(&self, path: &[u8]) -> Option<&Entry> {
        self.known.get(path)
    }

    pub fn paths<'a>(&'a self, folder: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
        self.known.keys().map(|path| &**path).filter(move |path| folder.is_empty() || is_within(path, folder))
    }

    pub fn folders<'a>(&'a self, folder: &'a [u8]) -> BTreeSet<&'a [u8]> {
        self.paths(folder).flat_map(|path| self.folders_around(path)).collect()
    }

    pub fn follow(&mut self, from: &[u8], to: &[u8]) -> bool {
        if from == to {
            return true;
        }
        let mut moved: Vec<(Text, Entry)> = Vec::new();
        for (path, entry) in &self.known {
            let Some(rest) = below(path, from) else { continue };
            let new = joined(&[to, b"/", rest]);
            if new.len() > LONGEST {
                return false;
            }
            let place = match below(&entry.place, from) {
                Some(rest) => joined(&[to, b"/", rest]),
                None if *entry.place == *from => to.into(),
                None if is_within(&new, &entry.place) => entry.place.clone(),
                None => parent(&new).into(),
            };
            moved.push((new, Entry { place, ..entry.clone() }));
        }
        let files: HashSet<(u64, u64)> = moved.iter().map(|(_, entry)| (entry.stamp.device, entry.stamp.number)).collect();
        self.known.retain(|path, entry| is_within(path, from) || !files.contains(&(entry.stamp.device, entry.stamp.number)));
        for (path, entry) in moved {
            self.known.entry(path).and_modify(|there| there.kinds |= entry.kinds).or_insert(entry);
        }
        true
    }
}

pub struct Walk {
    waiting: VecDeque<(Text, usize)>,
    current: Option<(Text, usize)>,
    in_current: usize,
    elsewhere: HashSet<Text>,
    seen: usize,
    most: usize,
    pub found: Vec<Text>,
    pub is_cut: bool,
}

impl Walk {
    pub fn new(files: &EnvFiles, folders: &[Text], mounts: &[Text], most: usize) -> Self {
        let most = most.min(MOST_FOLDERS);
        let mut waiting: VecDeque<(Text, usize)> = VecDeque::new();
        let mut is_cut = false;
        for folder in folders {
            let is_covered = folders.iter().any(|other| below(folder, other).is_some()) || waiting.iter().any(|(known, _)| known == folder);
            if is_covered || files.is_elsewhere(folder, mounts) {
                continue;
            }
            let Some(depth) = files.searched_depth(folder) else { continue };
            if waiting.len() >= most {
                is_cut = true;
                break;
            }
            waiting.push_back((folder.clone(), depth));
        }
        let elsewhere = mounts.iter().map(|mount| mount.strip_prefix(b"/System/Volumes/Data").unwrap_or(mount).into()).collect();
        Self { seen: waiting.len(), waiting, current: None, in_current: 0, elsewhere, most, found: vec![], is_cut }
    }

    pub fn next_folder(&mut self) -> Option<&[u8]> {
        self.current = self.waiting.pop_front();
        self.in_current = 0;
        self.current.as_ref().map(|(folder, _)| &**folder)
    }

    pub fn entry(&mut self, name: &[u8], is_folder: bool) {
        let Some((folder, depth)) = &self.current else { return };
        if !is_folder {
            if !is_env_name(name) {
                return;
            }
            let path = joined(&[folder, b"/", name]);
            if self.found.len() >= MOST_FOUND || self.in_current >= MOST_FOUND_IN_FOLDER || path.len() > LONGEST {
                self.is_cut = true;
                return;
            }
            self.in_current = self.in_current.saturating_add(1);
            self.found.push(path);
            return;
        }
        let depth = depth.saturating_add(1);
        if !is_searched(name, depth) {
            return;
        }
        if self.seen >= self.most {
            self.is_cut = true;
            return;
        }
        let path = joined(&[folder, b"/", name]);
        if path.len() < LONGEST && !self.elsewhere.contains(&path) {
            self.seen = self.seen.saturating_add(1);
            self.waiting.push_back((path, depth));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANN: &[u8] = b"/Users/ann";

    #[test]
    fn a_whole_home_is_no_place() {
        let homes = [home(ANN)];
        assert!(is_less_than_a_home(b"/Users/ann/.env", &homes) && is_less_than_a_home(b"/Users/ann/p", &homes));
        for place in [ANN, b"/Users/ann/", b"/Users", b"/", b""] {
            assert!(!is_less_than_a_home(place, &homes));
        }
    }

    fn home(path: &[u8]) -> Home {
        Home { path: path.into(), device: 0, owner: 0 }
    }

    fn files() -> EnvFiles {
        let mut files = EnvFiles::default();
        files.set_homes(vec![home(ANN)]);
        files
    }

    fn stamp(number: u64) -> Stamp {
        Stamp { number, ..Stamp::default() }
    }

    fn paths(files: &EnvFiles) -> Vec<&str> {
        files.paths(b"").map(|path| std::str::from_utf8(path).unwrap()).collect()
    }

    fn place<'a>(files: &'a EnvFiles, path: &str) -> &'a str {
        std::str::from_utf8(&files.find(path.as_bytes()).unwrap().place).unwrap()
    }

    fn walk(files: &EnvFiles, folders: &[&[u8]], mounts: &[&[u8]], most: usize) -> Walk {
        let texts = |list: &[&[u8]]| list.iter().map(|text| Text::from(*text)).collect::<Vec<_>>();
        Walk::new(files, &texts(folders), &texts(mounts), most)
    }

    #[test]
    fn names_of_real_files_and_of_patterns() {
        for name in [".env", ".env.local", ".env.production", ".env.production.local", ".env.test", ".ENV", ".Env.Local"] {
            assert!(is_env_name(name.as_bytes()), "{name}");
        }
        for name in [
            ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.tmpl", ".env.defaults", ".env.local.example", ".ENV.Example", ".env.", ".envrc",
            ".environment", "env", "x.env", "",
        ] {
            assert!(!is_env_name(name.as_bytes()), "{name}");
        }
    }

    #[test]
    fn where_a_search_goes() {
        let files = files();
        for path in ["/Users/ann/.env", "/Users/ann/projects/shop/.env.local", "/Users/ann/a/b/c/d/e/f/g/h/.env", "/Users/ann/x/Library/.env"] {
            assert!(files.is_wanted(path.as_bytes()), "{path}");
        }
        for path in [
            "/Users/ann/Library/x/.env", "/Users/ann/.cache/.env", "/Users/ann/p/node_modules/m/.env", "/Users/ann/a/b/c/d/e/f/g/h/i/.env", "/Users/bob/.env",
            "/Users/annabel/.env", "/Users/ann/p/A.app/Contents/.env", "/Users/ann/p/.env.example", "/Users/ann//.env", ".env", "",
        ] {
            assert!(!files.is_wanted(path.as_bytes()), "{path}");
        }
        assert_eq!(files.searched_depth(ANN), Some(0));
        assert_eq!(files.searched_depth(b"/Users/ann/p/shop"), Some(2));
        assert_eq!(files.searched_depth(b"/Users/ann/Library"), None);
        assert!(!files.is_wanted(&[&b"/Users/ann/"[..], &[b'a'; LONGEST], b"/.env"].concat()));
        assert_eq!(files.searched_depth(&[&b"/Users/ann/"[..], &[b'a'; LONGEST]].concat()), None);
    }

    #[test]
    fn a_file_belongs_to_its_repository_or_its_folder_never_to_a_whole_home() {
        let api = b"/Users/ann/p/shop/apps/api/.env";
        let around = [&b"/Users/ann/p/shop/apps/api"[..], b"/Users/ann/p/shop/apps", b"/Users/ann/p/shop", b"/Users/ann/p"];
        assert_eq!(files().folders_around(api), around);
        assert_eq!(files().folders_around(b"/private/tmp/x/y/.env"), [&b"/private/tmp/x/y"[..], b"/private/tmp/x"]);
        for (project, expected) in [(&b"/Users/ann/p/shop"[..], "/Users/ann/p/shop"), (ANN, "/Users/ann/p/shop/apps/api"), (b"/etc", "/Users/ann/p/shop/apps/api")] {
            let mut files = files();
            assert!(files.note(api, Stamp::default(), 1, Some(project)));
            assert_eq!(place(&files, "/Users/ann/p/shop/apps/api/.env"), expected);
        }
        let mut files = files();
        assert!(files.note(b"/Users/ann/.env", Stamp::default(), 1, None));
        assert_eq!(place(&files, "/Users/ann/.env"), "/Users/ann/.env");
    }

    #[test]
    fn a_repository_made_around_a_known_file_does_not_widen_its_project() {
        let mut files = files();
        files.note(b"/Users/ann/p/shop/.env", Stamp::default(), 1, None);
        files.note(b"/Users/ann/p/shop/.env", stamp(2), 1, Some(b"/Users/ann/p"));
        assert_eq!(place(&files, "/Users/ann/p/shop/.env"), "/Users/ann/p/shop");
        files.note(b"/Users/ann/q/a/b/.env", Stamp::default(), 1, Some(b"/Users/ann/q"));
        files.note(b"/Users/ann/q/a/b/.env", Stamp::default(), 1, Some(b"/Users/ann/q/a"));
        assert_eq!(place(&files, "/Users/ann/q/a/b/.env"), "/Users/ann/q/a");
    }

    #[test]
    fn a_file_emptied_and_filled_again_stays_in_its_project() {
        let mut files = files();
        let path = b"/Users/ann/p/shop/.env";
        assert!(files.note(path, stamp(1), 1, None) && files.note(path, stamp(1), 0, None));
        assert!(files.note(path, stamp(1), 1, Some(b"/Users/ann/p")));
        assert_eq!(place(&files, "/Users/ann/p/shop/.env"), "/Users/ann/p/shop");
        assert!(files.forget(path) && files.note(path, stamp(2), 1, Some(b"/Users/ann/p")));
        assert_eq!(place(&files, "/Users/ann/p/shop/.env"), "/Users/ann/p/shop");
        files.forget(path);
        files.set_homes(vec![]);
        files.set_homes(vec![home(ANN)]);
        assert!(files.note(path, stamp(2), 1, Some(b"/Users/ann/p")));
        assert_eq!(place(&files, "/Users/ann/p/shop/.env"), "/Users/ann/p");
    }

    #[test]
    fn a_file_of_another_user_or_volume_is_nobodys() {
        let mut files = files();
        for stamp in [Stamp { owner: 501, ..stamp(1) }, Stamp { device: 9, ..stamp(1) }] {
            assert!(!files.note(b"/Users/ann/p/.env", stamp, 1, None) && paths(&files).is_empty());
        }
        assert!(files.note(b"/Users/ann/p/.env", stamp(1), 1, None));
        assert!(files.note(b"/Users/ann/p/.env", Stamp { owner: 501, ..stamp(1) }, 1, None) && paths(&files).is_empty());
    }

    #[test]
    fn a_heap_of_files_leaves_room_for_others_and_is_told() {
        let mut files = files();
        files.set_homes(vec![home(ANN), home(b"/Users/bob"), home(b"/Users/cat")]);
        let path = |home: &str, n: usize| format!("/Users/{home}/p{n}/.env").into_bytes();
        assert!(!files.note(&path("ann", 0), Stamp::default(), 0, None) && !files.misses_files());
        for n in 0..MOST_IN_FOLDER {
            assert!(files.note(format!("/Users/ann/heap/.env.{n}").as_bytes(), Stamp::default(), 1, None));
        }
        assert!(!files.note(b"/Users/ann/heap/.env.more", Stamp::default(), 1, None) && files.misses_files());
        files.forget(b"/Users/ann/heap/.env.more");
        assert!(!files.misses_files());
        for n in MOST_IN_FOLDER..MOST_IN_HOME {
            assert!(files.note(&path("ann", n), Stamp::default(), 1, None));
        }
        assert!(!files.note(&path("ann", 1), Stamp::default(), 1, None) && files.misses_files() && files.take_ready().is_none());
        for n in 0..MOST_IN_HOME {
            assert!(files.note(&path("bob", n), Stamp::default(), 1, None));
        }
        assert!(!files.note(&path("cat", 1), Stamp::default(), 1, None));
        assert_eq!(paths(&files).len(), MOST_FILES);
        assert!(files.note(&path("ann", 20), Stamp::default(), 0, None));
        assert_eq!(files.take_ready().as_deref(), Some(&path("ann", 1)[..]));
        assert!(files.note(&path("ann", 1), Stamp::default(), 1, None) && files.misses_files());
        files.set_homes(vec![home(ANN)]);
        assert!(!files.misses_files() && paths(&files).len() == MOST_IN_HOME);
    }

    #[test]
    fn a_search_that_was_cut_is_told_until_one_was_not() {
        let mut files = files();
        files.searched(Some(true));
        assert!(files.misses_files());
        files.searched(None);
        assert!(files.misses_files());
        files.searched(Some(false));
        assert!(!files.misses_files());
    }

    #[test]
    fn the_files_of_homes_that_stay_are_kept() {
        let mut files = files();
        files.note(b"/Users/ann/p/.env", stamp(1), 1, None);
        files.set_homes(vec![home(b"/Users/bob"), home(ANN), home(ANN), home(b"/"), home(b"x")]);
        assert_eq!(paths(&files), ["/Users/ann/p/.env"]);
        assert_eq!(files.homes.len(), 2);
        files.set_homes(vec![home(b"/Users/bob")]);
        assert!(paths(&files).is_empty());
    }

    #[test]
    fn a_moved_folder_is_followed_into_places_no_search_goes() {
        let mut files = files();
        files.note(b"/Users/ann/p/shop/apps/api/.env", stamp(1), 1, Some(b"/Users/ann/p/shop"));
        files.note(b"/Users/ann/p/other/.env", stamp(2), 1, None);
        assert_eq!(files.folders(b"").len(), 5);
        assert!(files.follow(b"/Users/ann/p/shop", b"/Users/ann/Library/x"));
        assert_eq!(paths(&files), ["/Users/ann/Library/x/apps/api/.env", "/Users/ann/p/other/.env", "/Users/ann/p/shop/apps/api/.env"]);
        assert_eq!(place(&files, "/Users/ann/Library/x/apps/api/.env"), "/Users/ann/Library/x");
        assert!(files.folders(b"").contains(&b"/Users/ann/Library/x"[..]));
        assert!(files.follow(b"/Users/ann/Library/x", b"/Users/Shared/x"));
        assert_eq!(paths(&files), ["/Users/Shared/x/apps/api/.env", "/Users/ann/Library/x/apps/api/.env", "/Users/ann/p/other/.env"]);
        files.note(b"/Users/Shared/x/apps/api/.env", stamp(1), 1, None);
        assert!(files.find(b"/Users/Shared/x/apps/api/.env").is_some());
        assert_eq!(place(&files, "/Users/Shared/x/apps/api/.env"), "/Users/Shared/x/apps/api");
        files.note(b"/Users/ann/q/a/.env", stamp(3), 1, Some(b"/Users/ann/q"));
        assert!(files.follow(b"/Users/ann/q/a", b"/Users/ann/q/b") && place(&files, "/Users/ann/q/b/.env") == "/Users/ann/q");
        assert!(files.follow(b"/Users/ann/q/b", b"/Users/ann/r") && place(&files, "/Users/ann/r/.env") == "/Users/ann/r");
        assert!(!files.follow(b"/Users/ann/q", &[b'a'; LONGEST]));
    }

    #[test]
    fn folders_that_change_places_keep_both_files() {
        let mut files = files();
        files.note(b"/Users/ann/a/.env", stamp(1), 1, None);
        files.note(b"/Users/ann/b/.env", stamp(2), 2, None);
        files.note(b"/Users/ann/b/.env.local", stamp(3), 2, None);
        assert!(files.follow(b"/Users/ann/a", b"/Users/ann/b") && files.follow(b"/Users/ann/b", b"/Users/ann/a"));
        assert_eq!(paths(&files), ["/Users/ann/a/.env", "/Users/ann/a/.env.local", "/Users/ann/b/.env", "/Users/ann/b/.env.local"]);
        assert_eq!(files.find(b"/Users/ann/a/.env").unwrap().kinds, 3);
    }

    #[test]
    fn another_volume_is_known_before_it_is_touched() {
        let files = files();
        let mounts = [&b"/"[..], b"/System/Volumes/Data", b"/Users/ann/server", b"/System/Volumes/Data/Users/ann/disk", b"/Volumes/x"].map(Text::from);
        for path in ["/Users/ann/server/p/.env", "/Users/ann/server", "/Users/ann/disk/.env", "/Volumes/x/.env"] {
            assert!(files.is_elsewhere(path.as_bytes(), &mounts), "{path}");
        }
        for path in ["/Users/ann/p/.env", "/Users/ann/serverx/.env", "/Users/ann", "/Users/Shared/.env"] {
            assert!(!files.is_elsewhere(path.as_bytes(), &mounts), "{path}");
        }
        assert!(!files.is_elsewhere(b"/Users/ann/p", &[ANN.into()]));
    }

    #[test]
    fn a_walk_goes_folder_by_folder_and_stays_on_the_volume() {
        let files = files();
        let mut walk = walk(&files, &[ANN], &[b"/Users/ann/server", b"/System/Volumes/Data/Users/ann/disk"], MOST_FOLDERS);
        assert_eq!(walk.next_folder(), Some(ANN));
        for name in ["Library", "p", "server", "disk", ".git"] {
            walk.entry(name.as_bytes(), true);
        }
        walk.entry(b".env", false);
        walk.entry(b".env", true);
        assert_eq!(walk.next_folder(), Some(&b"/Users/ann/p"[..]));
        walk.entry(b".env.example", false);
        walk.entry(b".env.local", false);
        assert_eq!(walk.next_folder(), None);
        walk.entry(b".env", false);
        assert_eq!(walk.found, [Text::from(&b"/Users/ann/.env"[..]), Text::from(&b"/Users/ann/p/.env.local"[..])]);
        assert!(!walk.is_cut);
    }

    #[test]
    fn a_walk_through_some_folders_only() {
        let files = files();
        let long = [&b"/Users/ann/"[..], &[b'a'; LONGEST]].concat();
        let folders = [&long, &b"/Users/ann/p"[..], b"/Users/ann/p/shop", b"/Users/ann/Library/x", b"/etc", b"/Users/ann/p", b"/Users/ann/server/x"];
        let mut walk = walk(&files, &folders, &[b"/Users/ann/server", b"/", ANN], MOST_FOLDERS);
        assert_eq!(walk.next_folder(), Some(&b"/Users/ann/p"[..]));
        assert_eq!(walk.next_folder(), None);
    }

    #[test]
    fn a_walk_is_bounded_and_says_so() {
        let files = files();
        let mut wide = walk(&files, &[ANN], &[], usize::MAX);
        wide.next_folder();
        for n in 0..=MOST_FOLDERS {
            wide.entry(format!("d{n}").as_bytes(), true);
        }
        assert!(wide.is_cut && wide.waiting.len() < MOST_FOLDERS);
        assert!(walk(&files, &[b"/Users/ann/a", b"/Users/ann/b"], &[], 1).is_cut);
        let mut heaps = walk(&files, &[ANN], &[], MOST_FOLDERS);
        heaps.next_folder();
        (0..100).for_each(|n| heaps.entry(format!("d{n}").as_bytes(), true));
        (0..=MOST_FOUND_IN_FOLDER).for_each(|n| heaps.entry(format!(".env.{n}").as_bytes(), false));
        assert!(heaps.is_cut && heaps.found.len() == MOST_FOUND_IN_FOLDER);
        while heaps.next_folder().is_some() {
            (0..MOST_FOUND_IN_FOLDER).for_each(|n| heaps.entry(format!(".env.{n}").as_bytes(), false));
        }
        assert_eq!(heaps.found.len(), MOST_FOUND);
        let mut all = walk(&files, &[ANN], &[], MOST_FOLDERS);
        all.next_folder();
        (0..MOST_FOUND / 32).for_each(|n| all.entry(format!("d{n}").as_bytes(), true));
        while all.next_folder().is_some() {
            (0..32).for_each(|n| all.entry(format!(".env.{n}").as_bytes(), false));
        }
        assert!(!all.is_cut);
    }

    #[test]
    fn changes_cost_a_bounded_number_of_folders_a_minute() {
        let mut files = files();
        assert_eq!(files.allowance(100.0), MOST_FOLDERS_A_MINUTE);
        files.spend(MOST_FOLDERS_A_MINUTE - 1);
        assert_eq!(files.allowance(159.0), 1);
        files.spend(5);
        assert_eq!(files.allowance(159.9), 0);
        assert_eq!(files.allowance(160.0), MOST_FOLDERS_A_MINUTE);
    }
}
