
use crate::guarded::usable_homes;
use crate::wire::{Reader, Text};

pub const MAXIMUM: usize = 64;
const MAXIMUM_LENGTH: usize = 1024;

pub struct Canaries {
    pub paths: Vec<Text>,
}

fn is_plain(path: &[u8]) -> bool {
    path.len() <= MAXIMUM_LENGTH
        && path.starts_with(b"/")
        && path.split(|byte| *byte == b'/').skip(1).all(|part| !part.is_empty() && part != b"." && part != b"..")
}

fn is_below(path: &[u8], home: &[u8]) -> bool {
    path.strip_prefix(home).is_some_and(|rest| rest.len() > 1 && rest.starts_with(b"/"))
}

impl Canaries {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let (homes, paths) = (usable_homes(r.list(Reader::text)?), r.list(Reader::text)?);
        if !r.is_empty() {
            return None;
        }
        let mut paths: Vec<Text> = paths.into_iter().filter(|path| is_plain(path) && homes.iter().any(|home| is_below(path, home))).collect();
        paths.sort_unstable();
        paths.dedup();
        paths.truncate(MAXIMUM);
        Some(Self { paths })
    }

    pub fn find(&self, paths: &[&[u8]]) -> Option<usize> {
        paths.iter().position(|path| self.paths.iter().any(|canary| **canary == **path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn block(homes: &[&[u8]], paths: &[&[u8]]) -> Vec<u8> {
        let mut w = Writer::default();
        for list in [homes, paths] {
            w.count(list.len());
            list.iter().for_each(|text| w.bytes(text));
        }
        w.bytes
    }

    #[test]
    fn only_plain_paths_inside_a_home_are_watched() {
        let canaries = Canaries::read(&block(
            &[b"/Users/ann", b"/"],
            &[b"/Users/ann/Documents/a.txt", b"/Users/ann/Documents/a.txt", b"/Users/ann", b"/Users/annex/b.txt", b"/etc/passwd",
              b"/Users/ann/../bob/c.txt", b"/Users/ann//d.txt", b"/Users/ann/e/", b"relative.txt"],
        ))
        .unwrap();
        assert_eq!(canaries.paths, vec![Box::from(&b"/Users/ann/Documents/a.txt"[..])]);
        assert_eq!(canaries.find(&[b"/Users/ann/x", b"/Users/ann/Documents/a.txt"]), Some(1));
        assert_eq!(canaries.find(&[b"/Users/ann/Documents/a.txt.tmp"]), None);
    }

    #[test]
    fn a_long_list_is_cut_and_a_broken_block_refused() {
        let many: Vec<Vec<u8>> = (0..100).map(|n| format!("/Users/ann/{n:03}.txt").into_bytes()).collect();
        let refs: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
        assert_eq!(Canaries::read(&block(&[b"/Users/ann"], &refs)).unwrap().paths.len(), MAXIMUM);
        let mut broken = block(&[b"/Users/ann"], &[]);
        broken.push(0);
        assert!(Canaries::read(&broken).is_none());
        let long = [b"/Users/ann/".as_slice(), &[b'a'; MAXIMUM_LENGTH]].concat();
        assert!(Canaries::read(&block(&[b"/Users/ann"], &[&long])).unwrap().paths.is_empty());
    }
}
