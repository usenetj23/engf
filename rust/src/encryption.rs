
use crate::wire::Text;
use std::collections::{HashMap, VecDeque};

pub const SAMPLE: usize = 4096;
const LEAST: usize = 2048;
const NOISE: f64 = 350.0;

const HEADERS: [&[u8]; 47] = [
    b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"\x1F\x8B", b"\x78\x01", b"\x78\x5E", b"\x78\x9C", b"\x78\xDA", b"BZh", b"\xFD7zXZ\0", b"\x28\xB5\x2F\xFD",
    b"7z\xBC\xAF\x27\x1C", b"Rar!", b"\x04\x22\x4D\x18", b"bvx", b"pbz", b"xar!", b"LZIP", b"PACK", b"\xFF\xD8\xFF", b"\x89PNG", b"GIF8", b"RIFF", b"RF64", b"II*\0",
    b"MM\0*", b"\xFF\x0A", b"\0\0\0\x0CJXL ", b"8BPS", b"%PDF", b"%!PS", b"ID3", b"\xFF\xFB", b"\xFF\xF3", b"\xFF\xF1", b"OggS", b"fLaC", b"caff", b"FORM", b"FLV",
    b"\x1A\x45\xDF\xA3", b"\0\0\x01\xBA", b"wOF2", b"wOFF", b"\xD0\xCF\x11\xE0", b"\x03\xD9\xA2\x9A", b"encrcdsa",
];
const BOXES: [&[u8]; 5] = [b"ftyp", b"moov", b"mdat", b"wide", b"free"];

pub fn looks_encrypted(start: &[u8]) -> bool {
    let start = start.get(..SAMPLE).unwrap_or(start);
    if start.len() < LEAST || HEADERS.iter().any(|header| start.starts_with(header)) {
        return false;
    }
    if start.get(4..8).is_some_and(|name| BOXES.contains(&name)) {
        return false;
    }
    let mut counts = [0_u32; 256];
    for byte in start {
        if let Some(count) = counts.get_mut(usize::from(*byte)) {
            *count = count.saturating_add(1);
        }
    }
    let expected = f64::from(u32::try_from(start.len()).unwrap_or(u32::MAX)) / 256.0;
    counts.iter().map(|count| (f64::from(*count) - expected).powi(2) / expected).sum::<f64>() < NOISE
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Change {
    Overwritten = 0,
    Made = 1,
    Removed = 2,
}

impl Change {
    pub fn from_code(code: u8) -> Option<Self> {
        [Self::Overwritten, Self::Made, Self::Removed].get(usize::from(code)).copied()
    }
}

pub const FILES: usize = 5;
pub const WINDOW: f64 = 30.0;
const MOST_PROGRAMS: usize = 256;
const MOST_FILES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub device: u64,
    pub number: u64,
}

#[derive(Default)]
struct Program {
    seen: [VecDeque<(File, f64)>; 3],
    last: f64,
}

impl Program {
    fn note(&mut self, change: Change, file: File, now: f64) {
        self.last = now;
        for list in &mut self.seen {
            list.retain(|(_, at)| (now - at).abs() < WINDOW);
        }
        if change != Change::Removed && self.seen.iter().take(2).flatten().any(|(known, _)| *known == file) {
            return;
        }
        let Some(list) = self.seen.get_mut(change as usize) else { return };
        if list.iter().any(|(known, _)| *known == file) {
            return;
        }
        if list.len() >= MOST_FILES {
            list.pop_front();
        }
        list.push_back((file, now));
    }

    fn count(&self) -> usize {
        let [overwritten, made, removed] = &self.seen;
        overwritten.len().saturating_add(made.len().min(removed.len()))
    }
}

#[derive(Default)]
pub struct Tracker {
    programs: HashMap<Text, Program>,
}

impl Tracker {
    pub fn note(&mut self, key: &[u8], change: Change, file: File, now: f64) -> usize {
        if !self.programs.contains_key(key) && self.programs.len() >= MOST_PROGRAMS {
            self.programs.retain(|_, program| (now - program.last).abs() < WINDOW);
            if self.programs.len() >= MOST_PROGRAMS {
                let oldest = self.programs.iter().min_by(|a, b| a.1.last.total_cmp(&b.1.last)).map(|(key, _)| key.clone());
                oldest.and_then(|key| self.programs.remove(&key));
            }
        }
        let program = self.programs.entry(key.into()).or_default();
        program.note(change, file, now);
        let count = program.count();
        if count < FILES {
            return 0;
        }
        self.programs.remove(key);
        count
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(length: usize, mut seed: u64) -> Vec<u8> {
        (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed.to_le_bytes()[3]
            })
            .collect()
    }

    fn file(number: u64) -> File {
        File { device: 1, number }
    }

    #[test]
    fn noise_is_told_from_text_and_known_formats() {
        let found = (1..=1000).filter(|seed| looks_encrypted(&noise(SAMPLE, seed * 0x9E37_79B9))).count();
        assert!(found >= 995, "{found}");
        assert!(looks_encrypted(&noise(LEAST, 77)));
        assert!(!looks_encrypted(&noise(LEAST - 1, 77)));
        assert!(!looks_encrypted(&b"The quick brown fox jumps over the lazy dog. ".repeat(100)));
        assert!(!looks_encrypted(&[0; SAMPLE]) && !looks_encrypted(&[]));
        for header in HEADERS {
            let mut sample = noise(SAMPLE, 5);
            sample.splice(..header.len(), header.iter().copied());
            assert!(!looks_encrypted(&sample));
        }
        let mut movie = noise(SAMPLE, 5);
        movie.splice(4..8, *b"ftyp");
        assert!(!looks_encrypted(&movie));
    }

    #[test]
    fn five_older_files_overwritten_in_half_a_minute() {
        let mut tracker = Tracker::default();
        for n in 0..4_u32 {
            assert_eq!(tracker.note(b"a", Change::Overwritten, file(n.into()), f64::from(n)), 0);
        }
        assert_eq!(tracker.note(b"a", Change::Overwritten, file(3), 4.0), 0);
        assert_eq!(tracker.note(b"b", Change::Overwritten, file(9), 4.0), 0);
        assert_eq!(tracker.note(b"a", Change::Overwritten, file(4), 5.0), 5);
        assert_eq!(tracker.note(b"a", Change::Overwritten, file(5), 6.0), 0);
    }

    #[test]
    fn slowly_does_not_count() {
        let mut tracker = Tracker::default();
        for n in 0..100_u32 {
            assert_eq!(tracker.note(b"a", Change::Overwritten, file(n.into()), f64::from(n) * 8.0), 0);
        }
    }

    #[test]
    fn new_noise_counts_only_as_far_as_older_files_go() {
        let mut tracker = Tracker::default();
        for n in 0..50 {
            assert_eq!(tracker.note(b"backup", Change::Made, file(n), 1.0), 0);
        }
        for n in 100..104 {
            assert_eq!(tracker.note(b"backup", Change::Removed, file(n), 2.0), 0);
        }
        assert_eq!(tracker.note(b"backup", Change::Removed, file(104), 2.0), 5);
        for n in 0..500 {
            assert_eq!(tracker.note(b"cleaner", Change::Removed, file(n), 3.0), 0);
        }
    }

    #[test]
    fn a_file_made_and_written_again_counts_once() {
        let mut tracker = Tracker::default();
        for n in 0..4 {
            tracker.note(b"a", Change::Made, file(n), 1.0);
            assert_eq!(tracker.note(b"a", Change::Overwritten, file(n), 1.0), 0);
            assert_eq!(tracker.note(b"a", Change::Removed, file(n + 50), 1.0), 0);
        }
    }

    #[test]
    fn the_programs_kept_are_bounded() {
        let mut tracker = Tracker::default();
        for n in 0..2000_u32 {
            tracker.note(&n.to_le_bytes(), Change::Made, file(1), f64::from(n) / 1000.0);
        }
        assert!(tracker.programs.len() <= MOST_PROGRAMS);
    }
}
