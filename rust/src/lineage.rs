
use crate::executions::Program;
use crate::wire::{Reader, Text, Writer};
use std::collections::{BTreeSet, HashMap, HashSet};

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Key {
    pub seconds: i64,
    pub pid: i32,
    pub microseconds: i32,
}

impl Key {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { seconds: r.i64()?, pid: i32::from_le_bytes(r.u32()?.to_le_bytes()), microseconds: i32::from_le_bytes(r.u32()?.to_le_bytes()) })
    }

    fn write(self, w: &mut Writer) {
        w.raw(&self.seconds.to_le_bytes());
        w.raw(&self.pid.to_le_bytes());
        w.raw(&self.microseconds.to_le_bytes());
    }
}

fn program(r: &mut Reader) -> Option<Program> {
    r.bytes().map(Into::into)
}

fn write_programs(programs: &[Program], w: &mut Writer) {
    w.count(programs.len());
    for program in programs {
        w.bytes(program);
    }
}

#[derive(Default, Debug, PartialEq)]
pub struct News {
    pub origins: Vec<(Key, Vec<Program>)>,
    pub ended: Vec<Key>,
}

impl News {
    pub fn is_empty(&self) -> bool {
        self.origins.is_empty() && self.ended.is_empty()
    }

    pub fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.count(self.origins.len());
        for (key, programs) in &self.origins {
            key.write(&mut w);
            write_programs(programs, &mut w);
        }
        w.count(self.ended.len());
        self.ended.iter().for_each(|key| key.write(&mut w));
        w.bytes
    }
}

const LAUNCH_HELPER: &[u8] = b"/usr/libexec/xpcproxy";

struct Node {
    parent: Option<Key>,
    program: Program,
    has_executed: bool,
    hidden: Vec<Program>,
    children: BTreeSet<Key>,
    sequence: u64,
}

pub struct Tree {
    nodes: HashMap<Key, Node>,
    sequence: u64,
    capacity: usize,
    depth: usize,
}

impl Tree {
    pub fn new(capacity: usize, depth: usize) -> Self {
        Self { nodes: HashMap::new(), sequence: 0, capacity: capacity.max(1), depth }
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn clear(&mut self) {
        self.nodes.clear();
    }

    pub fn forked(&mut self, child: Key, parent: Key, program: Program) {
        let parent = (parent.pid > 1).then_some(parent);
        if let Some(parent) = parent.filter(|parent| !self.nodes.contains_key(parent)) {
            self.add(parent, None, program.clone(), true);
        }
        self.add(child, parent, program, false);
    }

    pub fn executed(&mut self, process: Key, program: Program) -> News {
        let depth = self.depth;
        let Some(node) = self.nodes.get_mut(&process) else {
            self.add(process, None, program, true);
            return News::default();
        };
        let replaced = node.has_executed && Reader::new(&node.program).bytes() != Some(LAUNCH_HELPER) && node.program != program;
        let before = std::mem::replace(&mut node.program, program);
        node.has_executed = true;
        if !replaced {
            return News::default();
        }
        node.hidden = joined(std::iter::once(&before).chain(&node.hidden), depth);
        News { origins: vec![(process, node.hidden.clone())], ended: vec![] }
    }

    pub fn exited(&mut self, process: Key) -> News {
        let Some(node) = self.nodes.remove(&process) else { return News::default() };
        if let Some(parent) = node.parent.and_then(|parent| self.nodes.get_mut(&parent)) {
            parent.children.remove(&process);
        }
        let mut news = News { origins: vec![], ended: if node.hidden.is_empty() { vec![] } else { vec![process] } };
        if node.children.is_empty() {
            return news;
        }
        let above = self.above(&node);
        let line = joined(std::iter::once(&node.program).chain(&node.hidden).chain(&above), self.depth);
        for child in node.children {
            let Some(orphan) = self.nodes.get_mut(&child) else { continue };
            orphan.hidden = joined(orphan.hidden.iter().chain(&line), self.depth);
            orphan.parent = None;
            news.origins.push((child, orphan.hidden.clone()));
        }
        news
    }

    pub fn learned(&mut self, bytes: &[u8]) -> bool {
        let mut r = Reader::new(bytes);
        let Some(running) = r.list(|r| Some((Key::read(r)?, r.optional(Key::read)?, program(r)?))) else { return false };
        for (process, _, program) in &running {
            if !self.nodes.contains_key(process) {
                self.add(*process, None, program.clone(), true);
            }
        }
        for (process, parent, _) in running {
            let Some(parent) = parent.filter(|parent| *parent != process && self.nodes.contains_key(parent)) else { continue };
            let Some(node) = self.nodes.get_mut(&process).filter(|node| node.parent.is_none() && node.hidden.is_empty()) else { continue };
            node.parent = Some(parent);
            if let Some(parent) = self.nodes.get_mut(&parent) {
                parent.children.insert(process);
            }
        }
        r.is_empty()
    }

    pub fn snapshot(&self) -> News {
        let hidden = self.nodes.iter().filter(|(_, node)| !node.hidden.is_empty());
        News { origins: hidden.map(|(key, node)| (*key, node.hidden.clone())).collect(), ended: vec![] }
    }

    fn add(&mut self, process: Key, parent: Option<Key>, program: Program, has_executed: bool) {
        if self.nodes.len() >= self.capacity {
            self.evict();
        }
        self.sequence = self.sequence.wrapping_add(1);
        self.nodes.insert(process, Node { parent, program, has_executed, hidden: vec![], children: BTreeSet::new(), sequence: self.sequence });
        if let Some(parent) = parent.and_then(|parent| self.nodes.get_mut(&parent)) {
            parent.children.insert(process);
        }
    }

    fn above(&self, node: &Node) -> Vec<Program> {
        let mut line = Vec::new();
        let mut next = node.parent;
        while let Some(parent) = next.filter(|_| line.len() < self.depth).and_then(|key| self.nodes.get(&key)) {
            line.push(parent.program.clone());
            line.extend(parent.hidden.iter().cloned());
            next = parent.parent;
        }
        line
    }

    fn evict(&mut self) {
        let mut oldest: Vec<(u64, Key)> =
            self.nodes.iter().filter(|(_, node)| node.children.is_empty()).map(|(key, node)| (node.sequence, *key)).collect();
        oldest.sort_unstable();
        for (_, key) in oldest.into_iter().take(self.capacity.div_ceil(16)) {
            self.exited(key);
        }
    }
}

fn joined<'a>(programs: impl Iterator<Item = &'a Program>, depth: usize) -> Vec<Program> {
    let mut seen = HashSet::new();
    programs.filter(|program| seen.insert(*program)).take(depth).cloned().collect()
}

type Id = [u8; 16];

struct Suspect {
    id: Id,
    process: Key,
    read_secret: bool,
    at: f64,
    matter: Text,
    told: Text,
}

impl Suspect {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { id: r.id()?, process: Key::read(r)?, read_secret: r.bool()?, at: r.f64()?, matter: r.text()?, told: r.text()? })
    }
}

pub struct Book {
    origins: HashMap<Key, Vec<Program>>,
    suspects: Vec<Suspect>,
    cleared: HashSet<Id>,
    allowed: HashSet<(Key, Text, Text)>,
    follows: bool,
    capacity: usize,
    maximum_suspects: usize,
    secret_window: f64,
}

impl Book {
    pub fn new(capacity: usize, maximum_suspects: usize, secret_window: f64) -> Self {
        Self { origins: HashMap::new(), suspects: vec![], cleared: HashSet::new(), allowed: HashSet::new(), follows: false, capacity, maximum_suspects, secret_window }
    }

    pub fn apply(&mut self, bytes: &[u8]) -> bool {
        let mut r = Reader::new(bytes);
        let (Some(follows), Some(origins), Some(ended), Some(suspects)) =
            (r.optional(Reader::bool), r.list(|r| Some((Key::read(r)?, r.list(program)?))), r.list(Key::read), r.list(Suspect::read))
        else {
            return false;
        };
        if !r.is_empty() {
            return false;
        }
        self.follows = follows.unwrap_or(self.follows);
        if self.origins.len().saturating_add(origins.len()) > self.capacity {
            self.origins.clear();
        }
        self.origins.extend(origins);
        for process in ended {
            self.origins.remove(&process);
        }
        let known: HashSet<Id> = self.suspects.iter().map(|suspect| suspect.id).collect();
        let cleared = &self.cleared;
        self.suspects.extend(suspects.into_iter().filter(|suspect| !known.contains(&suspect.id) && !cleared.contains(&suspect.id)));
        self.suspects.drain(..self.suspects.len().saturating_sub(self.maximum_suspects));
        true
    }

    pub fn link_ended(&mut self) {
        self.follows = false;
    }

    pub fn follows(&self) -> bool {
        self.follows
    }

    pub fn has_suspects(&self) -> bool {
        !self.suspects.is_empty()
    }

    pub fn programs(&self, process: Key) -> Vec<u8> {
        let mut w = Writer::default();
        write_programs(self.origins.get(&process).map(Vec::as_slice).unwrap_or_default(), &mut w);
        w.bytes
    }

    pub fn suspicion(&mut self, line: &[Key], host: &[u8], now: f64) -> Option<&[u8]> {
        let process = line.first()?;
        let window = self.secret_window;
        self.suspects.retain(|suspect| !suspect.read_secret || now - suspect.at <= window);
        let concerns = |suspect: &&Suspect| {
            (suspect.process == *process || (suspect.read_secret && line.contains(&suspect.process)))
                && !(suspect.read_secret && self.allowed.contains(&(suspect.process, suspect.matter.clone(), host.into())))
        };
        self.suspects.iter().rev().find(concerns).map(|suspect| &*suspect.told)
    }

    pub fn acknowledge(&mut self, id: Id, host: &[u8]) {
        if let Some(suspect) = self.suspects.iter().find(|suspect| suspect.id == id && suspect.read_secret) {
            if self.allowed.len() >= self.capacity {
                self.allowed.clear();
            }
            self.allowed.insert((suspect.process, suspect.matter.clone(), host.into()));
            return;
        }
        if self.cleared.len() >= self.capacity {
            self.cleared.clear();
        }
        self.suspects.retain(|suspect| suspect.id != id);
        self.cleared.insert(id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pid: i32) -> Key {
        Key { seconds: 1, pid, microseconds: 0 }
    }

    fn named(path: &str) -> Program {
        let mut w = Writer::default();
        w.bytes(path.as_bytes());
        w.bytes.into()
    }

    #[test]
    fn an_orphan_keeps_everything_it_came_from() {
        let mut tree = Tree::new(64, 16);
        tree.forked(key(11), key(10), named("/agent"));
        assert!(tree.executed(key(11), named("/zsh")).is_empty());
        tree.forked(key(12), key(11), named("/zsh"));
        tree.executed(key(12), named("/curl"));
        assert_eq!(tree.exited(key(11)).origins, [(key(12), vec![named("/zsh"), named("/agent")])]);
        assert!(tree.exited(key(10)).is_empty());
        assert_eq!(tree.exited(key(12)).ended, [key(12)]);
        assert!(tree.is_empty());
    }

    #[test]
    fn launchds_helper_is_nobodys_parent() {
        let mut tree = Tree::new(64, 16);
        tree.forked(key(20), key(1), named("/usr/libexec/xpcproxy"));
        assert!(tree.executed(key(20), named("/usr/libexec/xpcproxy")).is_empty() && tree.executed(key(20), named("/agent")).is_empty());
        assert_eq!(tree.executed(key(20), named("/zsh")).origins, [(key(20), vec![named("/agent")])]);
    }

    #[test]
    fn a_loop_of_parents_ends() {
        let mut tree = Tree::new(64, 4);
        let mut w = Writer::default();
        w.count(3);
        for (process, parent) in [(1000, 1001), (1001, 1000), (1002, 1000)] {
            key(process).write(&mut w);
            w.raw(&[1]);
            key(parent).write(&mut w);
            w.bytes(&named("/loop"));
        }
        assert!(tree.learned(&w.bytes));
        assert_eq!(tree.exited(key(1000)).origins.len(), 2);
        assert!(!tree.learned(&[9]));
    }

    fn suspect(id: u8, pid: i32, read_secret: bool) -> Suspect {
        Suspect { id: [id; 16], process: key(pid), read_secret, at: 0.0, matter: b"key"[..].into(), told: [id][..].into() }
    }

    #[test]
    fn an_answer_after_a_secret_counts_for_one_server() {
        let mut book = Book::new(8, 8, 600.0);
        book.suspects = vec![suspect(1, 10, true), suspect(2, 11, false)];
        assert_eq!(book.suspicion(&[key(11), key(10)], b"a", 0.0), Some(&[2][..]));
        book.acknowledge([2; 16], b"a");
        assert_eq!(book.suspicion(&[key(11), key(10)], b"a", 0.0), Some(&[1][..]));
        book.acknowledge([1; 16], b"a");
        assert_eq!(book.suspicion(&[key(11), key(10)], b"a", 600.0), None);
        assert_eq!(book.suspicion(&[key(11), key(10)], b"b", 600.0), Some(&[1][..]));
        assert_eq!(book.suspicion(&[key(11), key(10)], b"b", 601.0), None);
        assert!(!book.has_suspects() && !book.apply(&[7]));
    }

    #[test]
    fn the_same_secret_read_again_is_not_a_new_question() {
        let mut book = Book::new(8, 8, 600.0);
        book.suspects = vec![suspect(1, 10, true)];
        book.acknowledge([1; 16], b"a");
        book.suspects.push(Suspect { at: 300.0, ..suspect(2, 10, true) });
        assert_eq!(book.suspicion(&[key(10)], b"a", 300.0), None);
        assert_eq!(book.suspicion(&[key(10)], b"b", 300.0), Some(&[2][..]));
        book.suspects.push(Suspect { at: 300.0, matter: b"other"[..].into(), ..suspect(3, 10, true) });
        assert_eq!(book.suspicion(&[key(10)], b"a", 300.0), Some(&[3][..]));
        book.suspects = vec![suspect(4, 11, true)];
        assert_eq!(book.suspicion(&[key(11)], b"a", 0.0), Some(&[4][..]));
    }
}
