
use super::block::{id, list};
use super::Update;
use crate::json::{write_text, Value};
use crate::names::Names;
use crate::routing::Id;
use crate::saved::number::{real, written};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Version {
    pub id: Id,
    pub updated_at: f64,
    pub count: i64,
}

impl Version {
    pub fn read(content: &Value) -> Option<Self> {
        let version = content.get("version")?;
        Some(Self { id: id(version.get("id")?)?, updated_at: real(version.get("updatedAt")?)?, count: version.get("count")?.whole()? })
    }
}

#[derive(Clone)]
pub struct Content {
    pub version: Version,
    pub names: Arc<Names>,
}

impl Content {
    fn is_whole(&self) -> bool {
        i64::try_from(self.names.len()) == Ok(self.version.count)
    }

    pub fn write(&self) -> String {
        let mut out = String::from("{\"entries\":[");
        for index in 0..self.names.len() {
            if index > 0 {
                out.push(',');
            }
            let text = self.names.get(index).map_or(&[][..], |(text, _)| text);
            write_text(&String::from_utf8_lossy(text), &mut out);
        }
        let version = Value::object([
            ("count", Value::Whole(self.version.count)),
            ("id", Value::Text(uuid(&self.version.id))),
            ("updatedAt", written(self.version.updated_at)),
        ]);
        out.push_str("],\"version\":");
        out.push_str(&version.write());
        out.push('}');
        out
    }
}

pub fn uuid(id: &Id) -> String {
    let mut text = String::with_capacity(36);
    for (index, byte) in id.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push_str(&format!("{byte:02X}"));
    }
    text
}

#[derive(Debug, Default, PartialEq)]
pub struct Changes {
    pub new: Vec<Id>,
    pub gone: Vec<Id>,
    pub missing: Vec<Id>,
    pub is_incomplete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Filled {
    Whole = 0,
    Incomplete = 1,
    Refused = 2,
}

#[derive(Default)]
pub struct Contents {
    lists: HashMap<Id, Content>,
    unwritten: BTreeSet<Id>,
    pub changes: Changes,
}

impl Contents {
    pub fn add(&mut self, content: Content) {
        self.lists.entry(content.version.id).or_insert(content);
    }

    pub fn unwritten(&self) -> impl Iterator<Item = (Id, f64)> + '_ {
        self.unwritten.iter().filter_map(|id| Some((*id, self.lists.get(id)?.version.updated_at)))
    }

    pub fn written(&mut self, id: &Id, updated_at: f64) {
        if self.lists.get(id).is_some_and(|known| known.version.updated_at == updated_at) {
            self.unwritten.remove(id);
        }
    }

    pub fn get(&self, id: &Id) -> Option<&Content> {
        self.lists.get(id)
    }

    pub fn clear(&mut self) {
        self.lists.clear();
        self.unwritten.clear();
        self.changes = Changes::default();
    }

    fn take(&mut self, content: &Content, changes: &mut Changes) {
        if self.lists.get(&content.version.id).is_none_or(|known| known.version != content.version || !known.is_whole()) {
            changes.new.push(content.version.id);
            self.unwritten.insert(content.version.id);
            self.lists.insert(content.version.id, content.clone());
        }
    }

    pub fn fill(&mut self, update: &mut Update) -> Filled {
        if !update.is_let_through() {
            return Filled::Refused;
        }
        self.changes = if update.is_saved { self.filled(update) } else { self.merged(update) };
        update.is_filled = !self.changes.is_incomplete;
        if update.is_filled { Filled::Whole } else { Filled::Incomplete }
    }

    fn merged(&mut self, update: &mut Update) -> Changes {
        let mut changes = Changes::default();
        update.contents.iter().for_each(|content| self.take(content, &mut changes));
        let mut entries = Vec::with_capacity(update.entries.len());
        let mut kept = HashSet::new();
        for list in list(&update.configuration, "blocklists") {
            match self.current(list).filter(|content| content.is_whole()) {
                Some(content) => {
                    kept.insert(content.version.id);
                    entries.push(content.names.clone());
                }
                None => return Changes { is_incomplete: true, ..changes },
            }
        }
        update.entries = entries;
        changes.gone = self.lists.keys().filter(|id| !kept.contains(*id)).copied().collect();
        changes.gone.sort_unstable();
        self.lists.retain(|id, _| kept.contains(id));
        self.unwritten.retain(|id| kept.contains(id));
        changes
    }

    fn current(&self, list: &Value) -> Option<&Content> {
        let known = self.lists.get(&id(list.get("id")?)?)?;
        (Some(known.version.updated_at) == list.get("updatedAt").and_then(real)).then_some(known)
    }

    fn filled(&mut self, saved: &mut Update) -> Changes {
        let mut changes = Changes::default();
        for (list, names) in list(&saved.configuration, "blocklists").iter().zip(&mut saved.entries) {
            let (Some(id), Some(updated_at)) = (list.get("id").and_then(id), list.get("updatedAt").and_then(real)) else { continue };
            if !names.is_empty() {
                let count = i64::try_from(names.len()).unwrap_or(i64::MAX);
                self.take(&Content { version: Version { id, updated_at, count }, names: names.clone() }, &mut changes);
            } else if let Some(content) = self.current(list) {
                *names = content.names.clone();
                if !content.is_whole() && !changes.missing.contains(&id) {
                    changes.missing.push(id);
                }
            } else if !changes.missing.contains(&id) {
                changes.missing.push(id);
            }
        }
        changes
    }
}
