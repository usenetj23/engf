
#[cfg(test)]
mod tests;

use super::write::refused;
use crate::ffi::sqlite::keeper::{Keeper, Trouble};
use crate::ffi::sqlite::statements::*;
use crate::ffi::sqlite::{Bound, Row, Sql};
use crate::flows::{key, refused_key};
use crate::json::Value;
use crate::log::{Log, Numbers, TEXTS};
use crate::wire::{Reader, Writer};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard, PoisonError};

const NUMBERS: i32 = 6;
const JOURNAL_LIMIT: usize = 4_096;
const ROUTE_WINDOW: f64 = 120.0;

#[derive(Default)]
pub struct Changes {
    removals: u64,
    routes: u64,
    journal: VecDeque<(u64, i64)>,
}

#[derive(Clone, Copy, Default)]
pub struct Progress {
    newest: i64,
    routes: u64,
    removals: u64,
}

#[derive(Default)]
pub struct SharedLog(Mutex<(Log, Progress)>);

impl SharedLog {
    pub fn lock(&self) -> MutexGuard<'_, (Log, Progress)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Clone, Copy)]
pub enum Write {
    Traffic,
    Flows,
    Postures,
    Entries,
    PruneFlows,
    Prune,
    PruneLog,
    Clear,
    Forget,
    Route,
    DeletePostures,
}

impl Write {
    pub fn numbered(number: u8) -> Option<Self> {
        use Write::*;
        [Traffic, Flows, Postures, Entries, PruneFlows, Prune, PruneLog, Clear, Forget, Route, DeletePostures].get(usize::from(number)).copied()
    }
}

#[derive(Clone, Copy)]
pub enum Question {
    Traffic,
    Flows,
    Postures,
    Entries,
    EntriesAfter,
    LatestEntry,
    AllowedServers,
}

impl Question {
    pub fn numbered(number: u8) -> Option<Self> {
        use Question::*;
        [Traffic, Flows, Postures, Entries, EntriesAfter, LatestEntry, AllowedServers].get(usize::from(number)).copied()
    }
}

pub fn write(keeper: &mut Keeper, changes: &mut Changes, what: Write, block: &[u8]) -> Result<(), Trouble> {
    let mut block = Block(Reader::new(block));
    match what {
        Write::Traffic => {
            let rows = block.all(traffic_rows)?;
            keeper.whole(|keeper| save_traffic(keeper, &rows))
        }
        Write::Flows => {
            let rows = block.all(|block| {
                block.0.list(|r| Some([Bound::Whole(r.i64()?), Bound::Whole(r.i64()?), whole_bits(r.u64()?), clamped(r.u64()?), clamped(r.u64()?), Bound::Whole(r.i64()?)]))
            })?;
            keeper.whole(|keeper| keeper.repeat(SAVE_FLOW, rows.iter().copied()))
        }
        Write::Postures => {
            let (first, rows) = block.all(|block| Some((block.0.i64()?, block.list(|b| Some((b.text()?, b.wholes::<6>()?)))?)))?;
            keeper.whole(|keeper| {
                let rows = rows.iter().map(|(app, [day, hellos, legacy, tls13, quantum, ech])| [Bound::Text(app), *day, *hellos, *legacy, *tls13, *quantum, *ech]);
                keeper.repeat(SAVE_POSTURE, rows)?;
                keeper.with(PRUNE_POSTURES, &[Bound::Whole(first)], |_| ())
            })
        }
        Write::Entries => {
            let rows = block.all(|block| block.list(entry))?;
            keeper.whole(|keeper| keeper.repeat(SAVE_LOG_ENTRY, rows.iter().copied()))
        }
        Write::PruneFlows => {
            let cutoffs = block.all(cutoffs)?;
            keeper.whole(|keeper| keeper.repeat(PRUNE_FLOWS, cutoffs.iter().copied()))
        }
        Write::Prune => {
            let (rows, before, cutoffs, keeping) = block.all(|block| Some((traffic_rows(block)?, block.0.f64()?, cutoffs(block)?, block.0.i64()?)))?;
            keeper.whole(|keeper| {
                save_traffic(keeper, &rows)?;
                keeper.with(PRUNE_CONNECTIONS, &[Bound::Real(before)], |_| ())?;
                keeper.repeat(PRUNE_TRAFFIC, cutoffs.iter().copied())
            })?;
            prune_log(keeper, changes, before, keeping)
        }
        Write::PruneLog => {
            let (before, keeping) = block.all(|block| Some((block.0.f64()?, block.0.i64()?)))?;
            prune_log(keeper, changes, before, keeping)
        }
        Write::Clear => {
            keeper.whole(|keeper| {
                [DELETE_CONNECTIONS, DELETE_TRAFFIC, DELETE_FLOWS, DELETE_LOG, DELETE_POSTURES].into_iter().try_for_each(|sql| keeper.with(sql, &[], |_| ()))
            })?;
            changes.removals = changes.removals.saturating_add(1);
            Ok(())
        }
        Write::Forget => forget(keeper, changes, &block.all(|block| block.list(|b| Some((b.text()?, [b.bound()?, b.bound()?, b.bound()?, b.bound()?, Bound::Whole(b.0.i64()?)]))))?),
        Write::Route => {
            let (values, since, now) = block.all(|block| {
                Some(([block.bound()?, block.bound()?, block.optional()?, block.bound()?, block.bound()?, block.bound()?, block.bound()?, Bound::Whole(block.0.i64()?)], block.0.f64()?, block.0.f64()?))
            })?;
            let earliest = since.max(now - ROUTE_WINDOW);
            let values: Vec<_> = values.into_iter().chain([Bound::Real(earliest)]).collect();
            keeper.with(SET_ROUTE, &values, |row| changes.note_route(row.whole(0)))
        }
        Write::DeletePostures => keeper.with(DELETE_POSTURES, &[], |_| ()),
    }
}

impl Changes {
    fn note_route(&mut self, seq: i64) {
        self.routes = self.routes.saturating_add(1);
        self.journal.push_back((self.routes, seq));
        if self.journal.len() > JOURNAL_LIMIT {
            self.journal.pop_front();
        }
    }
}

fn save_traffic(keeper: &Keeper, rows: &[[Bound; 7]]) -> Result<(), Trouble> {
    keeper.repeat(SAVE_TRAFFIC, rows.iter().copied())
}

fn prune_log(keeper: &mut Keeper, changes: &mut Changes, before: f64, keeping: i64) -> Result<(), Trouble> {
    let before = [Bound::Real(before)];
    keeper.whole(|keeper| {
        let mut is_out_of_order = false;
        keeper.with(LOG_IS_OUT_OF_ORDER, &before, |row| is_out_of_order = row.whole(0) != 0)?;
        changes.removals = changes.removals.saturating_add(is_out_of_order.into());
        keeper.with(PRUNE_LOG, &before, |_| ())?;
        keeper.with(SHORTEN_LOG, &[Bound::Whole(keeping)], |_| ())
    })
}

fn forget(keeper: &mut Keeper, changes: &mut Changes, connections: &[(&str, [Bound; 5])]) -> Result<(), Trouble> {
    let list = |items: Vec<Value>| Value::List(items).write();
    let ids = list(connections.iter().map(|(id, _)| (*id).into()).collect());
    let flows = connections.iter().map(|(id, _)| key(id.as_bytes())).flat_map(|flow| [flow, refused_key(flow)]);
    let flows = list(flows.map(|flow| Value::Whole(flow.cast_signed())).collect());
    let mut removed = 0;
    let done = keeper.whole(|keeper| {
        keeper.with(FORGET_CONNECTIONS, &[Bound::Text(&ids)], |_| ())?;
        keeper.with(FORGET_FLOWS, &[Bound::Text(&flows)], |_| ())?;
        connections.iter().try_for_each(|(_, parts)| {
            keeper.with(FORGET_LOG_ENTRIES, parts, |_| ())?;
            removed = keeper.changes().max(removed);
            Ok(())
        })
    });
    changes.removals = changes.removals.saturating_add((removed > 0).into());
    done
}

pub fn read(keeper: &Keeper, what: Question, block: &[u8]) -> Result<Vec<u8>, Trouble> {
    let mut block = Block(Reader::new(block));
    let mut w = Writer::default();
    match what {
        Question::Traffic => keeper.with(TRAFFIC, &[], |row| {
            w.text(&row.text(2).unwrap_or_default());
            [0, 1, 3, 4, 5, 6].into_iter().for_each(|column| w.whole(row.whole(column)));
        }),
        Question::Flows => keeper.with(FLOWS, &[], |row| {
            [0, 5].into_iter().for_each(|column| w.raw(&u32::try_from(row.whole(column).max(0)).unwrap_or(u32::MAX).to_le_bytes()));
            [1, 2].into_iter().for_each(|column| w.whole(row.whole(column)));
            [3, 4].into_iter().for_each(|column| w.whole(row.whole(column).max(0)));
        }),
        Question::Postures => keeper.with(POSTURES, &block.all(|block| block.wholes::<1>())?, |row| {
            w.text(&row.text(0).unwrap_or_default());
            (1..7).for_each(|column| w.whole(row.whole(column)));
        }),
        Question::Entries => {
            let values = block.all(|b| {
                let mut values = vec![Bound::Real(b.0.f64()?), b.optional()?, b.optional()?, Bound::Whole(b.0.i64()?), Bound::Whole(b.0.i64()?)];
                values.extend((0..9).map(|_| b.optional()).collect::<Option<Vec<_>>>()?);
                values.extend([Bound::Real(b.0.f64()?), Bound::Whole(b.0.bool()?.into())]);
                values.extend((0..4).map(|_| b.optional()).collect::<Option<Vec<_>>>()?);
                Some(values)
            })?;
            keeper.with(LOG_ENTRIES, &values, |row| put_entry(row, &mut w))
        }
        Question::EntriesAfter => keeper.with(LOG_ENTRIES_AFTER, &block.all(|block| block.wholes::<2>())?, |row| put_entry(row, &mut w)),
        Question::LatestEntry => keeper.with(LATEST_LOG_ENTRY, &[], |row| w.whole(row.whole(0))),
        Question::AllowedServers => {
            let values = block.all(|b| Some([b.bound()?, b.bound()?, Bound::Whole(b.0.i64()?)]))?;
            keeper.with(ALLOWED_SERVERS, &values, |row| [0, 1].into_iter().for_each(|column| w.text(&row.text(column).unwrap_or_default())))
        }
    }?;
    Ok(w.bytes)
}

fn put_entry(row: &mut Row, w: &mut Writer) {
    let numbers = numbers(row);
    [numbers.seq, numbers.user, numbers.pid.into(), numbers.port.into(), numbers.local_port.into()].into_iter().for_each(|number| w.whole(number));
    w.real(numbers.at);
    (NUMBERS..).take(TEXTS).for_each(|column| w.optional_text(row.text(column)));
}

fn numbers(row: &mut Row) -> Numbers {
    let port = |number: i64| u16::try_from(number.max(0)).unwrap_or(u16::MAX);
    let pid = row.whole(3);
    Numbers {
        seq: row.whole(0),
        at: row.real(1),
        user: row.whole(2),
        pid: i32::try_from(pid).unwrap_or(if pid < 0 { i32::MIN } else { i32::MAX }),
        port: port(row.whole(4)),
        local_port: port(row.whole(5)),
    }
}

pub fn refresh(keeper: &Keeper, changes: &Changes, log: &SharedLog, last: Option<f64>) -> Result<(), Trouble> {
    let (mut count, mut first, mut top) = (0, 0, 0);
    keeper.with(LOG_ENDS, &[], |row| (count, first, top) = (row.whole(0), row.whole(1), row.whole(2)))?;
    let count = usize::try_from(count).unwrap_or(0);
    let clear = || {
        let mut log = log.lock();
        log.0.clear();
        log.1.newest = 0;
        log.0.reserve(count);
    };
    let before = log.lock().1;
    if before.removals != changes.removals || top < before.newest || log.lock().0.is_empty() {
        clear();
    }
    let is_new = log.lock().0.is_empty();
    let is_remembered = before.routes.saturating_add(1) >= changes.journal.front().map_or(changes.routes.saturating_add(1), |(change, _)| *change);
    let known = match last {
        _ if is_new => 0,
        _ if is_remembered => before.newest,
        Some(last) => log.lock().0.last_before(last - ROUTE_WINDOW * 2.0),
        None => 0,
    };
    add(keeper, log, LOG_FROM, Bound::Whole(known))?;
    if !is_new && is_remembered {
        let routed: Vec<_> = changes.journal.iter().filter(|(change, seq)| *change > before.routes && *seq <= known).map(|(_, seq)| Value::Whole(*seq)).collect();
        if !routed.is_empty() {
            add(keeper, log, LOG_AT, Bound::Text(&Value::List(routed).write()))?;
        }
    }
    let is_whole = {
        let (log, progress) = &mut *log.lock();
        (progress.routes, progress.removals) = (changes.routes, changes.removals);
        if log.first() < first {
            log.prune(first);
        }
        log.len() == count
    };
    if is_whole {
        return Ok(());
    }
    clear();
    add(keeper, log, LOG_FROM, Bound::Whole(0))
}

fn add(keeper: &Keeper, log: &SharedLog, sql: Sql, from: Bound) -> Result<(), Trouble> {
    let mut texts = vec![String::new(); TEXTS];
    keeper.with(sql, &[from], |row| {
        let numbers = numbers(row);
        for (column, text) in (NUMBERS..).zip(&mut texts) {
            row.text_into(column, text);
        }
        let (log, progress) = &mut *log.lock();
        log.add(numbers, texts.iter().map(String::as_str));
        progress.newest = progress.newest.max(numbers.seq);
    })
}

struct Block<'a>(Reader<'a>);

impl<'a> Block<'a> {
    fn all<T>(&mut self, read: impl FnOnce(&mut Self) -> Option<T>) -> Result<T, Trouble> {
        read(self).filter(|_| self.0.is_empty()).ok_or_else(refused)
    }

    fn text(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.0.bytes()?).ok()
    }

    fn bound(&mut self) -> Option<Bound<'a>> {
        self.text().map(Bound::Text)
    }

    fn optional(&mut self) -> Option<Bound<'a>> {
        if self.0.bool()? { self.bound() } else { Some(Bound::Null) }
    }

    fn wholes<const N: usize>(&mut self) -> Option<[Bound<'a>; N]> {
        let mut values = [Bound::Null; N];
        for value in &mut values {
            *value = Bound::Whole(self.0.i64()?);
        }
        Some(values)
    }

    fn list<T>(&mut self, mut read: impl FnMut(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        let count = self.0.u32()?;
        (0..count).map(|_| read(self)).collect()
    }
}

fn clamped<'a>(value: u64) -> Bound<'a> {
    Bound::Whole(i64::try_from(value).unwrap_or(i64::MAX))
}

fn whole_bits<'a>(value: u64) -> Bound<'a> {
    Bound::Whole(value.cast_signed())
}

fn traffic_rows<'a>(block: &mut Block<'a>) -> Option<Vec<[Bound<'a>; 7]>> {
    block.list(|b| {
        let [resolution, start] = b.wholes()?;
        let (app, received, sent) = (b.bound()?, clamped(b.0.u64()?), clamped(b.0.u64()?));
        let [connections, denied] = b.wholes()?;
        Some([resolution, start, app, received, sent, connections, denied])
    })
}

fn cutoffs<'a>(block: &mut Block<'a>) -> Option<Vec<[Bound<'a>; 2]>> {
    block.list(Block::wholes)
}

fn entry<'a>(b: &mut Block<'a>) -> Option<[Bound<'a>; 24]> {
    let mut values = [Bound::Null; 24];
    for (place, value) in values.iter_mut().enumerate() {
        *value = match place {
            0 => Bound::Real(b.0.f64()?),
            6 | 12 | 13 | 18 => Bound::Whole(b.0.i64()?),
            20..=22 => b.optional()?,
            _ => b.bound()?,
        };
    }
    Some(values)
}
