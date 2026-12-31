
use super::sqlite::keeper::{Access, Keeper, Trouble};
use super::sqlite::migrations::STEPS;
use super::sqlite::Value;
use super::{give, slice, slice_mut};
use crate::store::asked;
use crate::store::before::copy_setup;
use crate::store::copies::{copy, remove_unfinished, CopyFailure};
use crate::store::history::{self, Changes, Question, SharedLog, Write};
use crate::names::Names;
use crate::store::macports;
use crate::store::write::settings::{move_setting, save_setting, Move};
use crate::store::write::{self, Table};
use std::ffi::{c_int, c_void, OsStr};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const MISUSE: c_int = 21;
const UNKNOWN: c_int = 5;
const NOT_PERMITTED: c_int = 1;

extern "C" {
    fn fsync(file: c_int) -> c_int;
    fn kill(process: c_int, signal: c_int) -> c_int;
}

pub fn sync(file: &File) -> io::Result<()> {
    if unsafe { fsync(file.as_raw_fd()) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

pub fn is_running(process: i32) -> bool {
    process > 0 && (unsafe { kill(process, 0) } == 0 || io::Error::last_os_error().raw_os_error() == Some(NOT_PERMITTED))
}

pub struct Held {
    keeper: Option<Keeper>,
    has_log: bool,
    code: c_int,
    message: String,
    changes: Changes,
    answer: Vec<u8>,
}

impl Held {
    fn open(path: &[u8], access: Access) -> Self {
        let mut held = Self { keeper: None, has_log: false, code: 0, message: String::new(), changes: Changes::default(), answer: Vec::new() };
        match Keeper::open(path, access) {
            Ok(keeper) => held.keeper = Some(keeper),
            Err(trouble) => _ = held.note(Err(trouble)),
        }
        held
    }

    fn note(&mut self, result: Result<(), Trouble>) -> c_int {
        (self.code, self.message) = result.map_or_else(|trouble| (trouble.failure.0, trouble.message), |()| (0, String::new()));
        self.code
    }

    fn note_copy(&mut self, result: Result<(), CopyFailure>) -> c_int {
        match result {
            Ok(()) => self.note(Ok(())),
            Err(CopyFailure::Database(trouble)) => self.note(Err(trouble)),
            Err(CopyFailure::File(error)) => {
                (self.code, self.message) = (error.raw_os_error().unwrap_or(UNKNOWN).saturating_neg(), error.to_string());
                self.code
            }
        }
    }

    fn with(&mut self, body: impl FnOnce(&mut Keeper) -> Result<(), Trouble>) -> c_int {
        self.with_changes(|keeper, _| body(keeper))
    }

    fn with_changes(&mut self, body: impl FnOnce(&mut Keeper, &mut Changes) -> Result<(), Trouble>) -> c_int {
        let Some(keeper) = &mut self.keeper else { return MISUSE };
        let result = body(keeper, &mut self.changes);
        self.note(result)
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_open(path: *const u8, length: usize, access: u8) -> *mut Held {
    let path = unsafe { slice(path, length) };
    let access = match access {
        0 => Access::Memory,
        1 => Access::File,
        _ => Access::ReadOnly,
    };
    Box::into_raw(Box::new(Held::open(path, access)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_prepare(held: *mut Held, version: usize) -> c_int {
    let Some(held) = (unsafe { held.as_mut() }) else { return MISUSE };
    let mut has_log = false;
    let code = held.with(|keeper| {
        has_log = keeper.prepare(version)?;
        Ok(())
    });
    held.has_log = has_log;
    code
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_tidy(path: *const u8, length: usize) {
    remove_unfinished(Path::new(OsStr::from_bytes(unsafe { slice(path, length) })));
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_close(held: *mut Held) {
    if !held.is_null() {
        drop(unsafe { Box::from_raw(held) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_code(held: *const Held) -> c_int {
    unsafe { held.as_ref() }.map_or(MISUSE, |held| held.code)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_message(held: *const Held, out: *mut u8, capacity: usize) -> usize {
    let (held, out) = unsafe { (held.as_ref(), slice_mut(out, capacity)) };
    held.map_or(0, |held| give(held.message.as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_has_log(held: *const Held) -> bool {
    unsafe { held.as_ref() }.is_some_and(|held| held.has_log)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_version(held: *const Held) -> usize {
    unsafe { held.as_ref() }.and_then(|held| held.keeper.as_ref()?.version().ok()).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn engf_database_latest() -> usize {
    STEPS.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_begin(held: *mut Held) -> c_int {
    unsafe { held.as_mut() }.map_or(MISUSE, |held| held.with(Keeper::begin))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_end(held: *mut Held, keeps: bool) -> c_int {
    unsafe { held.as_mut() }.map_or(MISUSE, |held| held.with(|keeper| keeper.end(keeps)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_depth(held: *const Held) -> u32 {
    unsafe { held.as_ref() }.and_then(|held| held.keeper.as_ref()).map_or(0, Keeper::depth)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_is_lost(held: *const Held) -> bool {
    unsafe { held.as_ref() }.and_then(|held| held.keeper.as_ref()).is_some_and(Keeper::is_lost)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_rewrite(held: *mut Held) -> c_int {
    unsafe { held.as_mut() }.map_or(MISUSE, |held| held.with(|keeper| keeper.rewrite()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_empty_log(held: *mut Held, is_empty: *mut bool) -> c_int {
    let (Some(held), Some(is_empty)) = (unsafe { held.as_mut() }, unsafe { is_empty.as_mut() }) else { return MISUSE };
    *is_empty = false;
    held.with(|keeper| {
        *is_empty = keeper.empty_log()?;
        Ok(())
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_copy(held: *mut Held, path: *const u8, length: usize) -> c_int {
    let (held, path) = unsafe { (held.as_mut(), slice(path, length)) };
    let Some((held, keeper)) = held.and_then(|held| held.keeper.take().map(|keeper| (held, keeper))) else { return MISUSE };
    let copied = copy(&keeper, Path::new(OsStr::from_bytes(path)));
    held.keeper = Some(keeper);
    held.note_copy(copied)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_copy_setup(held: *mut Held, live: *const u8, live_length: usize, target: *const u8, target_length: usize) -> c_int {
    let (held, live, target) = unsafe { (held.as_mut(), slice(live, live_length), slice(target, target_length)) };
    let path = |bytes| Path::new(OsStr::from_bytes(bytes));
    let Some((held, mut keeper)) = held.and_then(|held| held.keeper.take().map(|keeper| (held, keeper))) else { return MISUSE };
    let copied = copy_setup(&mut keeper, path(live), path(target));
    held.keeper = Some(keeper);
    held.note_copy(copied)
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_save_items(held: *mut Held, table: u8, items: *const u8, length: usize, now: f64) -> c_int {
    let (held, items) = unsafe { (held.as_mut(), slice(items, length)) };
    held.zip(Table::numbered(table)).map_or(MISUSE, |(held, table)| held.with(|keeper| write::save(keeper, table, items, now)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_delete_items(held: *mut Held, table: u8, ids: *const u8, length: usize) -> c_int {
    let (held, ids) = unsafe { (held.as_mut(), slice(ids, length)) };
    held.zip(Table::numbered(table)).map_or(MISUSE, |(held, table)| held.with(|keeper| write::delete(keeper, table, ids)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_save_setting(held: *mut Held, key: *const u8, key_length: usize, value: *const u8, length: usize) -> c_int {
    let (held, key, value) = unsafe { (held.as_mut(), slice(key, key_length), slice(value, length)) };
    let (Some(held), Ok(key), Ok(value)) = (held, std::str::from_utf8(key), std::str::from_utf8(value)) else { return MISUSE };
    held.with(|keeper| save_setting(keeper, key, value))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_move_setting(held: *mut Held, change: u8, key: *const u8, length: usize) -> c_int {
    let (held, key) = unsafe { (held.as_mut(), slice(key, length)) };
    let (Some(held), Some(change), Ok(key)) = (held, Move::numbered(change), std::str::from_utf8(key)) else { return MISUSE };
    held.with(|keeper| move_setting(keeper, change, key))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_delete_setup(held: *mut Held) -> c_int {
    let held = unsafe { held.as_mut() };
    held.map_or(MISUSE, |held| held.with(write::delete_all))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_replace_rules(held: *mut Held, groups: *const u8, groups_length: usize, rules: *const u8, length: usize, now: f64) -> c_int {
    let (held, groups, rules) = unsafe { (held.as_mut(), slice(groups, groups_length), slice(rules, length)) };
    held.map_or(MISUSE, |held| held.with(|keeper| write::replace_rules(keeper, groups, rules, now)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_save_blocklist(held: *mut Held, list: *const u8, length: usize, names: *const Names, drops_key: bool, now: f64) -> c_int {
    let (held, list, names) = unsafe { (held.as_mut(), slice(list, length), names.as_ref()) };
    held.map_or(MISUSE, |held| held.with(|keeper| write::save_blocklist(keeper, list, names, drops_key, now)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_delete_blocklist(held: *mut Held, id: *const u8, length: usize) -> c_int {
    let (held, id) = unsafe { (held.as_mut(), slice(id, length)) };
    held.map_or(MISUSE, |held| held.with(|keeper| write::delete_blocklist(keeper, &String::from_utf8_lossy(id))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_write_history(held: *mut Held, what: u8, block: *const u8, length: usize) -> c_int {
    let (held, block) = unsafe { (held.as_mut(), slice(block, length)) };
    held.zip(Write::numbered(what)).map_or(MISUSE, |(held, what)| held.with_changes(|keeper, changes| history::write(keeper, changes, what, block)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_read_history(held: *mut Held, what: u8, block: *const u8, length: usize) -> c_int {
    let (held, block) = unsafe { (held.as_mut(), slice(block, length)) };
    held.zip(Question::numbered(what)).map_or(MISUSE, |(held, what)| {
        let mut answer = Vec::new();
        let code = held.with(|keeper| {
            answer = history::read(keeper, what, block)?;
            Ok(())
        });
        held.answer = answer;
        code
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_answer(held: *mut Held, out: *mut u8, capacity: usize) -> usize {
    let (held, out) = unsafe { (held.as_mut(), slice_mut(out, capacity)) };
    let Some(held) = held else { return 0 };
    let length = give(&held.answer, out);
    if length <= capacity {
        held.answer = Vec::new();
    }
    length
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_refresh_log(held: *mut Held, log: *const SharedLog, last: f64) -> c_int {
    let (held, log) = unsafe { (held.as_mut(), log.as_ref()) };
    held.zip(log).map_or(MISUSE, |(held, log)| held.with_changes(|keeper, changes| history::refresh(keeper, changes, log, Some(last).filter(|last| !last.is_nan()))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_run(held: *mut Held, what: u8, values: *const Value, columns: usize, rows: usize) -> c_int {
    let (Some(sql), Some(count)) = (asked::numbered(what), columns.checked_mul(rows)) else { return MISUSE };
    let (held, values) = unsafe { (held.as_mut(), slice(values, count)) };
    let bound: Option<Vec<_>> = values.iter().map(|value| unsafe { value.bound() }).collect();
    held.zip(bound).map_or(MISUSE, |(held, bound)| {
        held.with(|keeper| if columns == 0 { keeper.with(sql, &[], |_| ()) } else { keeper.repeat(sql, bound.chunks(columns)) })
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_database_each(
    held: *mut Held, what: u8, values: *const Value, count: usize, context: *mut c_void, take: Option<extern "C" fn(*mut c_void, *const Value, usize) -> bool>,
) -> c_int {
    let (Some(sql), Some(take)) = (asked::numbered(what), take) else { return MISUSE };
    let (held, values) = unsafe { (held.as_mut(), slice(values, count)) };
    let bound: Option<Vec<_>> = values.iter().map(|value| unsafe { value.bound() }).collect();
    let (mut found, mut goes_on) = (Vec::new(), true);
    held.zip(bound).map_or(MISUSE, |(held, bound)| {
        held.with(|keeper| {
            keeper.with(sql, &bound, |row| {
                if goes_on {
                    row.values(&mut found);
                    goes_on = take(context, found.as_ptr(), found.len());
                }
            })
        })
    })
}

#[no_mangle]
pub extern "C" fn engf_database_statements() -> usize {
    (0..=u8::MAX).filter(|number| asked::numbered(*number).is_some()).count()
}

#[no_mangle]
pub unsafe extern "C" fn engf_macports_port(registry: *const u8, registry_length: usize, path: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (registry, path, out) = unsafe { (slice(registry, registry_length), slice(path, length), slice_mut(out, capacity)) };
    give(&macports::port(registry, path).unwrap_or_default(), out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_failed_is_forgotten_with_the_next_call() {
        let said = |held: *const Held| {
            let mut text = [0u8; 200];
            let length = unsafe { engf_database_message(held, text.as_mut_ptr(), text.len()) };
            (unsafe { engf_database_code(held) }, String::from_utf8(text[..length].to_vec()).unwrap())
        };
        let nothing = (0, String::new());
        unsafe {
            let held = engf_database_open([].as_ptr(), 0, 0);
            assert_eq!((said(held), engf_database_prepare(held, engf_database_latest())), (nothing.clone(), 0));
            let path = b"/nonexistent/folder/copy";
            assert!(engf_database_copy(held, path.as_ptr(), path.len()) < 0);
            assert!(said(held).0 < 0 && !said(held).1.is_empty());
            assert_eq!((engf_database_begin(held), said(held)), (0, nothing.clone()));
            assert_eq!((engf_database_rewrite(held), said(held).0), (1, 1));
            assert_eq!((engf_database_end(held, true), said(held)), (0, nothing.clone()));
            let mut is_empty = false;
            assert_eq!((engf_database_empty_log(held, &mut is_empty), said(held)), (0, nothing));
            engf_database_close(held);
        }
    }
}
