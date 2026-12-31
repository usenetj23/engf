
use super::guard::give;
use super::{slice, slice_mut};
use crate::executions::{Execution, Table};
use crate::lineage::{Book, Key, News, Tree};

#[no_mangle]
pub extern "C" fn engf_executions_new(capacity: usize, grace: f64, eviction_batch: usize) -> *mut Table {
    Box::into_raw(Box::new(Table::new(capacity, grace, eviction_batch)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_free(table: *mut Table) {
    if !table.is_null() {
        drop(unsafe { Box::from_raw(table) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_note(table: *mut Table, pid: i32, version: i32, learned: bool, program: *const u8, length: usize, now: f64) {
    let (Some(table), program) = (unsafe { table.as_mut() }, unsafe { slice(program, length) }) else { return };
    let execution = Execution { pid, version };
    if learned { table.learned(execution, program.into(), now) } else { table.executed(execution, program.into(), now) }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_replaced(table: *mut Table, pid: i32, version: i32, now: f64) {
    if let Some(table) = unsafe { table.as_mut() } {
        table.replaced(Execution { pid, version }, now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_forked(table: *mut Table, child: i32, child_version: i32, parent: i32, parent_version: i32, now: f64) {
    if let Some(table) = unsafe { table.as_mut() } {
        table.forked(Execution { pid: child, version: child_version }, Execution { pid: parent, version: parent_version }, now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_exited(table: *mut Table, pid: i32, version: i32, now: f64) {
    if let Some(table) = unsafe { table.as_mut() } {
        table.exited(Execution { pid, version }, now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_vouch(table: *mut Table, pid: i32, version: i32, program: *const u8, length: usize) {
    let (Some(table), program) = (unsafe { table.as_mut() }, unsafe { slice(program, length) }) else { return };
    if program.is_empty() { table.forget(pid) } else { table.vouch(Execution { pid, version }, program.into()) }
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_find(table: *const Table, pid: i32, version: i32, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (table, out) = unsafe { (table.as_ref(), slice_mut(out, capacity)) };
    table.and_then(|table| table.find(Execution { pid, version }, now)).map_or(0, |program| give(program, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_executions_count(table: *const Table, all: bool) -> usize {
    unsafe { table.as_ref() }.map_or(0, |table| if all { table.stored() } else { table.running() })
}

pub struct TellingTree {
    tree: Tree,
    news: Vec<u8>,
}

impl TellingTree {
    fn tell(&mut self, news: &News) -> usize {
        self.news = if news.is_empty() { Vec::new() } else { news.write() };
        self.news.len()
    }
}

#[no_mangle]
pub extern "C" fn engf_lineage_new(capacity: usize, depth: usize) -> *mut TellingTree {
    Box::into_raw(Box::new(TellingTree { tree: Tree::new(capacity, depth), news: Vec::new() }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_free(tree: *mut TellingTree) {
    if !tree.is_null() {
        drop(unsafe { Box::from_raw(tree) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_forked(tree: *mut TellingTree, child: Key, parent: Key, program: *const u8, length: usize) {
    if let Some(telling) = unsafe { tree.as_mut() } {
        telling.tree.forked(child, parent, unsafe { slice(program, length) }.into());
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_executed(tree: *mut TellingTree, process: Key, program: *const u8, length: usize) -> usize {
    let Some(telling) = (unsafe { tree.as_mut() }) else { return 0 };
    let news = telling.tree.executed(process, unsafe { slice(program, length) }.into());
    telling.tell(&news)
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_exited(tree: *mut TellingTree, process: Key) -> usize {
    let Some(telling) = (unsafe { tree.as_mut() }) else { return 0 };
    let news = telling.tree.exited(process);
    telling.tell(&news)
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_snapshot(tree: *mut TellingTree) -> usize {
    let Some(telling) = (unsafe { tree.as_mut() }) else { return 0 };
    let news = telling.tree.snapshot();
    telling.tell(&news)
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_take(tree: *mut TellingTree, out: *mut u8, capacity: usize) -> usize {
    let (Some(telling), out) = (unsafe { tree.as_mut() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    give(&std::mem::take(&mut telling.news), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_learned(tree: *mut TellingTree, running: *const u8, length: usize) -> bool {
    unsafe { tree.as_mut() }.is_some_and(|telling| telling.tree.learned(unsafe { slice(running, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_clear(tree: *mut TellingTree) {
    if let Some(telling) = unsafe { tree.as_mut() } {
        telling.tree.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_lineage_count(tree: *const TellingTree) -> usize {
    unsafe { tree.as_ref() }.map_or(0, |telling| telling.tree.len())
}

#[no_mangle]
pub extern "C" fn engf_book_new(capacity: usize, maximum_suspects: usize, secret_window: f64) -> *mut Book {
    Box::into_raw(Box::new(Book::new(capacity, maximum_suspects, secret_window)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_free(book: *mut Book) {
    if !book.is_null() {
        drop(unsafe { Box::from_raw(book) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_apply(book: *mut Book, news: *const u8, length: usize) -> bool {
    unsafe { book.as_mut() }.is_some_and(|book| book.apply(unsafe { slice(news, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_link_ended(book: *mut Book) {
    if let Some(book) = unsafe { book.as_mut() } {
        book.link_ended();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_follows(book: *const Book) -> bool {
    unsafe { book.as_ref() }.is_some_and(Book::follows)
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_has_suspects(book: *const Book) -> bool {
    unsafe { book.as_ref() }.is_some_and(Book::has_suspects)
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_programs(book: *const Book, process: Key, out: *mut u8, capacity: usize) -> usize {
    let (book, out) = unsafe { (book.as_ref(), slice_mut(out, capacity)) };
    book.map_or(0, |book| give(&book.programs(process), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_suspicion(
    book: *mut Book, line: *const Key, count: usize, host: *const u8, host_length: usize, now: f64, out: *mut u8, capacity: usize,
) -> usize {
    let (book, line, host, out) = unsafe { (book.as_mut(), slice(line, count), slice(host, host_length), slice_mut(out, capacity)) };
    book.and_then(|book| book.suspicion(line, host, now)).map_or(0, |told| give(told, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_book_acknowledge(book: *mut Book, id: *const u8, host: *const u8, host_length: usize) {
    let (book, id, host) = unsafe { (book.as_mut(), slice(id, 16), slice(host, host_length)) };
    if let (Some(book), Ok(id)) = (book, id.try_into()) {
        book.acknowledge(id, host);
    }
}
