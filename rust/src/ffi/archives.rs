
use super::saved::composed;
use super::{give, slice, slice_mut};
use crate::archives::{check, fingerprint, header, reach, File, Refusal};
use crate::audit::Entry;
use crate::json::Value;
use crate::names::Names;
use crate::saved::archives::Kind;
use crate::saved::{read, Form, Model};
use crate::wire::Writer;
use std::collections::HashSet;
use std::ptr::null_mut;
use std::sync::Arc;

fn usable(expressions: &[String], usable: &[u8]) -> impl Fn(&str) -> bool {
    let answered = expressions.iter().zip(usable).filter(|_| expressions.len() == usable.len());
    let taken: HashSet<String> = answered.filter(|(_, usable)| **usable == 1).map(|(known, _)| composed(known)).collect();
    move |text| taken.contains(&composed(text))
}

#[no_mangle]
pub unsafe extern "C" fn engf_reach(question: *const u8, length: usize, names: *const Names, out: *mut u8, capacity: usize) -> usize {
    let (question, names, out) = unsafe { (slice(question, length), names.as_ref(), slice_mut(out, capacity)) };
    let none = Names::default();
    reach::answer(question, names.unwrap_or(&none)).map_or(0, |verdicts| give(&verdicts, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_read(kind: u8, bytes: *const u8, length: usize, refusal: *mut u8) -> *mut File {
    let (bytes, refusal) = unsafe { (slice(bytes, length), refusal.as_mut()) };
    let read = Kind::numbered(kind).ok_or(Refusal::Unreadable).and_then(|kind| File::read(kind, bytes));
    if let Some(refusal) = refusal {
        *refusal = read.as_ref().err().map_or(0, |refusal| if *refusal == Refusal::TooLarge { 1 } else { 2 });
    }
    read.map_or(null_mut(), |file| Box::into_raw(Box::new(file)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_make(
    kind: u8, new: *const u8, new_length: usize, lists: *const *const Names, count: usize, before: *const u8, before_length: usize,
) -> *mut File {
    let (new, before) = unsafe { (slice(new, new_length), slice(before, before_length)) };
    let lists = unsafe { slice(lists, count).iter().map(|names| names.as_ref().cloned().unwrap_or_default()).collect() };
    let file = Kind::numbered(kind).and_then(|kind| File::make(kind, new, lists, before));
    file.map_or(null_mut(), |file| Box::into_raw(Box::new(file)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_free(file: *mut File) {
    if !file.is_null() {
        drop(unsafe { Box::from_raw(file) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_expressions(file: *const File, out: *mut u8, capacity: usize) -> usize {
    let (file, out) = unsafe { (file.as_ref(), slice_mut(out, capacity)) };
    let mut w = Writer::default();
    w.texts(&file.map(File::expressions).unwrap_or_default());
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_check(file: *mut File, good: *const u8, count: usize, out: *mut u8, capacity: usize) -> usize {
    let (file, good, out) = unsafe { (file.as_mut(), slice(good, count), slice_mut(out, capacity)) };
    let found = file.map_or(Some(Refusal::Unreadable), |file| {
        let expressions = file.expressions();
        file.check(usable(&expressions, good))
    });
    let mut w = Writer::default();
    if let Some(refusal) = found {
        refusal.write(&mut w);
    }
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_known(file: *const File, out: *mut u8, capacity: usize) -> usize {
    let (file, out) = unsafe { (file.as_ref(), slice_mut(out, capacity)) };
    file.and_then(File::known).map_or(0, |known| give(known.write().as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_entries(file: *const File, list: usize) -> *mut Names {
    let names = unsafe { file.as_ref() }.and_then(|file| file.entries(list)).filter(|names| !names.is_empty());
    names.map_or(null_mut(), |names| Arc::into_raw(Arc::new(names.clone())).cast_mut())
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_written(file: *const File, length: *mut usize) -> *const u8 {
    let (file, length) = unsafe { (file.as_ref(), length.as_mut()) };
    let written = file.map(File::written).unwrap_or_default();
    if let Some(length) = length {
        *length = written.len();
    }
    written.as_ptr()
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_fingerprint(file: *const File, out: *mut u8, capacity: usize) -> usize {
    let (file, out) = unsafe { (file.as_ref(), slice_mut(out, capacity)) };
    file.and_then(File::fingerprint).map_or(0, |digest| give(digest.as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_left_out(file: *const File, out: *mut u8, capacity: usize) -> usize {
    let (file, out) = unsafe { (file.as_ref(), slice_mut(out, capacity)) };
    let mut w = Writer::default();
    let texts: Vec<String> = file.map(File::left_out).unwrap_or_default().into_iter().flat_map(|(id, digest)| [id, digest]).collect();
    w.texts(&texts);
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_differing_settings(one: *const File, other: *const File, out: *mut u8, capacity: usize) -> usize {
    let (one, other, out) = unsafe { (one.as_ref(), other.as_ref(), slice_mut(out, capacity)) };
    let mut w = Writer::default();
    w.texts(&one.zip(other).map(|(one, other)| one.differing_settings(other)).unwrap_or_default());
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_same(one: *const File, other: *const File) -> bool {
    unsafe { one.as_ref().zip(other.as_ref()) }.is_some_and(|(one, other)| one.says_the_same(other))
}

#[no_mangle]
pub unsafe extern "C" fn engf_file_header(bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    header(bytes).map_or(0, |header| give(header.write().as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_names_digest(names: *const Names, out: *mut u8, capacity: usize) -> usize {
    let (names, out) = unsafe { (names.as_ref(), slice_mut(out, capacity)) };
    give(names.map_or_else(|| fingerprint::entries(&Names::default()), fingerprint::entries).as_bytes(), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rule_faults(rule: *const u8, length: usize, is_usable: bool, out: *mut u8, capacity: usize) -> isize {
    let (rule, out) = unsafe { (slice(rule, length), slice_mut(out, capacity)) };
    let rule = Value::read_saved(rule).and_then(|rule| read(Model::Rule, &rule, Form { since_1970: true, now: 0.0 }));
    let Some(rule) = rule else { return -1 };
    let faults: Vec<u8> = check::rule_faults(&rule, |_| is_usable).into_iter().map(|fault| fault as u8).collect();
    isize::try_from(give(&faults, out)).unwrap_or(-1)
}

#[no_mangle]
pub unsafe extern "C" fn engf_audit_next(sequence: i64, previous: super::Text, time: i64, event: super::Text, detail: super::Text, out: *mut u8, capacity: usize) -> usize {
    let (previous, event, detail, out) = unsafe { (super::string(previous), super::string(event), super::string(detail), slice_mut(out, capacity)) };
    let entry = Entry::after(sequence, if previous.is_empty() { crate::audit::START } else { &previous }, time, &event, &detail);
    let mut w = Writer::default();
    w.text(&format!("{}\n", entry.line()));
    entry.write(&mut w);
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_audit_read(line: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (line, out) = unsafe { (slice(line, length), slice_mut(out, capacity)) };
    let mut w = Writer::default();
    let Some(entry) = Entry::read(line) else { return 0 };
    entry.write(&mut w);
    give(&w.bytes, out)
}

#[derive(Default)]
pub struct Chain {
    count: i64,
    last: Option<String>,
}

#[no_mangle]
pub extern "C" fn engf_audit_chain_new() -> *mut Chain {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_audit_chain_free(chain: *mut Chain) {
    if !chain.is_null() {
        drop(unsafe { Box::from_raw(chain) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_audit_chain_add(chain: *mut Chain, line: *const u8, length: usize) -> bool {
    let (chain, line) = unsafe { (chain.as_mut(), slice(line, length)) };
    let Some((chain, entry)) = chain.zip(Entry::read(line)) else { return false };
    let follows = entry.follows(chain.count, chain.last.as_deref().unwrap_or(crate::audit::START));
    if follows {
        *chain = Chain { count: entry.sequence, last: Some(entry.hash) };
    }
    follows
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_expressions_are_found_by_their_letters() {
        let expressions: Vec<String> = (0..40_000).map(|number| format!("za\u{17c}o\u{301}{number}")).collect();
        let answers: Vec<u8> = (0..40_000).map(|number| u8::from(number % 2 == 0)).collect();
        let is_usable = usable(&expressions, &answers);
        for (number, text) in expressions.iter().enumerate() {
            assert_eq!(is_usable(text), number % 2 == 0, "{text}");
        }
        assert!(is_usable("za\u{17c}\u{f3}0") && !is_usable("za\u{17c}\u{f3}1") && !is_usable("other"));
        assert!(!usable(&expressions, &answers[1..])("za\u{17c}o\u{301}2"), "not an answer for each");
    }
}
