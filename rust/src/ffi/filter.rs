
use super::{give, slice, slice_mut};
use crate::filter::block::{expressions, in_force, list, Now};
use crate::filter::contents::{Contents, Filled};
use crate::json::Value;
use crate::filter::{read_content, Update};
use crate::names::Names;
use crate::routing::Id;
use crate::rules::Rules;
use crate::wire::Writer;
use std::ptr::null_mut;
use std::sync::Arc;

#[no_mangle]
pub unsafe extern "C" fn engf_filter_read(bytes: *const u8, length: usize, is_saved: bool, boot_time: f64, refusal: *mut u8) -> *mut Update {
    let (bytes, refusal) = unsafe { (slice(bytes, length), refusal.as_mut()) };
    let read = Update::read(bytes, is_saved.then_some(boot_time));
    if let Some(refusal) = refusal {
        *refusal = read.as_ref().err().map_or(0, |refusal| *refusal as u8);
    }
    read.map_or(null_mut(), |update| Box::into_raw(Box::new(update)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_free(update: *mut Update) {
    if !update.is_null() {
        drop(unsafe { Box::from_raw(update) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_expressions(update: *const Update, out: *mut u8, capacity: usize) -> usize {
    let (update, out) = unsafe { (update.as_ref(), slice_mut(out, capacity)) };
    let mut w = Writer::default();
    w.texts(&update.map(|update| expressions(list(&update.configuration, "rules").iter())).unwrap_or_default());
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_narrowed(update: *const Update, out: *mut u32, capacity: usize) -> usize {
    let (update, out) = unsafe { (update.as_ref(), slice_mut(out, capacity)) };
    let places = update.map_or(&[][..], |update| &update.narrowed);
    out.iter_mut().zip(places).for_each(|(out, place)| *out = *place);
    places.len()
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_check(update: *mut Update, usable: *const u8, count: usize) -> u8 {
    let (update, usable) = unsafe { (update.as_mut(), slice(usable, count)) };
    let Some(update) = update else { return 2 };
    let texts = expressions(list(&update.configuration, "rules").iter());
    let letters = |text: &str| super::saved::composed(text);
    let good: std::collections::HashSet<String> = texts.iter().zip(usable).filter(|(_, usable)| **usable == 1).map(|(text, _)| letters(text)).collect();
    if texts.len() != usable.len() {
        return 2;
    }
    u8::from(!update.check(|text| good.contains(&letters(text))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_problems(update: *const Update, out: *mut u8, capacity: usize) -> usize {
    let (update, out) = unsafe { (update.as_ref(), slice_mut(out, capacity)) };
    let Some(found) = update.and_then(Update::problems) else { return 0 };
    let mut w = Writer::default();
    w.list(found, |w, problem| problem.write(w));
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_member(update: *const Update, name: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (update, name, out) = unsafe { (update.as_ref(), slice(name, length), slice_mut(out, capacity)) };
    let member = update.zip(std::str::from_utf8(name).ok()).and_then(|(update, name)| update.member(name));
    member.map_or(0, |member| give(member.write_with_slashes().as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_switch(update: *mut Update, members: *const u8, length: usize) -> bool {
    let (update, members) = unsafe { (update.as_mut(), slice(members, length)) };
    update.zip(Value::read_saved(members)).is_some_and(|(update, members)| update.switch(&members))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_rules(update: *const Update, now: *const u8, length: usize) -> *mut Rules {
    let (update, now) = unsafe { (update.as_ref(), Now::read(slice(now, length))) };
    let rules = update.zip(now).and_then(|(update, now)| update.rules(&now));
    rules.map_or(null_mut(), |rules| Box::into_raw(Box::new(rules)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_block(update: *const Update, part: u8, now: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (update, now, out) = unsafe { (update.as_ref(), Now::read(slice(now, length)), slice_mut(out, capacity)) };
    let Some((update, now)) = update.zip(now) else { return 0 };
    if part == 2 {
        let mut w = Writer::default();
        w.texts(&if now.is_strict { Vec::new() } else { expressions(in_force(&update.configuration, now.managed.as_ref()).into_iter()) });
        return give(&w.bytes, out);
    }
    update.blocks(&now).map_or(0, |blocks| give(if part == 0 { &blocks.rules } else { &blocks.routes }, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_filter_entries(update: *const Update, place: usize) -> *mut Names {
    unsafe { update.as_ref() }.and_then(|update| update.entries(place)).map_or(null_mut(), |names| Arc::into_raw(names.clone()).cast_mut())
}


#[no_mangle]
pub extern "C" fn engf_contents_new() -> *mut Contents {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_free(contents: *mut Contents) {
    if !contents.is_null() {
        drop(unsafe { Box::from_raw(contents) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_add(contents: *mut Contents, file: *const u8, length: usize) -> bool {
    let (contents, file) = unsafe { (contents.as_mut(), slice(file, length)) };
    let Some((contents, content)) = contents.zip(read_content(file)) else { return false };
    contents.add(content);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_clear(contents: *mut Contents) {
    if let Some(contents) = unsafe { contents.as_mut() } {
        contents.clear();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_fill(contents: *mut Contents, update: *mut Update) -> u8 {
    let Some((contents, update)) = (unsafe { contents.as_mut().zip(update.as_mut()) }) else { return Filled::Refused as u8 };
    contents.fill(update) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_written(contents: *mut Contents, id: *const Id, updated_at: f64) {
    if let Some((contents, id)) = unsafe { contents.as_mut().zip(id.as_ref()) } {
        contents.written(id, updated_at);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_changes(contents: *const Contents, out: *mut u8, capacity: usize) -> usize {
    let (contents, out) = unsafe { (contents.as_ref(), slice_mut(out, capacity)) };
    let Some(contents) = contents else { return 0 };
    let mut w = Writer::default();
    let unwritten: Vec<(Id, f64)> = contents.unwritten().collect();
    w.list(&unwritten, |w, (id, updated_at)| {
        w.raw(id);
        w.real(*updated_at);
    });
    for ids in [&contents.changes.gone, &contents.changes.missing] {
        w.list(ids, |w, id| w.raw(id));
    }
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_contents_file(contents: *const Contents, id: *const Id, out: *mut u8, capacity: usize) -> usize {
    let (contents, id, out) = unsafe { (contents.as_ref(), id.as_ref(), slice_mut(out, capacity)) };
    contents.zip(id).and_then(|(contents, id)| contents.get(id)).map_or(0, |content| give(content.write().as_bytes(), out))
}
