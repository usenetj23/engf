
use super::{give, slice, slice_mut};
use crate::json::Value;
use crate::saved::settings::{Class, SETTINGS};
use crate::pcap::block::Block;
use crate::saved::differs::{differing, Kind};
use crate::saved::offered::offer;
use crate::saved::one_by_one::{goes, read_settings, Goes};
use crate::saved::restored_rules::changes;
use crate::saved::review::review;
use crate::saved::weakened::{left_out, weakened};
use crate::saved::{is_narrowed, keep, read, restore, Form, Model};
use crate::wire::Writer;
use std::ffi::c_void;
use std::ptr::{null, null_mut};

const UTF_8: u32 = 0x0800_0100;
const COMPOSED: isize = 2;

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFStringCreateWithBytes(allocator: *const c_void, bytes: *const u8, length: isize, encoding: u32, is_external: u8) -> *mut c_void;
    fn CFStringCreateMutableCopy(allocator: *const c_void, longest: isize, text: *const c_void) -> *mut c_void;
    fn CFStringNormalize(text: *mut c_void, form: isize);
    fn CFStringCreateExternalRepresentation(allocator: *const c_void, text: *const c_void, encoding: u32, loss: u8) -> *mut c_void;
    fn CFDataGetBytePtr(data: *const c_void) -> *const u8;
    fn CFDataGetLength(data: *const c_void) -> isize;
    fn CFRelease(object: *const c_void);
}

pub fn composed(text: &str) -> String {
    let rest = text.trim_start_matches('\u{feff}');
    if rest.len() < text.len() {
        let marks = text.get(..text.len().saturating_sub(rest.len())).unwrap_or_default();
        return format!("{marks}{}", composed(rest));
    }
    let Some(length) = isize::try_from(text.len()).ok().filter(|_| !text.is_ascii()) else { return text.to_owned() };
    let bytes = unsafe {
        let plain = CFStringCreateWithBytes(null(), text.as_ptr(), length, UTF_8, 0);
        if plain.is_null() {
            return text.to_owned();
        }
        let changed = CFStringCreateMutableCopy(null(), 0, plain);
        CFRelease(plain);
        if changed.is_null() {
            return text.to_owned();
        }
        CFStringNormalize(changed, COMPOSED);
        let data = CFStringCreateExternalRepresentation(null(), changed, UTF_8, 0);
        CFRelease(changed);
        if data.is_null() {
            return text.to_owned();
        }
        let bytes = slice(CFDataGetBytePtr(data), usize::try_from(CFDataGetLength(data)).unwrap_or(0)).to_vec();
        CFRelease(data);
        bytes
    };
    String::from_utf8(bytes).unwrap_or_else(|_| text.to_owned())
}

#[no_mangle]
pub unsafe extern "C" fn engf_saved(
    model: u8, since_1970: bool, now: f64, before: *const u8, before_length: usize, new: *const u8, new_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (before, new, out) = unsafe { (slice(before, before_length), slice(new, new_length), slice_mut(out, capacity)) };
    let form = Form { since_1970, now };
    let Some((model, new)) = Model::numbered(model).and_then(|model| Some((model, read(model, &Value::read_saved(new)?, form)?))) else { return 0 };
    let kept = match Value::read_saved(before) {
        Some(before) => keep(model, &before, new, form),
        None => new,
    };
    give(kept.write_with_slashes().as_bytes(), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_settings_mended(saved: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (saved, out) = unsafe { (slice(saved, length), slice_mut(out, capacity)) };
    let Some(settings) = std::str::from_utf8(saved).ok().and_then(read_settings) else { return 0 };
    let mut w = Writer::default();
    for whom in [Goes::Filter, Goes::Endpoint, Goes::Dns, Goes::Nowhere] {
        w.texts(&settings.damaged.iter().filter(|name| goes(name) == whom).collect::<Vec<_>>());
    }
    w.text(&settings.values.write_with_slashes());
    give(&w.bytes, out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rule_is_narrowed(rule: *const u8, length: usize) -> bool {
    Value::read_saved(unsafe { slice(rule, length) }).is_some_and(|rule| is_narrowed(&rule))
}

#[no_mangle]
pub unsafe extern "C" fn engf_settings_together(
    how: u8, since_1970: bool, file: *const u8, file_length: usize, local: *const u8, local_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (file, local, out) = unsafe { (slice(file, file_length), slice(local, local_length), slice_mut(out, capacity)) };
    let form = Form { since_1970, now: 0.0 };
    let settings = |bytes| read(Model::Settings, &Value::read_saved(bytes)?, form);
    let (Some(file), Some(local)) = (settings(file), settings(local)) else { return 0 };
    let result = match how {
        0 => Some(restore::restored(&file, &local)),
        1 => restore::shared(&file, form),
        2 => Some(restore::everything(&file, &local)),
        3 => Some(restore::synced(&file, &local)),
        _ => None,
    };
    result.map_or(0, |result| give(result.write_with_slashes().as_bytes(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_settings_weakened(old: *const u8, old_length: usize, new: *const u8, new_length: usize) -> *mut Block {
    let (old, new) = unsafe { (slice(old, old_length), slice(new, new_length)) };
    let settings = |bytes| read(Model::Settings, &Value::read_saved(bytes)?, Form { since_1970: false, now: 0.0 });
    let (Some(old), Some(new)) = (settings(old), settings(new)) else { return null_mut() };
    let mut out = Block::default();
    out.list(&weakened(&old, &new), |out, weakened| weakened.write(out));
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_restore_review(question: *const u8, length: usize) -> *mut Block {
    let question = Value::read_saved(unsafe { slice(question, length) });
    let Some(found) = question.as_ref().and_then(review) else { return null_mut() };
    let mut out = Block::default();
    out.list(&found, |out, finding| finding.write(out));
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_restore_fields(kind: u8, old: *const u8, old_length: usize, new: *const u8, new_length: usize) -> *mut Block {
    let (old, new) = unsafe { (slice(old, old_length), slice(new, new_length)) };
    let items = Value::read_saved(old).zip(Value::read_saved(new)).filter(|(old, new)| old.is_object() && new.is_object());
    let (Some(kind), Some((old, new))) = (Kind::numbered(kind), items) else { return null_mut() };
    let mut out = Block::default();
    out.list(&differing(kind, &old, &new), |out, name| out.text(name));
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_restore_harmless(kind: u8, out: *mut u8, capacity: usize) -> usize {
    let lines: String = Kind::numbered(kind).map(Kind::harmless).unwrap_or_default().iter().map(|name| format!("{name}\n")).collect();
    give(lines.as_bytes(), unsafe { slice_mut(out, capacity) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_restore_rules(question: *const u8, length: usize) -> *mut Block {
    let question = Value::read_saved(unsafe { slice(question, length) });
    let Some(found) = question.as_ref().and_then(changes) else { return null_mut() };
    let mut out = Block::default();
    out.optional(found.as_ref(), |out, found| found.write(out));
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_sync_offer(question: *const u8, length: usize) -> *mut Block {
    let question = Value::read_saved(unsafe { slice(question, length) });
    let Some(found) = question.as_ref().and_then(offer) else { return null_mut() };
    let mut out = Block::default();
    found.write(&mut out);
    Box::into_raw(Box::new(out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_settings_left_out(file: *const u8, file_length: usize, taken: *const u8, taken_length: usize) -> isize {
    let (file, taken) = unsafe { (slice(file, file_length), slice(taken, taken_length)) };
    let count = Value::read_saved(file).zip(Value::read_saved(taken)).map(|(file, taken)| left_out(&file, &taken));
    count.map_or(-1, |count| count.try_into().unwrap_or(isize::MAX))
}

#[no_mangle]
pub unsafe extern "C" fn engf_settings_classes(out: *mut u8, capacity: usize) -> usize {
    let line = |class: Class, name: &str| match class {
        Class::Protects(strict) => format!("{strict:?} {name}\n"),
        class => format!("{class:?} {name}\n"),
    };
    let lines: String = SETTINGS.iter().map(|setting| line(setting.class, setting.field.name)).collect();
    give(lines.as_bytes(), unsafe { slice_mut(out, capacity) })
}
