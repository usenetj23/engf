
use super::guard::give;
use super::{slice, slice_mut};
use crate::address::is_blockable;
use crate::mcp::service::{Action, Outcome, Service};
use crate::mcp::{inside, question, without_command_line};
use crate::press::{Event, Kind, Press};
use crate::wire::Writer;
use crate::{pasted, plain};
use std::borrow::Cow;

unsafe fn text<'a>(bytes: *const u8, length: usize) -> Cow<'a, str> {
    String::from_utf8_lossy(slice(bytes, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_new(version: *const u8, length: usize) -> *mut Service {
    Box::into_raw(Box::new(Service::new(&text(version, length))))
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_free(service: *mut Service) {
    if !service.is_null() {
        drop(Box::from_raw(service));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_feed(service: *mut Service, bytes: *const u8, length: usize) {
    if let Some(service) = service.as_mut() {
        service.feed(slice(bytes, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_answered(service: *mut Service, call: u64, outcome: u8, reply: *const u8, length: usize) {
    let outcome = match outcome {
        0 => Outcome::Done,
        1 => Outcome::Refused,
        2 => Outcome::Closed,
        _ => Outcome::Failed,
    };
    if let Some(service) = service.as_mut() {
        service.answered(call, outcome, &text(reply, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_finish(service: *mut Service) {
    if let Some(service) = service.as_mut() {
        service.finish();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_take(service: *mut Service, out: *mut u8, capacity: usize) -> usize {
    let Some(service) = service.as_mut() else { return 0 };
    let mut w = Writer::default();
    w.count(service.actions.len());
    for action in &service.actions {
        match action {
            Action::Write(line) => {
                w.raw(&[0]);
                w.bytes(line.as_bytes());
            }
            Action::Send { call, is_change, request } => {
                w.raw(&[1, u8::from(*is_change)]);
                w.raw(&call.to_le_bytes());
                w.bytes(request.as_bytes());
            }
            Action::Cancel(call) => {
                w.raw(&[2]);
                w.raw(&call.to_le_bytes());
            }
        }
    }
    if w.bytes.len() <= capacity {
        service.actions.clear();
    }
    give(&w.bytes, slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_inside(request: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    inside(slice(request, length)).map_or(0, |(changes, plain)| {
        let mut bytes = vec![u8::from(changes)];
        bytes.extend(plain.write().bytes());
        give(&bytes, slice_mut(out, capacity))
    })
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_question(request: *const u8, length: usize, rules: usize, out: *mut u8, capacity: usize) -> usize {
    let asked = question::question(slice(request, length), rules);
    let (code, seconds, subject) = asked.parts();
    let mut w = Writer::default();
    w.raw(&[code]);
    w.raw(&seconds.to_le_bytes());
    w.bytes(subject.as_bytes());
    give(&w.bytes, slice_mut(out, capacity))
}

#[no_mangle]
pub extern "C" fn engf_mcp_pointless(question: u8, is_on: bool, is_built_in: bool) -> u8 {
    question::pointless(question, is_on, is_built_in) as u8
}

#[no_mangle]
pub unsafe extern "C" fn engf_pasted_rules(given: *const u8, length: usize, maximum_rules: usize, out: *mut u8, capacity: usize) -> usize {
    let given = text(given, length);
    let Some((written, root)) = pasted::read(&given) else { return 0 };
    let names = pasted::names(&root, maximum_rules);
    let mut w = Writer::default();
    w.bytes(written.as_bytes());
    for list in [&names.programs, &names.scripts, &names.by_path] {
        w.count(list.len());
        list.iter().for_each(|name| w.bytes(name.as_bytes()));
    }
    give(&w.bytes, slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_mcp_error(error: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    give(without_command_line(&text(error, length)).as_bytes(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_is_blockable(target: *const u8, length: usize) -> bool {
    is_blockable(&text(target, length))
}

#[no_mangle]
pub unsafe extern "C" fn engf_plain_line(given: *const u8, length: usize, limit: usize, marks_hidden: bool, out: *mut u8, capacity: usize) -> usize {
    give(plain::line(&text(given, length), limit, marks_hidden).as_bytes(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_plain_name(given: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    give(plain::name(&text(given, length)).as_bytes(), slice_mut(out, capacity))
}

#[no_mangle]
pub unsafe extern "C" fn engf_escaped_json(given: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    give(plain::escaped(&text(given, length)).as_bytes(), slice_mut(out, capacity))
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PressEvent {
    time: f64,
    kind: u8,
    is_hardware: bool,
    is_on_button: bool,
}

impl From<PressEvent> for Event {
    fn from(event: PressEvent) -> Self {
        let kind = match event.kind {
            0 => Kind::Down,
            1 => Kind::Up,
            2 => Kind::Space,
            3 => Kind::Tab,
            4 => Kind::Focus,
            _ => Kind::Other,
        };
        Self { kind, time: event.time, is_hardware: event.is_hardware, is_on_button: event.is_on_button }
    }
}

#[no_mangle]
pub extern "C" fn engf_press_new() -> *mut Press {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_press_free(press: *mut Press) {
    if !press.is_null() {
        drop(Box::from_raw(press));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_press_note(press: *mut Press, event: PressEvent) {
    if let Some(press) = press.as_mut() {
        press.note(event.into());
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_press_judge(press: *mut Press, event: PressEvent, armed_at: f64) -> u8 {
    press.as_mut().map_or(u8::MAX, |press| press.judge(event.into(), armed_at) as u8)
}
