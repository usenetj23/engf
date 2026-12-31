
use super::engine::give;
use super::{slice, slice_mut};
use crate::blocked::{Address, Found as Entry, Index};
use crate::names::Names;
use crate::rules::{strict, Ask, Condition, Copied, Decision, Explained, Found, Nobody, Question, Rules, Slot, Specificity, Switches, View};
use crate::schedule::{Clock, Schedule};
use crate::wire::{Reader, Text};
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::sync::Arc;

const LONGEST_COUNTRY: usize = 16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Asker {
    context: *const c_void,
    expression: Option<unsafe extern "C" fn(context: *const c_void, expression: u32, name: u32) -> u8>,
    country: Option<unsafe extern "C" fn(context: *const c_void, out: *mut u8, capacity: usize) -> usize>,
}

#[cfg(test)]
impl Asker {
    pub const fn none() -> Self {
        Self { context: std::ptr::null(), expression: None, country: None }
    }
}

impl Ask for Asker {
    fn expression(&self, expression: u32, name: u32) -> u8 {
        self.expression.map_or(0, |ask| unsafe { ask(self.context, expression, name) })
    }

    fn country(&self) -> Option<Text> {
        let mut out = [0; LONGEST_COUNTRY];
        let length = self.country.map_or(0, |ask| unsafe { ask(self.context, out.as_mut_ptr(), out.len()) });
        out.get(..length).filter(|code| !code.is_empty()).map(Into::into)
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Asked {
    app: *const u8,
    app_length: usize,
    connection: *const u8,
    connection_length: usize,
    asker: Asker,
}

impl Asked {
    #[cfg(test)]
    pub fn of(app: &[u8], connection: &[u8], asker: Asker) -> Self {
        Self { app: app.as_ptr(), app_length: app.len(), connection: connection.as_ptr(), connection_length: connection.len(), asker }
    }

    pub(super) unsafe fn question(&self) -> Question<'_> {
        let (app, connection) = unsafe { (slice(self.app, self.app_length), slice(self.connection, self.connection_length)) };
        Question { app, connection, ask: &self.asker }
    }
}


#[no_mangle]
pub extern "C" fn engf_blocked_new() -> *mut Index {
    Arc::into_raw(Arc::<Index>::default()).cast_mut()
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_free(index: *mut Index) {
    if !index.is_null() {
        drop(unsafe { Arc::from_raw(index) });
    }
}

unsafe fn with_index(index: *mut Index, change: impl FnOnce(&mut Index)) {
    if index.is_null() {
        return;
    }
    let mut index = ManuallyDrop::new(unsafe { Arc::from_raw(index) });
    if let Some(index) = Arc::get_mut(&mut index) {
        change(index);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_list(index: *mut Index, names: *const Names) {
    let names = if names.is_null() {
        Arc::default()
    } else {
        unsafe {
            Arc::increment_strong_count(names);
            Arc::from_raw(names)
        }
    };
    unsafe { with_index(index, |index| index.add_list(names)) };
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_alias(index: *mut Index, list: u32, entry: u32, host: *const u8, length: usize) {
    unsafe { with_index(index, |index| index.add_alias(list, entry, slice(host, length))) };
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_add_address(index: *mut Index, list: u32, entry: u32, address: *const u8, length: usize) {
    unsafe { with_index(index, |index| index.add_address(list, entry, slice(address, length))) };
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_finish(index: *mut Index) {
    unsafe { with_index(index, Index::finish) };
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_holds(index: *const Index, addresses: bool) -> bool {
    let (has_names, has_addresses) = unsafe { index.as_ref() }.map_or((false, false), Index::holds);
    if addresses { has_addresses } else { has_names }
}

#[no_mangle]
pub unsafe extern "C" fn engf_blocked_best(index: *const Index, host: *const u8, host_length: usize, address: *const u8, address_length: usize, places: *const u32, place_count: usize, out: *mut Entry) -> bool {
    let (index, name, address, given, out) =
        unsafe { (index.as_ref(), slice(host, host_length), slice(address, address_length), slice(places, place_count), out.as_mut()) };
    let place = |list: u32| given.get(list as usize).copied().unwrap_or(u32::MAX);
    let ranked: Option<&dyn Fn(u32) -> u32> = if places.is_null() { None } else { Some(&place) };
    let found = index.and_then(|index| index.best((!host.is_null()).then_some(name), Address::from_bytes(address), |_| true, ranked));
    let (Some(found), Some(out)) = (found, out) else { return false };
    *out = found;
    true
}


#[no_mangle]
pub unsafe extern "C" fn engf_rules_new(bytes: *const u8, length: usize) -> *mut Rules {
    let bytes = unsafe { slice(bytes, length) };
    Rules::read(bytes).map_or(std::ptr::null_mut(), |rules| Box::into_raw(Box::new(rules)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_free(rules: *mut Rules) {
    if !rules.is_null() {
        drop(unsafe { Box::from_raw(rules) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_copies(rules: *const Rules, out: *mut Copied, capacity: usize) -> usize {
    let (rules, out) = unsafe { (rules.as_ref(), slice_mut(out, capacity)) };
    rules.map_or(0, |rules| give(rules.copies(), out))
}

fn view(is_reported: bool) -> View {
    if is_reported { View::Reported } else { View::InForce }
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_slots(rules: *const Rules, is_reported: bool, out: *mut Slot, capacity: usize) -> usize {
    let (rules, out) = unsafe { (rules.as_ref(), slice_mut(out, capacity)) };
    rules.map_or(0, |rules| give(&rules.lists().slots(view(is_reported)), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_set_index(rules: *mut Rules, is_reported: bool, number: usize, index: *const Index) -> bool {
    let Some(rules) = (unsafe { rules.as_mut() }).filter(|_| !index.is_null()) else { return false };
    let index = unsafe {
        Arc::increment_strong_count(index);
        Arc::from_raw(index)
    };
    rules.lists_mut().set_index(view(is_reported), number, index)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_traits(rules: *const Rules) -> u32 {
    unsafe { rules.as_ref() }.map_or(0, Rules::traits)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_needs_allow(rules: *const Rules, id: *const u8) -> bool {
    let (rules, id) = unsafe { (rules.as_ref(), id.cast::<[u8; 16]>().as_ref()) };
    rules.zip(id).is_some_and(|(rules, id)| rules.needs_allow(id))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_names_program(rules: *const Rules, condition: *const u8, condition_length: usize, action: u8, app: *const u8, app_length: usize) -> bool {
    let (rules, condition, app) = unsafe { (rules.as_ref(), slice(condition, condition_length), slice(app, app_length)) };
    rules.and_then(|rules| rules.names_program(condition, action, app)).unwrap_or(false)
}


#[no_mangle]
pub unsafe extern "C" fn engf_rules_decide(rules: *const Rules, asked: *const Asked, out: *mut Decision) -> bool {
    let (rules, asked, out) = unsafe { (rules.as_ref(), asked.as_ref(), out.as_mut()) };
    let decision = rules.zip(asked).and_then(|(rules, asked)| rules.decide(&unsafe { asked.question() }));
    let (Some(decision), Some(out)) = (decision, out) else { return false };
    *out = decision;
    true
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct GivenSwitches {
    filters: bool,
    lockdown: bool,
    only_monitors: bool,
    is_paused: bool,
    has_pause_end: bool,
    pause_end: f64,
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_strict(switches: GivenSwitches, asked: *const Asked) -> Decision {
    let nothing = Question { app: &[], connection: &[], ask: &Nobody };
    let question = unsafe { asked.as_ref().map(|asked| asked.question()) };
    let GivenSwitches { filters, lockdown, only_monitors, is_paused, has_pause_end, pause_end } = switches;
    let pause = is_paused.then(|| has_pause_end.then_some(pause_end));
    strict(&Switches { filters, pause, lockdown, only_monitors }, question.as_ref().unwrap_or(&nothing))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_find(rules: *const Rules, query: u8, asked: *const Asked, out: *mut Found, capacity: usize, count: *mut usize) -> bool {
    let ask: fn(&Rules, &Question) -> Option<Vec<Found>> = match query {
        0 => Rules::applying,
        1 => Rules::with_extras,
        2 => Rules::patterns,
        3 => Rules::speed_limit,
        4 => Rules::naming_a_server,
        5 => Rules::denying_all,
        _ => return false,
    };
    let (rules, asked, out, count) = unsafe { (rules.as_ref(), asked.as_ref(), slice_mut(out, capacity), count.as_mut()) };
    let found = rules.zip(asked).and_then(|(rules, asked)| ask(rules, &unsafe { asked.question() }));
    let (Some(found), Some(count)) = (found, count) else { return false };
    *count = give(&found, out);
    true
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_explain(rules: *const Rules, asked: *const Asked, decider: *const u8, out: *mut Explained, capacity: usize, count: *mut usize) -> bool {
    let (rules, asked, decider, out, count) =
        unsafe { (rules.as_ref(), asked.as_ref(), decider.cast::<[u8; 16]>().as_ref(), slice_mut(out, capacity), count.as_mut()) };
    let found = rules.zip(asked).and_then(|(rules, asked)| rules.explain(&unsafe { asked.question() }, decider.copied()));
    let (Some(found), Some(count)) = (found, count) else { return false };
    *count = give(&found, out);
    true
}


#[repr(C)]
#[derive(Clone, Copy)]
pub struct CalendarMoment {
    time: f64,
    is_known: bool,
    weekday: u8,
    minute: u16,
}

impl CalendarMoment {
    fn parts(self) -> (f64, Option<Clock>) {
        (self.time, self.is_known.then_some(Clock { weekday: self.weekday, minute: self.minute }))
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_moved(rules: *const Rules, since: CalendarMoment, now: CalendarMoment) -> u32 {
    unsafe { rules.as_ref() }.map_or(0, |rules| rules.moved(since.parts(), now.parts()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_last_moment(rules: *const Rules, now: f64) -> f64 {
    unsafe { rules.as_ref() }.map_or(now, |rules| rules.last_moment(now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_cuts(rules: *const Rules, asked: *const Asked, old: *const Rules, before: *const Asked) -> bool {
    let (rules, asked, old, before) = unsafe { (rules.as_ref(), asked.as_ref(), old.as_ref(), before.as_ref()) };
    let cuts = rules.zip(asked).zip(old.zip(before)).and_then(|((rules, asked), (old, before))| unsafe { rules.cuts(&asked.question(), old, &before.question()) });
    cuts.unwrap_or(true)
}

#[no_mangle]
pub unsafe extern "C" fn engf_rules_schedule_cuts(rules: *const Rules, asked: *const Asked, since: *const Asked) -> bool {
    let (rules, asked, since) = unsafe { (rules.as_ref(), asked.as_ref(), since.as_ref()) };
    let cuts = rules.zip(asked.zip(since)).and_then(|(rules, (asked, since))| unsafe { rules.schedule_cuts(&asked.question(), &since.question()) });
    cuts.unwrap_or(true)
}


#[no_mangle]
pub unsafe extern "C" fn engf_rules_specificity(bytes: *const u8, length: usize) -> Specificity {
    let mut r = Reader::new(unsafe { slice(bytes, length) });
    Condition::read(&mut r).filter(|_| r.is_empty()).map(|condition| condition.specificity()).unwrap_or_default()
}

#[no_mangle]
pub unsafe extern "C" fn engf_schedule_is_open(bytes: *const u8, length: usize, weekday: u8, minute: u16) -> bool {
    let mut r = Reader::new(unsafe { slice(bytes, length) });
    Schedule::read(&mut r).filter(|_| r.is_empty()).is_some_and(|schedule| schedule.is_open(Clock { weekday, minute }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::samples::{rule, sample, to, ALLOW};
    use std::ptr::null;

    #[test]
    fn a_connection_that_cannot_be_read_ends() {
        let (rules, c) = (sample(&[rule(1, ALLOW)]).read(), to("a.test"));
        let (app, bytes) = (c.app(), c.bytes());
        let (whole, cut) = (Asked::of(&app, &bytes, Asker::none()), Asked::of(&app, &bytes[..9], Asker::none()));
        unsafe {
            assert!(!engf_rules_cuts(&rules, &whole, &rules, &whole) && !engf_rules_schedule_cuts(&rules, &whole, &whole));
            for asked in [&raw const cut, null()] {
                assert!(engf_rules_cuts(&rules, asked, &rules, &whole) && engf_rules_schedule_cuts(&rules, asked, &whole));
            }
            assert!(engf_rules_cuts(null(), &whole, &rules, &whole) && engf_rules_cuts(&rules, &whole, null(), &whole) && engf_rules_schedule_cuts(null(), &whole, &whole));
        }
    }
}
