
use super::{slice, slice_mut};
use crate::seen_names::{alias_scope, AliasScope, Asker, SeenNames, Source};

unsafe fn scope<'a>(text: *const u8, length: usize, present: bool) -> Option<&'a [u8]> {
    present.then(|| unsafe { slice(text, length) })
}

fn put(text: &[u8], out: &mut [u8], at: usize) -> usize {
    let end = at.saturating_add(text.len());
    if let Some(room) = out.get_mut(at..end) {
        room.copy_from_slice(text);
    }
    end
}

#[no_mangle]
pub extern "C" fn engf_seen_names_new(capacity: usize, lifetime: f64) -> *mut SeenNames {
    Box::into_raw(Box::new(SeenNames::new(capacity, lifetime)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_copy(names: *const SeenNames) -> *mut SeenNames {
    Box::into_raw(Box::new(unsafe { names.as_ref() }.cloned().unwrap_or_default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_free(names: *mut SeenNames) {
    if !names.is_null() {
        drop(unsafe { Box::from_raw(names) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_count(names: *const SeenNames) -> usize {
    unsafe { names.as_ref() }.map_or(0, SeenNames::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_record(names: *mut SeenNames, name: *const u8, name_length: usize, addresses: *const u8,
                                                addresses_length: usize, lengths: *const usize, count: usize, scope_text: *const u8,
                                                scope_length: usize, has_scope: bool, now: f64) {
    let (names, name, joined, lengths, scope) = unsafe {
        (names.as_mut(), slice(name, name_length), slice(addresses, addresses_length), slice(lengths, count),
         scope(scope_text, scope_length, has_scope))
    };
    let Some(names) = names else { return };
    let mut split = Vec::with_capacity(lengths.len());
    let mut rest = joined;
    for length in lengths {
        let Some((address, after)) = rest.split_at_checked(*length) else { return };
        split.push(address);
        rest = after;
    }
    names.record(name, &split, scope, now);
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_record_aliases(names: *mut SeenNames, name: *const u8, name_length: usize, aliases: *const u8,
                                                        aliases_length: usize, scope_text: *const u8, scope_length: usize,
                                                        has_scope: bool, now: f64) {
    let (names, name, aliases, scope) = unsafe {
        (names.as_mut(), slice(name, name_length), slice(aliases, aliases_length), scope(scope_text, scope_length, has_scope))
    };
    let Some(names) = names else { return };
    let aliases = aliases.split(|b| *b == b'\n').filter(|alias| !alias.is_empty()).map(<[u8]>::to_vec).collect();
    names.record_aliases(name, aliases, scope, now);
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_forget_aliases(names: *mut SeenNames) {
    if let Some(names) = unsafe { names.as_mut() } {
        names.forget_aliases();
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_aliases(names: *const SeenNames, name: *const u8, name_length: usize, scope_text: *const u8,
                                                 scope_length: usize, has_scope: bool, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (names, name, scope, out) = unsafe {
        (names.as_ref(), slice(name, name_length), scope(scope_text, scope_length, has_scope), slice_mut(out, capacity))
    };
    names.map_or(0, |names| put(&names.aliases(name, scope, now).join(&b'\n'), out, 0))
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_name(names: *const SeenNames, address: *const u8, address_length: usize, scope_text: *const u8,
                                              scope_length: usize, has_scope: bool, now: f64, out: *mut u8, capacity: usize) -> isize {
    let (names, address, scope, out) = unsafe {
        (names.as_ref(), slice(address, address_length), scope(scope_text, scope_length, has_scope), slice_mut(out, capacity))
    };
    match names.and_then(|names| names.name(address, scope, now)) {
        Some(name) => isize::try_from(put(name, out, 0)).unwrap_or(-1),
        None => -1,
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_addresses(names: *const SeenNames, name: *const u8, name_length: usize, scope_text: *const u8,
                                                   scope_length: usize, has_scope: bool, now: f64, out: *mut u8, capacity: usize) -> usize {
    let (names, name, scope, out) = unsafe {
        (names.as_ref(), slice(name, name_length), scope(scope_text, scope_length, has_scope), slice_mut(out, capacity))
    };
    let Some(names) = names else { return 0 };
    names.addresses(name, scope, now).into_iter().fold(0, |at, address| {
        let length = u32::try_from(address.len()).unwrap_or(u32::MAX);
        let at = put(&length.to_le_bytes(), out, at);
        put(address, out, at)
    })
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Attributed {
    pub primary_length: isize,
    pub alternative: u8,
    pub alternative_length: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_attribute(names: *const SeenNames, claim_text: *const u8, claim_length: usize, has_claim: bool,
                                                   address: *const u8, address_length: usize, scope_text: *const u8,
                                                   scope_length: usize, has_scope: bool, now: f64, out: *mut u8,
                                                   capacity: usize) -> Attributed {
    let (names, claim, address, scope, out) = unsafe {
        (names.as_ref(), scope(claim_text, claim_length, has_claim), slice(address, address_length),
         scope(scope_text, scope_length, has_scope), slice_mut(out, capacity))
    };
    let Some(names) = names else { return Attributed { primary_length: -1, ..Attributed::default() } };
    let found = names.attribute(claim, address, scope, now);
    let after = found.primary.as_deref().map_or(0, |primary| put(primary, out, 0));
    let mut attributed = Attributed {
        primary_length: if found.primary.is_some() { isize::try_from(after).unwrap_or(-1) } else { -1 },
        ..Attributed::default()
    };
    match found.alternative {
        None => {}
        Some(None) => attributed.alternative = 1,
        Some(Some(name)) => {
            attributed.alternative = 2;
            attributed.alternative_length = put(&name, out, after).saturating_sub(after);
        }
    }
    attributed
}

#[no_mangle]
pub unsafe extern "C" fn engf_seen_names_alias_scope(
    source: u8, server: *const u8, server_length: usize, port: u16, system: *const u8, system_length: usize, asker: u8,
) -> u8 {
    let (server, system) = unsafe { (slice(server, server_length), slice(system, system_length)) };
    let (Ok(server), Ok(system)) = (std::str::from_utf8(server), std::str::from_utf8(system)) else { return 0 };
    let source = match source {
        0 => Source::Shared,
        1 => Source::Program,
        2 => Source::Original,
        _ => return 0,
    };
    let asker = match asker {
        0 => Asker::NotAsked,
        2 => Asker::SystemResolver,
        3 => Asker::Program,
        _ => Asker::Unknown,
    };
    match alias_scope(source, server, port, system.lines(), asker) {
        AliasScope::Nobody => 0,
        AliasScope::Everyone => 1,
        AliasScope::Asker => 2,
        AliasScope::AskWho => 3,
    }
}
