
use super::slice;
use crate::registered::PublicSuffixes;
use crate::words::{Domains, Words};

#[no_mangle]
pub extern "C" fn engf_words_new() -> *mut Words {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_free(words: *mut Words) {
    if !words.is_null() {
        drop(Box::from_raw(words));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_add(words: *mut Words, word: *const u8, length: usize) {
    if let Some(words) = words.as_mut() {
        words.add(slice(word, length));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_words_in(words: *const Words, text: *const u8, length: usize) -> bool {
    words.as_ref().is_some_and(|words| words.is_in(slice(text, length)))
}

#[no_mangle]
pub extern "C" fn engf_domains_new() -> *mut Domains {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_free(domains: *mut Domains) {
    if !domains.is_null() {
        drop(Box::from_raw(domains));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_add(domains: *mut Domains, domain: *const u8, length: usize, number: u32) {
    if let Some(domains) = domains.as_mut() {
        domains.add(slice(domain, length), number);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_domains_find(domains: *const Domains, host: *const u8, length: usize) -> u32 {
    domains.as_ref().and_then(|domains| domains.find(slice(host, length))).unwrap_or(u32::MAX)
}

#[no_mangle]
pub extern "C" fn engf_public_suffixes_new() -> *mut PublicSuffixes {
    Box::into_raw(Box::default())
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_free(list: *mut PublicSuffixes) {
    if !list.is_null() {
        drop(Box::from_raw(list));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_add(list: *mut PublicSuffixes, line: *const u8, length: usize) -> bool {
    list.as_mut().is_none_or(|list| list.add(slice(line, length)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_public_suffixes_count(list: *const PublicSuffixes) -> usize {
    list.as_ref().map_or(0, PublicSuffixes::count)
}

#[no_mangle]
pub unsafe extern "C" fn engf_registrable(list: *const PublicSuffixes, host: *const u8, length: usize, by_list_alone: bool) -> usize {
    let host = slice(host, length);
    list.as_ref().map_or(length, |list| if by_list_alone { list.listed(host).len() } else { list.base(host).len() })
}
