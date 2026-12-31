
use super::guard::give;
use super::{slice, slice_mut};
use crate::flaws::feeds::Feed;
use crate::flaws::{nvd, osv};
use crate::wire::Writer;
use crate::flaws::program::Program;
use crate::flaws::{Assessment, Product};

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok().filter(|text| !text.is_empty())
}

#[no_mangle]
pub unsafe extern "C" fn engf_flaws_program(
    path: *const u8, length: usize, port: *const u8, port_length: usize, port_version: *const u8, port_version_length: usize,
    stated: *const u8, stated_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (path, port, port_version) = unsafe { (slice(path, length), slice(port, port_length), slice(port_version, port_version_length)) };
    let (stated, out) = unsafe { (slice(stated, stated_length), slice_mut(out, capacity)) };
    let port = text(port).zip(text(port_version));
    text(path).and_then(|path| Program::of(path, port, text(stated))).map_or(0, |program| give(&program.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flaws_feed(feed: u8, bytes: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (bytes, out) = unsafe { (slice(bytes, length), slice_mut(out, capacity)) };
    Feed::of(feed).and_then(|feed| feed.read(bytes)).map_or(0, |section| give(&section.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_flaws_assess(
    sections: *const u8, length: usize, product: u8, version: *const u8, version_length: usize, today: *const u8, today_length: usize,
    out: *mut u8, capacity: usize,
) -> usize {
    let (sections, version, today) = unsafe { (slice(sections, length), slice(version, version_length), slice(today, today_length)) };
    let out = unsafe { slice_mut(out, capacity) };
    let (Some(product), Some(version)) = (Product::of(product), text(version)) else { return 0 };
    Assessment::of(sections, product, version, text(today).unwrap_or_default()).map_or(0, |found| give(&found.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_nvd_products(
    bytes: *const u8, length: usize, name: *const u8, name_length: usize, bundle: *const u8, bundle_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (bytes, name, bundle) = unsafe { (slice(bytes, length), slice(name, name_length), slice(bundle, bundle_length)) };
    let out = unsafe { slice_mut(out, capacity) };
    nvd::products(bytes, text(name).unwrap_or_default(), text(bundle).unwrap_or_default()).map_or(0, |all| give(&nvd::write_products(&all), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_nvd_page(
    bytes: *const u8, length: usize, vendor: *const u8, vendor_length: usize, product: *const u8, product_length: usize,
    version: *const u8, version_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (bytes, vendor) = unsafe { (slice(bytes, length), slice(vendor, vendor_length)) };
    let (product, version, out) = unsafe { (slice(product, product_length), slice(version, version_length), slice_mut(out, capacity)) };
    let (Some(vendor), Some(product), Some(version)) = (text(vendor), text(product), text(version)) else { return 0 };
    nvd::Page::read(bytes, vendor, product, version).map_or(0, |page| give(&page.write(), out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_osv_flaws(
    bytes: *const u8, length: usize, package: *const u8, package_length: usize, version: *const u8, version_length: usize, out: *mut u8, capacity: usize,
) -> usize {
    let (bytes, package, version) = unsafe { (slice(bytes, length), slice(package, package_length), slice(version, version_length)) };
    let out = unsafe { slice_mut(out, capacity) };
    let (Some(package), Some(version)) = (text(package), text(version)) else { return 0 };
    osv::read(bytes, package, version).map_or(0, |(found, has_more)| {
        let mut w = Writer::default();
        nvd::write_found(&mut w, &found);
        w.flag(has_more);
        give(&w.bytes, out)
    })
}
