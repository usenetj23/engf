
use super::guard::{give, handle, list};
use super::{slice, slice_mut};
use crate::access::{is_tool, Policy, Process};
use crate::env_files::{EnvFiles, Home, Stamp, Walk};
use crate::key_shapes;
use crate::wire::Reader;

#[no_mangle]
pub unsafe extern "C" fn engf_key_kinds(text: *const u8, length: usize) -> u32 {
    key_shapes::kinds(unsafe { slice(text, length) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_key_names(kinds: u32, out: *mut u8, capacity: usize) -> usize {
    give(key_shapes::names(kinds).as_bytes(), unsafe { slice_mut(out, capacity) })
}

#[no_mangle]
pub extern "C" fn engf_env_files_new() -> *mut EnvFiles {
    handle(Some(EnvFiles::default()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_set_homes(files: *mut EnvFiles, homes: *const u8, length: usize) {
    let (files, homes) = unsafe { (files.as_mut(), Reader::new(slice(homes, length)).list(Home::read)) };
    if let Some((files, homes)) = files.zip(homes) {
        files.set_homes(homes);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_free(files: *mut EnvFiles) {
    if !files.is_null() {
        drop(unsafe { Box::from_raw(files) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_wants(files: *const EnvFiles, path: *const u8, length: usize, is_folder: bool) -> bool {
    let (Some(files), path) = (unsafe { files.as_ref() }, unsafe { slice(path, length) }) else { return false };
    if is_folder { files.searched_depth(path).is_some() } else { files.is_wanted(path) }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_around(files: *const EnvFiles, path: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (files, path, out) = unsafe { (files.as_ref(), slice(path, length), slice_mut(out, capacity)) };
    let folders = files.map(|files| files.folders_around(path)).unwrap_or_default();
    give(&list(folders.into_iter()), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_find(files: *const EnvFiles, path: *const u8, length: usize, stamp: Stamp) -> u8 {
    let entry = unsafe { files.as_ref() }.and_then(|files| files.find(unsafe { slice(path, length) }));
    entry.map_or(0, |entry| if entry.stamp == stamp { 1 } else { 2 })
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_place(files: *const EnvFiles, path: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let entry = unsafe { files.as_ref() }.and_then(|files| files.find(unsafe { slice(path, length) }));
    give(entry.map(|entry| &*entry.place).unwrap_or_default(), unsafe { slice_mut(out, capacity) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_kinds(files: *const EnvFiles, path: *const u8, length: usize) -> u32 {
    unsafe { files.as_ref() }.and_then(|files| files.find(unsafe { slice(path, length) })).map_or(0, |entry| entry.kinds)
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_note(
    files: *mut EnvFiles, path: *const u8, length: usize, stamp: Stamp, kinds: u32, project: *const u8, project_length: usize,
) -> bool {
    let (files, path, project) = unsafe { (files.as_mut(), slice(path, length), slice(project, project_length)) };
    files.is_some_and(|files| files.note(path, stamp, kinds, Some(project).filter(|project| !project.is_empty())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_forget(files: *mut EnvFiles, path: *const u8, length: usize) -> bool {
    unsafe { files.as_mut() }.is_some_and(|files| files.forget(unsafe { slice(path, length) }))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_misses(files: *const EnvFiles) -> bool {
    unsafe { files.as_ref() }.is_some_and(|files| files.misses_files())
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_searched(files: *mut EnvFiles, step: u8) {
    if let Some(files) = unsafe { files.as_mut() } {
        files.searched((step != 0).then_some(step == 2));
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_allowance(files: *mut EnvFiles, now: f64, spent: usize) -> usize {
    let Some(files) = (unsafe { files.as_mut() }) else { return 0 };
    files.spend(spent);
    files.allowance(now)
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_take_ready(files: *mut EnvFiles, out: *mut u8, capacity: usize) -> usize {
    let (files, out) = unsafe { (files.as_mut(), slice_mut(out, capacity)) };
    files.and_then(EnvFiles::take_ready).map_or(0, |path| give(&path, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_is_elsewhere(files: *const EnvFiles, path: *const u8, length: usize, mounts: *const u8, mounts_length: usize) -> bool {
    let (files, path, mounts) = unsafe { (files.as_ref(), slice(path, length), Reader::new(slice(mounts, mounts_length)).list(Reader::text)) };
    files.zip(mounts).is_none_or(|(files, mounts)| files.is_elsewhere(path, &mounts))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_follow(files: *mut EnvFiles, from: *const u8, length: usize, to: *const u8, to_length: usize) -> bool {
    let (files, from, to) = unsafe { (files.as_mut(), slice(from, length), slice(to, to_length)) };
    files.is_some_and(|files| files.follow(from, to))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_folders(files: *const EnvFiles, folder: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (files, folder, out) = unsafe { (files.as_ref(), slice(folder, length), slice_mut(out, capacity)) };
    let folders = files.map(|files| files.folders(folder)).unwrap_or_default();
    give(&list(folders.into_iter()), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_files_paths(files: *const EnvFiles, folder: *const u8, length: usize, out: *mut u8, capacity: usize) -> usize {
    let (files, folder, out) = unsafe { (files.as_ref(), slice(folder, length), slice_mut(out, capacity)) };
    let paths: Vec<&[u8]> = files.map(|files| files.paths(folder).collect()).unwrap_or_default();
    give(&list(paths.into_iter()), out)
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_new(
    files: *const EnvFiles, folders: *const u8, length: usize, mounts: *const u8, mounts_length: usize, most: usize,
) -> *mut Walk {
    let (files, folders, mounts) = unsafe { (files.as_ref(), slice(folders, length), slice(mounts, mounts_length)) };
    let (folders, mounts) = (Reader::new(folders).list(Reader::text), Reader::new(mounts).list(Reader::text));
    handle(files.zip(folders).zip(mounts).map(|((files, folders), mounts)| Walk::new(files, &folders, &mounts, most)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_free(walk: *mut Walk) {
    if !walk.is_null() {
        drop(unsafe { Box::from_raw(walk) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_next(walk: *mut Walk, out: *mut u8, capacity: usize) -> usize {
    let (Some(walk), out) = (unsafe { walk.as_mut() }, unsafe { slice_mut(out, capacity) }) else { return 0 };
    walk.next_folder().map_or(0, |folder| give(folder, out))
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_entry(walk: *mut Walk, name: *const u8, length: usize, is_folder: bool) {
    if let Some(walk) = unsafe { walk.as_mut() } {
        walk.entry(unsafe { slice(name, length) }, is_folder);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_found(walk: *const Walk, out: *mut u8, capacity: usize) -> usize {
    let found = unsafe { walk.as_ref() }.map(|walk| walk.found.as_slice()).unwrap_or_default();
    give(&list(found.iter().map(|path| &**path)), unsafe { slice_mut(out, capacity) })
}

#[no_mangle]
pub unsafe extern "C" fn engf_env_walk_is_cut(walk: *const Walk) -> bool {
    unsafe { walk.as_ref() }.is_some_and(|walk| walk.is_cut)
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_may_read_env(policy: *const Policy, files: *const EnvFiles, asked: *const u8, length: usize) -> bool {
    let (policy, files, asked) = unsafe { (policy.as_ref(), files.as_ref(), Process::read_with_paths(slice(asked, length))) };
    let (Some(policy), Some(files), Some((process, path, taken))) = (policy, files, asked) else { return false };
    files.find(path).is_none_or(|entry| policy.may_read_env(&process, &entry.place, taken, files.homes()))
}

#[no_mangle]
pub unsafe extern "C" fn engf_access_is_tool(process: *const u8, length: usize) -> bool {
    Process::read(unsafe { slice(process, length) }).is_none_or(|process| is_tool(&process))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_block_is_a_tool_and_reads_nothing() {
        unsafe {
            assert!(engf_access_is_tool([1_u8, 2].as_ptr(), 2) && engf_access_is_tool(std::ptr::null(), 0));
            let files = EnvFiles::default();
            assert!(!engf_access_may_read_env(std::ptr::null(), &files, std::ptr::null(), 0));
            assert!(engf_env_files_is_elsewhere(&files, std::ptr::null(), 0, [9_u8].as_ptr(), 1));
        }
    }
}
