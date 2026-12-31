
use crate::ffi::database::is_running;
use crate::ffi::sqlite::keeper::{Keeper, Trouble};
use crate::saved::text::id;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const UNFINISHED: &str = ".copy-";

#[derive(Debug)]
pub enum CopyFailure {
    Database(Trouble),
    File(io::Error),
}

impl From<io::Error> for CopyFailure {
    fn from(error: io::Error) -> Self {
        Self::File(error)
    }
}

pub fn copy(keeper: &Keeper, target: &Path) -> Result<(), CopyFailure> {
    beside(target, |copy, parent| write(keeper, copy, target, parent, flush))
}

pub fn beside(target: &Path, body: impl FnOnce(&Path, &Path) -> Result<(), CopyFailure>) -> Result<(), CopyFailure> {
    let (Some(parent), Some(name)) = (target.parent(), target.file_name()) else { return Err(io::Error::from(io::ErrorKind::InvalidInput).into()) };
    DirBuilder::new().recursive(true).mode(0o700).create(parent)?;
    let folder = private_folder(parent)?;
    let written = body(&folder.join(name), parent);
    let _ = fs::remove_dir_all(&folder);
    written
}

pub fn private_folder(parent: &Path) -> io::Result<PathBuf> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos());
    let mut names = (0..100).map(|more| parent.join(format!("{UNFINISHED}{}-{}", std::process::id(), now.saturating_add(more))));
    let made = names.find_map(|folder| match DirBuilder::new().mode(0o700).create(&folder) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => None,
        made => Some(made.map(|()| folder)),
    });
    made.unwrap_or_else(|| Err(io::Error::from(io::ErrorKind::AlreadyExists)))
}

pub fn write(keeper: &Keeper, copy: &Path, target: &Path, parent: &Path, flush: impl Fn(&Path) -> io::Result<()>) -> Result<(), CopyFailure> {
    let path = copy.to_str().ok_or(io::Error::from(io::ErrorKind::InvalidInput))?;
    keeper.copy_into(path).map_err(CopyFailure::Database)?;
    place(copy, target, parent, flush)
}

pub fn place(copy: &Path, target: &Path, parent: &Path, flush: impl Fn(&Path) -> io::Result<()>) -> Result<(), CopyFailure> {
    fs::set_permissions(copy, Permissions::from_mode(0o600))?;
    flush(copy)?;
    fs::rename(copy, target)?;
    Ok(flush(parent)?)
}

#[cfg(test)]
thread_local! {
    pub static FLUSHED: std::cell::RefCell<Vec<PathBuf>> = const { std::cell::RefCell::new(Vec::new()) };
}

pub fn flush(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    FLUSHED.with_borrow_mut(|flushed| flushed.push(path.to_owned()));
    let file = File::open(path)?;
    file.sync_all().or_else(|_| crate::ffi::database::sync(&file))
}

pub fn remove_unfinished(database: &Path) {
    let Some(entries) = database.parent().and_then(|folder| fs::read_dir(folder).ok()) else { return };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(rest) = name.to_str().and_then(|name| name.strip_prefix(UNFINISHED)) else { continue };
        if !is_left_over(rest) {
            continue;
        }
        let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
        let _ = if is_folder { fs::remove_dir_all(entry.path()) } else { fs::remove_file(entry.path()) };
    }
}

fn is_left_over(name: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let numbers = name.split_once('-').filter(|(process, time)| is_number(process) && is_number(time));
    numbers.is_some_and(|(process, _)| process.parse().is_ok_and(|process| !is_running(process))) || id(name).is_some()
}
