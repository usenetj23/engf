
use crate::access::Process;
use crate::guarded::{joined, usable_homes};
use crate::wire::{Reader, Text};

const SHELL_FILES: [&str; 9] = [".zshenv", ".zprofile", ".zshrc", ".zlogin", ".zlogout", ".bash_profile", ".bash_login", ".bashrc", ".profile"];
const ROOT_HOME: &str = "/private/var/root";
const SYSTEM_SHELL_FILES: [&str; 9] = [
    "/private/etc/zshenv", "/private/etc/zprofile", "/private/etc/zshrc", "/private/etc/zlogin", "/private/etc/zlogout", "/private/etc/profile",
    "/private/etc/bashrc", "/private/etc/zshrc_Apple_Terminal", "/private/etc/bashrc_Apple_Terminal",
];
const CRON_TABS: &str = "/private/var/at/tabs/";
const CRON_SYSTEM: &str = "/private/etc/crontab";
const HOOK_FILES: [&str; 2] = ["/private/var/root/Library/Preferences/com.apple.loginwindow.plist", "/Library/Preferences/com.apple.loginwindow.plist"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Place {
    Shell = 0,
    Cron = 1,
    Hooks = 2,
}

pub struct Places {
    pub files: Vec<Text>,
    pub folders: Vec<Text>,
}

impl Places {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let homes = usable_homes(r.list(Reader::text)?);
        if !r.is_empty() {
            return None;
        }
        let root = Text::from(ROOT_HOME.as_bytes());
        let own = homes
            .iter()
            .filter(|home| ***home != *ROOT_HOME.as_bytes())
            .chain([&root])
            .flat_map(|home| SHELL_FILES.iter().map(move |name| joined(&[home, b"/", name.as_bytes()])));
        let system = SYSTEM_SHELL_FILES.iter().chain([CRON_SYSTEM].iter()).chain(HOOK_FILES.iter()).map(|path| Text::from(path.as_bytes()));
        Some(Self { files: own.chain(system).collect(), folders: vec![Text::from(CRON_TABS.as_bytes())] })
    }

    pub fn place(&self, path: &[u8]) -> Option<Place> {
        if let Some(name) = path.strip_prefix(CRON_TABS.as_bytes()) {
            let is_table = !name.is_empty() && !name.contains(&b'/') && !name.starts_with(b".") && !name.starts_with(b"tmp.");
            return is_table.then_some(Place::Cron);
        }
        if !self.files.iter().any(|file| **file == *path) {
            return None;
        }
        Some(if path == CRON_SYSTEM.as_bytes() {
            Place::Cron
        } else if HOOK_FILES.iter().any(|file| file.as_bytes() == path) {
            Place::Hooks
        } else {
            Place::Shell
        })
    }

    pub fn first(&self, paths: &[&[u8]]) -> Option<(usize, Place)> {
        paths.iter().enumerate().find_map(|(index, path)| self.place(path).map(|place| (index, place)))
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Weight {
    Routine = 0,
    Info = 1,
    Warning = 2,
}

const INSTALLERS: [&str; 5] = [
    "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/system_installd",
    "/System/Library/PrivateFrameworks/PackageKit.framework/Resources/system_installd",
    "/System/Library/PrivateFrameworks/PackageKit.framework/Versions/A/Resources/installd",
    "/System/Library/PrivateFrameworks/PackageKit.framework/Resources/installd",
    "/System/Library/PrivateFrameworks/MobileSoftwareUpdate.framework/Support/softwareupdated",
];
const DAEMON_FOLDERS: [&str; 3] = ["/System/Library/", "/usr/libexec/", "/usr/sbin/"];
pub(crate) const INTERPRETERS: [&str; 16] =
    ["sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "osascript", "perl", "python3", "ruby", "node", "php", "env", "defaults"];

pub fn weight(process: &Process, place: Place) -> Weight {
    if place == Place::Hooks || !process.is_apple_daemon() {
        return Weight::Warning;
    }
    let name = process.path.rsplit(|byte| *byte == b'/').next().unwrap_or_default();
    if INTERPRETERS.iter().any(|known| known.as_bytes() == name) || !DAEMON_FOLDERS.iter().any(|folder| process.path.starts_with(folder.as_bytes())) {
        return Weight::Warning;
    }
    if INSTALLERS.iter().any(|installer| installer.as_bytes() == process.path) {
        Weight::Routine
    } else {
        Weight::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Writer;

    fn places(homes: &[&[u8]]) -> Places {
        let mut w = Writer::default();
        w.count(homes.len());
        homes.iter().for_each(|home| w.bytes(home));
        Places::read(&w.bytes).unwrap()
    }

    #[test]
    fn each_place_is_told_apart() {
        let places = places(&[b"/Users/ann", b"/"]);
        assert_eq!(places.place(b"/Users/ann/.zshrc"), Some(Place::Shell));
        assert_eq!(places.place(b"/private/etc/zprofile"), Some(Place::Shell));
        assert_eq!(places.place(b"/private/var/at/tabs/ann"), Some(Place::Cron));
        assert_eq!(places.place(b"/private/etc/crontab"), Some(Place::Cron));
        assert_eq!(places.place(b"/Library/Preferences/com.apple.loginwindow.plist"), Some(Place::Hooks));
        assert_eq!(places.place(b"/private/var/root/.zshrc"), Some(Place::Shell));
        assert_eq!(places.place(b"/private/etc/zshrc_Apple_Terminal"), Some(Place::Shell));
        assert_eq!(places.files.len(), 2 * SHELL_FILES.len() + SYSTEM_SHELL_FILES.len() + 1 + HOOK_FILES.len());
    }

    #[test]
    fn nothing_else_counts() {
        let places = places(&[b"/Users/ann"]);
        for path in [&b"/Users/ann/.zsh_history"[..], b"/Users/ann/.zshrc.bak", b"/Users/bob/.zshrc", b"/private/var/at/tabs/tmp.123",
                     b"/private/var/at/tabs/", b"/private/var/at/tabs/a/b", b"/private/var/at/tabs/.lock", b"/etc/zshrc"] {
            assert_eq!(places.place(path), None, "{}", String::from_utf8_lossy(path));
        }
        assert_eq!(places.first(&[b"/Users/ann/x", b"/Users/ann/.profile"]), Some((1, Place::Shell)));
    }

    fn process(path: &[u8], is_platform: bool, by_launchd: bool, as_root: bool) -> Vec<u8> {
        let mut w = Writer::default();
        w.bytes(path);
        w.raw(&[0, 0]);
        [is_platform, false, by_launchd, as_root, true, false].iter().for_each(|flag| w.raw(&[u8::from(*flag)]));
        w.raw(&[0]);
        w.bytes
    }

    fn weigh(path: &[u8], is_platform: bool, by_launchd: bool, as_root: bool, place: Place) -> Weight {
        weight(&Process::read(&process(path, is_platform, by_launchd, as_root)).unwrap(), place)
    }

    #[test]
    fn only_macos_installers_go_unreported() {
        let installer = INSTALLERS[0].as_bytes();
        assert_eq!(weigh(installer, true, true, true, Place::Shell), Weight::Routine);
        assert_eq!(weigh(installer, false, true, true, Place::Shell), Weight::Warning);
        assert_eq!(weigh(b"/usr/libexec/mobileassetd", true, true, true, Place::Shell), Weight::Info);
        for path in [&b"/bin/sh"[..], b"/bin/zsh", b"/usr/bin/defaults", b"/usr/bin/python3", b"/usr/libexec/zsh", b"/usr/sbin/env"] {
            assert_eq!(weigh(path, true, true, true, Place::Shell), Weight::Warning, "{}", String::from_utf8_lossy(path));
        }
        assert_eq!(weigh(b"/usr/local/bin/tool", false, false, false, Place::Cron), Weight::Warning);
    }

    #[test]
    fn a_hook_written_by_cfprefsd_is_a_warning() {
        assert_eq!(weigh(b"/usr/sbin/cfprefsd", true, true, true, Place::Hooks), Weight::Warning);
        assert_eq!(weigh(INSTALLERS[0].as_bytes(), true, true, true, Place::Hooks), Weight::Warning);
    }

    #[test]
    fn a_broken_block_is_refused() {
        assert!(Places::read(&[1, 0, 0]).is_none());
        assert!(Places::read(&[0, 0, 0, 0, 9]).is_none());
    }
}
