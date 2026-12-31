
use crate::access::{is_named, Process};
use crate::guarded::{joined, usable_homes};
use crate::wire::{Reader, Text};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy)]
enum Owner {
    Developer { team: &'static str, ids: &'static [&'static str] },
    Apple(&'static [&'static str]),
}

impl Owner {
    fn is(self, process: &Process) -> bool {
        match self {
            Self::Developer { team, ids } => {
                process.has_proven_name()
                    && process.team_id == Some(team.as_bytes())
                    && process.is_hardened
                    && (ids.is_empty() || process.signing_id.is_some_and(|id| ids.iter().any(|name| is_named(id, name.as_bytes()))))
            }
            Self::Apple(ids) => process.is_platform && process.signing_id.is_some_and(|id| ids.iter().any(|name| id == name.as_bytes())),
        }
    }
}

pub struct Store {
    pub title: String,
    pub prefixes: Vec<Text>,
    owner: Option<Owner>,
    open_prefixes: Vec<Text>,
    open_suffixes: &'static [&'static str],
}

impl Store {
    pub fn is_owned_by(&self, process: &Process) -> bool {
        self.owner.is_some_and(|owner| owner.is(process))
    }

    fn begins(&self, path: &[u8]) -> bool {
        self.prefixes.iter().any(|prefix| path.starts_with(prefix))
    }

    fn holds(&self, path: &[u8]) -> bool {
        self.begins(path)
            && !self.open_prefixes.iter().any(|open| path.starts_with(open))
            && !self.open_suffixes.iter().any(|open| path.ends_with(open.as_bytes()))
    }

    fn is_inside(&self, folder: &[u8]) -> bool {
        self.prefixes.iter().any(|prefix| prefix.strip_prefix(folder).is_some_and(|rest| rest.starts_with(b"/")))
    }
}

struct Browser {
    name: &'static str,
    root: &'static str,
    team: &'static str,
    ids: &'static [&'static str],
}

impl Browser {
    fn folder(&self, home: &[u8]) -> Text {
        joined(&[home, SUPPORT.as_bytes(), self.root.as_bytes()])
    }

    fn store(&self, files: Vec<Text>) -> Store {
        let owner = Owner::Developer { team: self.team, ids: self.ids };
        store(format!("the passwords and cookies of {}", self.name), files, Some(owner))
    }
}

fn store(title: String, prefixes: Vec<Text>, owner: Option<Owner>) -> Store {
    Store { title, prefixes, owner, open_prefixes: vec![], open_suffixes: &[] }
}

const fn browser(name: &'static str, root: &'static str, team: &'static str, ids: &'static [&'static str]) -> Browser {
    Browser { name, root, team, ids }
}

const CHROMIUM: [Browser; 9] = [
    browser("Google Chrome", "Google/Chrome", "EQHXZ8M8AV", &["com.google.Chrome"]),
    browser("Google Chrome Beta", "Google/Chrome Beta", "EQHXZ8M8AV", &["com.google.Chrome"]),
    browser("Google Chrome Canary", "Google/Chrome Canary", "EQHXZ8M8AV", &["com.google.Chrome"]),
    browser("Microsoft Edge", "Microsoft Edge", "UBF8T346G9", &["com.microsoft.edgemac"]),
    browser("Brave", "BraveSoftware/Brave-Browser", "KL8N8XSYF4", &["com.brave.Browser"]),
    browser("Vivaldi", "Vivaldi", "4XF3XNRN6Y", &["com.vivaldi.Vivaldi"]),
    browser("Arc", "Arc/User Data", "S6N382Y83G", &["company.thebrowser"]),
    browser("Opera", "com.operasoftware.Opera", "A2P9LX4JPN", &["com.operasoftware"]),
    browser("Opera GX", "com.operasoftware.OperaGX", "A2P9LX4JPN", &["com.operasoftware"]),
];
const CHROMIUM_FILES: [&str; 4] = ["Login Data", "Cookies", "Network/Cookies", "Web Data"];
const FIREFOX_FILES: [&str; 3] = ["logins", "key4.db", "cookies.sqlite"];
const GECKO: [Browser; 2] = [
    browser("Firefox", "Firefox/Profiles", "43AQ936H96", &["org.mozilla"]),
    browser("Zen", "zen/Profiles", "9V5K9TP787", &["app.zen-browser"]),
];
const SUPPORT: &str = "/Library/Application Support/";
const SSH: Owner = Owner::Apple(&[
    "com.apple.ssh",
    "com.apple.ssh-add",
    "com.apple.ssh-agent",
    "com.apple.ssh-keygen",
    "com.apple.scp",
    "com.apple.sftp",
    "com.apple.sshd",
    "com.apple.sshd-session",
    "com.apple.sshd-auth",
]);
const CLOUD: [&str; 13] = [
    "/.aws/credentials",
    "/.aws/sso/cache",
    "/.aws/cli/cache",
    "/.config/gcloud/credentials.db",
    "/.config/gcloud/access_tokens.db",
    "/.config/gcloud/application_default_credentials.json",
    "/.config/gcloud/legacy_credentials",
    "/.azure/msal_token_cache",
    "/.azure/service_principal_entries",
    "/.kube/config",
    "/.netrc",
    "/.git-credentials",
    "/.config/gh/hosts.yml",
];
const MESSENGERS: [(&str, &[&str], Owner); 4] = [
    ("the messages of Signal", &["Signal/config.json", "Signal/sql/"], Owner::Developer { team: "U68MSDN6DR", ids: &["org.whispersystems"] }),
    ("the session of Discord", &["discord/Local Storage/", "discord/Cookies"], Owner::Developer { team: "53Q6R32WPB", ids: &["com.hnc.Discord"] }),
    (
        "the session of Slack",
        &["Slack/Local Storage/", "Slack/Cookies", "Slack/storage/"],
        Owner::Developer { team: "BQR82RBBHL", ids: &["com.tinyspeck.slackmacgap"] },
    ),
    ("the session of Telegram", &["Telegram Desktop/tdata/key_data"], Owner::Developer { team: "C67CF9S4VU", ids: &[] }),
];

pub fn profile_folders(homes: Vec<Text>) -> Vec<Text> {
    usable_homes(homes)
        .iter()
        .flat_map(|home| CHROMIUM.iter().chain(&GECKO).map(|browser| browser.folder(home)))
        .collect()
}

pub struct Places {
    pub stores: Vec<Store>,
    pub folders: Vec<Text>,
}

impl Places {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let homes = usable_homes(r.list(Reader::text)?);
        let listed = r.list(|r| Some((r.text()?, r.list(Reader::text)?)))?;
        r.is_empty().then(|| Self::new(&homes, &listed.into_iter().collect()))
    }

    fn new(homes: &[Text], children: &HashMap<Text, Vec<Text>>) -> Self {
        let (mut stores, mut folders) = (Vec::new(), BTreeSet::new());
        for home in homes {
            let of_home = stores_of(home, children);
            for prefix in of_home.iter().flat_map(|store| &store.prefixes) {
                let mut folder = parent(prefix.strip_suffix(b"/").map_or(&**prefix, |_| prefix));
                while folder.len() > home.len() {
                    folders.insert(Text::from(folder));
                    folder = parent(folder);
                }
            }
            stores.extend(of_home);
        }
        Self { stores, folders: folders.into_iter().collect() }
    }

    pub fn find(&self, path: &[u8], takes_folder: bool, is_exact: bool) -> Option<usize> {
        self.stores
            .iter()
            .position(|store| store.holds(path))
            .or_else(|| self.stores.iter().position(|store| takes_folder && store.is_inside(path)))
            .or_else(|| self.stores.iter().position(|store| !is_exact && store.begins(path)))
    }
}

fn parent(path: &[u8]) -> &[u8] {
    path.iter().rposition(|byte| *byte == b'/').and_then(|end| path.get(..end)).unwrap_or_default()
}

fn stores_of(home: &[u8], children: &HashMap<Text, Vec<Text>>) -> Vec<Store> {
    let names = |folder: &Text| children.get(folder).map(Vec::as_slice).unwrap_or_default();
    let mut stores = Vec::new();
    for browser in &CHROMIUM {
        let root = browser.folder(home);
        let mut profiles = vec![root.clone(), joined(&[&root, b"/Default"])];
        let more = names(&root).iter().filter(|name| name.starts_with(b"Profile ") || ***name == *b"Guest Profile");
        profiles.extend(more.map(|name| joined(&[&root, b"/", name])));
        let files = profiles.iter().flat_map(|profile| CHROMIUM_FILES.map(|file| joined(&[profile, b"/", file.as_bytes()])));
        stores.push(browser.store(files.collect()));
    }
    for browser in &GECKO {
        let root = browser.folder(home);
        let files = names(&root).iter().flat_map(|profile| FIREFOX_FILES.map(|file| joined(&[&root, b"/", profile, b"/", file.as_bytes()])));
        let files: Vec<Text> = files.collect();
        if !files.is_empty() {
            stores.push(browser.store(files));
        }
    }
    stores.push(Store {
        title: "SSH keys".into(),
        prefixes: vec![joined(&[home, b"/.ssh/"])],
        owner: Some(SSH),
        open_prefixes: ["known_hosts", "config", "authorized_keys"].map(|file| joined(&[home, b"/.ssh/", file.as_bytes()])).into(),
        open_suffixes: &[".pub", "/.DS_Store"],
    });
    stores.push(store("keys for cloud services".into(), CLOUD.map(|file| joined(&[home, file.as_bytes()])).into(), None));
    for (title, files, owner) in MESSENGERS {
        stores.push(store(title.into(), files.iter().map(|file| joined(&[home, SUPPORT.as_bytes(), file.as_bytes()])).collect(), Some(owner)));
    }
    stores
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places() -> Places {
        let root: Text = b"/Users/ann/Library/Application Support/Google/Chrome"[..].into();
        Places::new(&[b"/Users/ann"[..].into()], &HashMap::from([(root, vec![b"Profile 2"[..].into(), b"Crashpad"[..].into()])]))
    }

    #[test]
    fn the_folders_above_the_files_end_below_the_home() {
        let places = places();
        let has = |folder: &[u8]| places.folders.iter().any(|known| **known == *folder);
        assert!(has(b"/Users/ann/.ssh") && has(b"/Users/ann/Library") && has(b"/Users/ann/Library/Application Support/Google/Chrome/Profile 2"));
        assert!(!has(b"/Users/ann") && !has(b"/Users/ann/Library/Application Support/Google/Chrome/Crashpad"));
    }

    #[test]
    fn an_owner_is_one_a_certificate_vouches_for() {
        let store = CHROMIUM[0].store(vec![]);
        let chrome = |is_proven, is_hardened| Process {
            path: b"/a", signing_id: Some(b"com.google.Chrome"), team_id: Some(b"EQHXZ8M8AV"), is_platform: false, is_hardened, by_launchd: false,
            as_root: false, path_is_exact: true, is_proven, responsibility: crate::access::Responsibility::Unknown,
        };
        assert!(store.is_owned_by(&chrome(true, true)) && !store.is_owned_by(&chrome(false, true)) && !store.is_owned_by(&chrome(true, false)));
    }

    #[test]
    fn a_folder_counts_only_when_it_is_taken_whole_and_a_cut_path_always() {
        let places = places();
        assert!(places.find(b"/Users/ann/.ssh", true, true).is_some() && places.find(b"/Users/ann/.ssh", false, true).is_none());
        assert!(places.find(b"/Users/ann/.ssh/config", false, true).is_none() && places.find(b"/Users/ann/.ssh/config", false, false).is_some());
        assert!(places.find(b"/Users/ann/.sshx", true, false).is_none());
    }

    #[test]
    fn every_profile_folder_is_asked_for_once_per_home() {
        let homes: Vec<Text> = [&b"/a"[..], b"/a", b"/", b"b"].map(Text::from).into();
        assert_eq!(profile_folders(homes).len(), CHROMIUM.len() + GECKO.len());
    }
}
