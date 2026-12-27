
use super::{Row, APPLE, DEVELOPER, KERNEL};
use crate::blocked::Address;
use crate::registered::PublicSuffixes;
use crate::wire::{Reader, Text};
use crate::words::Domains;
use std::collections::HashMap;

const BENIGN: &[&str] = &[
    "apple.com", "icloud.com", "mzstatic.com", "apple-dns.net", "pushapple.net",
    "google.com", "googleapis.com", "gvt1.com", "gvt2.com", "gstatic.com",
    "googleusercontent.com", "googlemail.com", "gmail.com", "youtube.com",
    "microsoft.com", "live.com", "microsoftonline.com", "office.com", "office365.net",
    "windowsupdate.com", "mp.microsoft.com", "amazonaws.com", "aaplimg.com",
    "cloudflare-dns.com", "cdnjs.com", "github.com", "githubusercontent.com",
    "mozilla.com", "mozilla.net", "firefox.com", "slack-edge.com", "discord.gg", "discord.com",
];

const BENIGN_ADDRESSES: &[&str] = &[
    "17.", "64.233.", "66.102.", "66.249.", "72.14.", "74.125.", "108.177.",
    "142.250.", "142.251.", "172.217.", "173.194.", "216.58.", "216.239.", "13.107.",
];

const SERVICES: &[&str] = &[
    "npmjs.org", "npmjs.com", "yarnpkg.com", "pypi.org", "pythonhosted.org", "crates.io", "rubygems.org",
    "golang.org", "go.dev", "docker.io", "docker.com", "maven.org", "gradle.org", "brew.sh",
    "slack.com", "slack-edge.com", "slack-msgs.com",
    "onecdn.static.microsoft", "officecdn.microsoft.com", "delivery.mp.microsoft.com",
    "apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "googleapis.com",
];

const SHARED: &[([u8; 4], u32)] = &[
    ([185, 199, 108, 0], 22),
    ([151, 101, 0, 0], 16), ([199, 232, 0, 0], 16),
    ([104, 16, 0, 0], 13), ([104, 24, 0, 0], 14), ([172, 64, 0, 0], 13), ([162, 158, 0, 0], 15), ([188, 114, 96, 0], 20), ([141, 101, 64, 0], 18),
    ([108, 162, 192, 0], 18), ([190, 93, 240, 0], 20), ([197, 234, 240, 0], 22), ([198, 41, 128, 0], 17),
    ([34, 107, 0, 0], 16), ([34, 120, 0, 0], 14),
    ([13, 224, 0, 0], 14), ([18, 64, 0, 0], 14), ([99, 84, 0, 0], 16), ([143, 204, 0, 0], 16),
    ([23, 32, 0, 0], 11), ([23, 192, 0, 0], 11), ([2, 16, 0, 0], 13), ([184, 24, 0, 0], 13),
];

const APPLE_UPLOADERS: &[&str] = &["networkquality", "nsurlsessiond", "cloudd", "bird", "backupd", "accountsd", "photolibraryd", "mediaanalysisd"];
const APPLE_DOMAINS: &[&str] = &["apple.com", "icloud.com", "aaplimg.com", "mzstatic.com", "icloud-content.com", "apple-cloudkit.com"];

const SYNC_CLIENTS: &[(&[&str], &[&str])] = &[
    (&["onedrive"], &["sharepoint.com", "onedrive.com", "1drv.com", "live.com", "microsoft.com", "office.com", "blob.core.windows.net"]),
    (&["dropbox"], &["dropbox.com", "dropboxapi.com", "dropboxusercontent.com"]),
    (&["google drive", "googledrivefs", "backup and sync"], &["google.com", "googleapis.com", "googleusercontent.com"]),
    (&["box", "box drive"], &["box.com", "boxcloud.com"]),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Why {
    Nothing, KnownService, Agent, NamedRule, Kernel, NetworkQuality, AppleService, Notarization, AccountSync, SyncClient,
}

pub fn is_under(host: &[u8], domains: &[&str]) -> bool {
    domains.iter().any(|domain| host.strip_suffix(domain.as_bytes()).is_some_and(|rest| rest.is_empty() || rest.ends_with(b".")))
}

pub fn is_shared(address: Address) -> bool {
    let address = address.behind_nat64().unwrap_or(address);
    SHARED.iter().any(|(network, prefix)| address.masked(*prefix) == Address::from_bytes(network).and_then(|network| network.masked(*prefix)))
}

pub fn is_benign(host: Option<&[u8]>, ip: &[u8]) -> bool {
    host.is_some_and(|host| is_under(&host.to_ascii_lowercase(), BENIGN)) || BENIGN_ADDRESSES.iter().any(|start| ip.starts_with(start.as_bytes()))
}

pub fn is_known_service(domain: &[u8]) -> bool {
    is_under(domain, SERVICES)
}

fn is_one_of(list: &[&str], name: &[u8]) -> bool {
    list.iter().any(|known| known.as_bytes() == name)
}

pub fn upload_reason(row: &Row, program: &[u8]) -> Why {
    let (domain, is_apple) = (row.domain(), row.signing == APPLE);
    if row.is(KERNEL) || is_apple && program == b"macos kernel" {
        return Why::Kernel;
    }
    if is_apple {
        if is_one_of(APPLE_UPLOADERS, program) && is_under(domain, APPLE_DOMAINS) {
            return if program == b"networkquality" { Why::NetworkQuality } else { Why::AppleService };
        }
        if program == b"notarytool" && row.host.is_some_and(|host| host.starts_with(b"notary-submissions")) {
            return Why::Notarization;
        }
        if program == b"dataaccessd" && row.host.is_some() {
            return Why::AccountSync;
        }
    }
    let is_verified = is_apple || row.signing == DEVELOPER;
    let services = SYNC_CLIENTS.iter().find(|(names, _)| is_one_of(names, program)).map_or(&[][..], |(_, services)| services);
    if is_verified && is_under(domain, services) { Why::SyncClient } else { Why::Nothing }
}

#[derive(Default)]
pub struct Providers {
    domains: Domains,
    registrable: HashMap<Text, u32>,
    clients: Vec<Text>,
}

impl Providers {
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes);
        let mut found = Self::default();
        for (number, names) in (0..).zip(r.list(|r| r.list(|r| Some((r.bytes()?, r.text()?))))?) {
            for (domain, registrable) in names {
                found.domains.add(domain, number);
                found.registrable.entry(registrable).or_insert(number);
            }
        }
        found.clients = r.list(Reader::text)?;
        r.is_empty().then_some(found)
    }

    pub fn find(&self, host: &[u8], suffixes: &PublicSuffixes) -> Option<u32> {
        self.domains.find(host).or_else(|| {
            let registrable = suffixes.base(host);
            if registrable == host { None } else { self.registrable.get(registrable).copied() }
        })
    }

    pub fn is_client(&self, program: &[u8]) -> bool {
        self.clients.iter().any(|client| program.starts_with(client))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domains_cover_what_is_under_them() {
        for (host, expected) in [("box.com", true), ("a.box.com", true), ("xbox.com", false), ("", false), ("box.com.", false), ("com", false)] {
            assert_eq!(is_under(host.as_bytes(), &["box.com"]), expected, "{host}");
        }
        assert!(is_benign(Some(b"Push.Apple.com"), b"") && is_benign(None, b"17.1.2.3") && !is_benign(None, b"171.1.2.3"));
    }

    #[test]
    fn shared_addresses() {
        for (address, expected) in [([185, 199, 111, 153], true), ([185, 199, 112, 1], false), ([34, 123, 255, 255], true), ([34, 124, 0, 0], false)] {
            assert_eq!(Address::from_bytes(&address).map(is_shared), Some(expected), "{address:?}");
        }
        assert_eq!(Address::from_bytes(&[0; 16]).map(is_shared), Some(false));
    }

    #[test]
    fn providers_survive_any_block() {
        let block = [1, 0, 0, 0, 1, 0, 0, 0, 4, 0, 0, 0, b'x', b'.', b'a', b'i', 4, 0, 0, 0, b'x', b'.', b'a', b'i', 1, 0, 0, 0, 1, 0, 0, 0, b'c'];
        assert!((0..block.len()).all(|length| Providers::read(&block[..length]).is_none()));
        let providers = Providers::read(&block).unwrap();
        let none = PublicSuffixes::default();
        assert_eq!((providers.find(b"api.x.ai", &none), providers.find(b"max.ai", &none), providers.find(b"", &none)), (Some(0), None, None));
        assert!(providers.is_client(b"code") && !providers.is_client(b"mail"));
    }
}
