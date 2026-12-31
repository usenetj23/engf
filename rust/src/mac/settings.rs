
use super::{lines, trimmed};
use crate::dns::is_space;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    On,
    Off,
    Unknown,
}

use State::{Off, On, Unknown};

impl State {
    pub(crate) fn numbered(number: u8) -> State {
        match number {
            0 => On,
            1 => Off,
            _ => Unknown,
        }
    }

    fn of(is_on: bool) -> State {
        if is_on { On } else { Off }
    }
}

fn firewall(text: &str) -> State {
    if text.contains("state = 0") {
        Off
    } else {
        only(text, &["state = 1", "state = 2"], &[])
    }
}

fn only(text: &str, on: &[&str], off: &[&str]) -> State {
    let has = |phrases: &[&str]| phrases.iter().any(|phrase| text.contains(phrase));
    match (has(on), has(off)) {
        (true, false) => On,
        (false, true) => Off,
        _ => Unknown,
    }
}

fn printers(text: &str) -> State {
    let shared = lines(text)
        .filter_map(|line| line.trim_start_matches('=').split_once('='))
        .find(|(name, value)| trimmed(name) == "_share_printers" && !value.is_empty());
    match shared.map(|(_, value)| trimmed(value)) {
        Some("1") => On,
        Some("0") => Off,
        _ => Unknown,
    }
}

fn exports(text: &str) -> State {
    State::of(lines(text).map(trimmed).any(|line| !line.is_empty() && !line.starts_with('#')))
}

fn ssh_logins(text: &str) -> [State; 3] {
    let (mut password, mut interactive, mut root) = (None, None, None);
    for (name, value) in lines(text).filter_map(|line| line.trim_start_matches(' ').split_once(' ')).filter(|(_, value)| !value.is_empty()) {
        let value = Some(trimmed(value));
        match trimmed(name) {
            "passwordauthentication" => password = value,
            "kbdinteractiveauthentication" => interactive = value,
            "permitrootlogin" => root = value,
            _ => {}
        }
    }
    let password = match (password, interactive) {
        (Some("yes"), _) | (_, Some("yes")) => On,
        (Some("no"), Some("no") | None) => Off,
        _ => Unknown,
    };
    let needs_key = matches!(root, Some("prohibit-password" | "without-password"));
    [password, root.map_or(Unknown, |root| State::of(root != "no")), State::of(needs_key)]
}

pub fn read(setting: u8, output: &str) -> Option<Vec<State>> {
    let text = &output.to_ascii_lowercase();
    let state = match setting {
        0 => firewall(text),
        1 => only(text, &["stealth mode is on"], &["stealth mode is off"]),
        2 => only(text, &["set to enabled"], &["set to disabled"]),
        3 => only(text, &["downloaded signed software enabled"], &["downloaded signed software disabled"]),
        4 => only(text, &["smb guest access enabled"], &["smb guest access disabled"]),
        5 => printers(output),
        6 => match text.trim_matches(|c: char| c.is_whitespace() || is_space(c)) {
            "enabled" => On,
            "disabled" => Off,
            _ => Unknown,
        },
        7 => exports(output),
        8 => return Some(vec![State::of(text != "off"), State::of(text == "everyone")]),
        9 => return Some(ssh_logins(text).to_vec()),
        _ => return None,
    };
    Some(vec![state])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(setting: u8, output: &str) -> State {
        read(setting, output).unwrap()[0]
    }

    #[test]
    fn a_phrase_tells_only_when_the_other_is_not_there() {
        assert_eq!(one(0, "Firewall is blocking all non-essential incoming connections. (State = 2)"), On);
        assert_eq!(one(0, "(State = 0) (State = 1)"), Off);
        assert_eq!(one(0, "(State = 3)"), Unknown);
        assert_eq!(one(1, "Firewall stealth mode is on\nFirewall stealth mode is off"), Unknown);
        assert_eq!(one(4, "2026-12-19 sysadminctl[1:2] SMB guest access disabled."), Off);
        assert_eq!(read(10, ""), None);
    }

    #[test]
    fn printers_and_exports() {
        for (text, state) in [("a=1\n_share_printers = 1", On), ("_share_printers=0\n_share_printers=1", Off), ("_share_printers=", Unknown),
                              ("_share_printers=\n_share_printers=1", On), ("_share_printers==1", Unknown), ("_Share_printers=1", Unknown)] {
            assert_eq!(one(5, text), state, "{text}");
        }
        assert_eq!((one(7, "# a\r\n/Users/Shared -ro\r\n"), one(7, " \t\n #/a\n")), (On, Off));
        assert_eq!((one(6, "Enabled\n"), one(6, "disabled"), one(6, "")), (On, Off, Unknown));
    }

    #[test]
    fn airdrop_is_on_and_maybe_for_everyone() {
        for (mode, states) in [("Off", [Off, Off]), ("Contacts Only", [On, Off]), ("Everyone", [On, On])] {
            assert_eq!(read(8, mode), Some(states.to_vec()), "{mode}");
        }
    }

    #[test]
    fn logins_over_ssh() {
        for (text, states) in [
            ("PasswordAuthentication no\nKbdInteractiveAuthentication yes\nPermitRootLogin prohibit-password", [On, On, On]),
            ("passwordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no", [Off, Off, Off]),
            ("passwordauthentication no\nkbdinteractiveauthentication maybe\npermitrootlogin yes", [Unknown, On, Off]),
            ("permitrootlogin without-password", [Unknown, On, On]),
            ("kbdinteractiveauthentication no", [Unknown, Unknown, Off]),
            ("passwordauthentication yes\npasswordauthentication no", [Off, Unknown, Off]),
        ] {
            assert_eq!(read(9, text), Some(states.to_vec()), "{text}");
        }
    }
}
