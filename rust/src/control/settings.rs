
use Effect::{HoldsBack, KeepsMore, LetsIn, Nothing, Unsure};
use Kind::{Flag, Number, Secret, Url};

const MAXIMUM_DIGITS: usize = 6;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Flag,
    Number(i64, i64),
    Secret,
    Url,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Effect {
    HoldsBack,
    LetsIn,
    KeepsMore,
    Nothing,
    Unsure,
}

pub struct Setting {
    pub name: &'static str,
    kind: Kind,
    effect: Effect,
}

const fn setting(name: &'static str, kind: Kind, effect: Effect) -> Setting {
    Setting { name, kind, effect }
}

pub const ALL: &[Setting] = &[
    setting("notifications", Flag, HoldsBack),
    setting("dns-protection", Flag, HoldsBack),
    setting("show-alerts", Flag, HoldsBack),
    setting("block-when-closed", Flag, HoldsBack),
    setting("play-alert-sound", Flag, HoldsBack),
    setting("notify-on-prompts", Flag, HoldsBack),
    setting("notify-on-threats", Flag, HoldsBack),
    setting("auto-update-blocklists", Flag, HoldsBack),
    setting("review-blocklist-updates", Flag, HoldsBack),
    setting("auto-lockdown-on-critical", Flag, HoldsBack),
    setting("resolve-host-names", Flag, Unsure),
    setting("allow-incoming-from-local-network", Flag, LetsIn),
    setting("switch-profiles-automatically", Flag, Unsure),
    setting("volume-baseline", Flag, HoldsBack),
    setting("spoof-detection", Flag, HoldsBack),
    setting("mark-auto-rules-unapproved", Flag, HoldsBack),
    setting("history-retention-days", Number(1, 3_650), KeepsMore),
    setting("alert-timeout", Number(10, 600), Unsure),
    setting("unused-rule-days", Number(1, 3_650), Nothing),
    setting("dns-upstream", Url, Unsure),
    setting("webhook-url", Url, Unsure),
    setting("threat-intel-key", Secret, Unsure),
    setting("shodan-key", Secret, Unsure),
    setting("openhash-token", Secret, Unsure),
    setting("censys-token", Secret, Unsure),
    setting("urlscan-key", Secret, Unsure),
];

impl Setting {
    pub fn is_writable(&self) -> bool {
        matches!(self.kind, Flag | Number(..))
    }

    pub fn allowed(&self) -> String {
        match self.kind {
            Flag => "on or off".into(),
            Number(least, most) => format!("{least} to {most}"),
            Secret | Url => "read only".into(),
        }
    }

    pub fn read(&self, text: &str) -> Result<i64, String> {
        let value = match (self.kind, text) {
            (Secret | Url, _) => return Err(format!("{} cannot be changed from the command line.", self.name)),
            (Flag, "on") => Some(1),
            (Flag, "off") => Some(0),
            (Flag, _) => None,
            (Number(least, most), _) => {
                Some(text).filter(|text| text.chars().count() <= MAXIMUM_DIGITS).and_then(|text| text.parse().ok()).filter(|number| (least..=most).contains(number))
            }
        };
        value.ok_or_else(|| format!("{} takes {}.", self.name, self.allowed()))
    }

    fn loosens(&self, old: i64, new: i64) -> bool {
        old != new
            && match self.effect {
                HoldsBack => new != 1,
                LetsIn => new != 0,
                KeepsMore => new < old,
                Nothing => false,
                Unsure => true,
            }
    }
}

pub fn named(name: &str) -> Option<&'static Setting> {
    ALL.iter().find(|setting| setting.name == name)
}

pub fn loosens(name: &str, old: i64, new: i64) -> bool {
    named(name).is_none_or(|setting| setting.loosens(old, new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_setting_was_sorted() {
        let of = |effect: Effect| ALL.iter().filter(|setting| setting.is_writable() && setting.effect == effect).map(|setting| setting.name).collect::<Vec<_>>();
        assert_eq!(of(LetsIn), ["allow-incoming-from-local-network"]);
        assert_eq!(of(KeepsMore), ["history-retention-days"]);
        assert_eq!(of(Nothing), ["unused-rule-days"]);
        assert_eq!(of(Unsure), ["resolve-host-names", "switch-profiles-automatically", "alert-timeout"]);
        assert_eq!(of(HoldsBack).len(), 13);
        for (place, setting) in ALL.iter().enumerate() {
            assert_eq!(ALL.iter().position(|other| other.name == setting.name), Some(place), "once: {}", setting.name);
        }
        for forbidden in ["ask", "engfctl", "command-line", "settings", "password", "shortcuts", "capture", "ai-"] {
            assert!(ALL.iter().all(|setting| !setting.name.contains(forbidden)), "{forbidden}");
        }
    }

    #[test]
    fn a_value_is_read_or_refused() {
        let read = |name: &str, text: &str| named(name).unwrap().read(text);
        assert_eq!((read("show-alerts", "on"), read("show-alerts", "off")), (Ok(1), Ok(0)));
        assert_eq!(read("show-alerts", "ON"), Err("show-alerts takes on or off.".into()));
        assert_eq!((read("alert-timeout", "10"), read("alert-timeout", "600")), (Ok(10), Ok(600)));
        for bad in ["9", "601", "", "-10", "1.5", "0000010", "on", "99999999999999999999"] {
            assert_eq!(read("alert-timeout", bad), Err("alert-timeout takes 10 to 600.".into()), "{bad}");
        }
        for name in ["history-retention-days", "unused-rule-days"] {
            assert_eq!((read(name, "1"), read(name, "3650")), (Ok(1), Ok(3_650)));
            for bad in ["0", "-1", "3651", "+", "off"] {
                assert_eq!(read(name, bad), Err(format!("{name} takes 1 to 3650.")), "{bad}");
            }
        }
        for setting in ALL.iter().filter(|setting| !setting.is_writable()) {
            for text in ["", "on", "x"] {
                assert_eq!(setting.read(text), Err(format!("{} cannot be changed from the command line.", setting.name)));
            }
        }
        assert!(named("mode").is_none() && named("").is_none());
    }

    #[test]
    fn what_may_leave_less_protection_counts() {
        for (name, old, new, expected) in [
            ("show-alerts", 1, 0, true), ("show-alerts", 0, 1, false), ("show-alerts", 1, 1, false), ("show-alerts", 1, 2, true),
            ("allow-incoming-from-local-network", 0, 1, true), ("allow-incoming-from-local-network", 1, 0, false),
            ("history-retention-days", 30, 29, true), ("history-retention-days", 30, 31, false), ("unused-rule-days", 30, 1, false),
            ("alert-timeout", 30, 31, true), ("alert-timeout", 31, 30, true), ("alert-timeout", 30, 30, false), ("resolve-host-names", 0, 1, true), ("evil", 1, 1, true),
        ] {
            assert_eq!(loosens(name, old, new), expected, "{name} {old} {new}");
        }
    }
}
