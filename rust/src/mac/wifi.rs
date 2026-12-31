
use super::checkup::{Severity, Status};
use super::{around, lines, trimmed};
use crate::plain::is_mark;
use crate::wire::Writer;

pub fn port(output: &str) -> Option<&str> {
    let mut is_wifi = false;
    for line in lines(output).map(trimmed) {
        if let Some(("", name)) = around(line, "hardware port:") {
            is_wifi = around(name, "wi-fi").or_else(|| around(name, "airport")).is_some();
        } else if let Some(("", device)) = around(line, "device:") {
            let device = trimmed(device);
            if is_wifi && !device.is_empty() {
                return Some(device);
            }
        }
    }
    None
}

fn values<'a>(output: &'a str, key: &'static str, separator: &'static str) -> impl Iterator<Item = &'a str> {
    lines(output)
        .map(trimmed)
        .filter_map(move |line| line.split_once(separator).or_else(|| Some((line.strip_suffix(separator.trim_end())?, ""))))
        .filter(move |(name, _)| trimmed(name).eq_ignore_ascii_case(key))
        .map(|(_, value)| trimmed(value))
}

fn named(name: &str) -> Option<&str> {
    let name = trimmed(name);
    (!name.is_empty() && !name.eq_ignore_ascii_case("<redacted>")).then_some(name)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Meaning {
    AskProfiler,
    NotJoined,
    ProfilerFailed,
    Open,
    Wep,
    Protected,
    Unknown,
}

fn protection(text: &str) -> (Meaning, &'static str) {
    let text = text.to_ascii_lowercase();
    let words: Vec<_> = text.split(|c: char| !c.is_alphanumeric() && !is_mark(c)).collect();
    let has = |sought: &[&str]| sought.iter().any(|word| words.contains(word));
    if has(&["owe"]) || (has(&["enhanced"]) && has(&["open"])) {
        (Meaning::Protected, "Enhanced Open (OWE)")
    } else if has(&["wep"]) {
        (Meaning::Wep, "")
    } else if has(&["none", "open"]) {
        (Meaning::Open, "")
    } else if has(&["sae", "wpa3"]) {
        (Meaning::Protected, "WPA3")
    } else if has(&["wpa2", "rsn"]) {
        (Meaning::Protected, "WPA2")
    } else if has(&["wpa", "psk", "eap", "enterprise", "personal", "8021x"]) {
        (Meaning::Protected, "WPA")
    } else {
        (Meaning::Unknown, "")
    }
}

fn worst<'a>(output: &'a str, separator: &'static str) -> Option<&'a str> {
    let all = || values(output, "Security", separator);
    all().find(|text| !text.is_empty())?;
    all().min_by_key(|text| match protection(text).0 {
        Meaning::Open | Meaning::Wep => 0,
        Meaning::Protected => 2,
        _ => 1,
    })
}

const JOINED: &str = "current network information:";
const NEARBY: &str = "other local wi-fi networks:";

fn joined(output: &str) -> &str {
    let rest = around(output, JOINED).map_or(output, |(_, rest)| rest);
    around(rest, NEARBY).map_or(rest, |(joined, _)| joined)
}

pub enum Profiler<'a> {
    NotAsked,
    Failed,
    Printed(&'a str),
}

pub struct Outputs<'a> {
    pub ipconfig: Option<&'a str>,
    pub networksetup: Option<&'a str>,
    pub profiler: Profiler<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    meaning: Meaning,
    network: Option<&'a str>,
    label: &'static str,
    printed: &'a str,
}

pub fn read<'a>(outputs: &Outputs<'a>) -> Answer<'a> {
    let network = outputs.ipconfig.and_then(|output| values(output, "SSID", " : ").find(|name| !name.is_empty())).and_then(named).or_else(|| {
        named(lines(outputs.networksetup?).find_map(|line| around(line, "current wi-fi network:"))?.1)
    });
    let told = |printed: &'a str| {
        let (meaning, label) = protection(printed);
        Answer { meaning, network, label, printed }
    };
    if let Some(printed) = outputs.ipconfig.and_then(|output| worst(output, " : ")) {
        return told(printed);
    }
    let bare = |meaning| Answer { meaning, network, label: "", printed: "" };
    match outputs.profiler {
        Profiler::NotAsked => bare(Meaning::AskProfiler),
        Profiler::Failed => bare(if network.is_some() { Meaning::ProfilerFailed } else { Meaning::NotJoined }),
        Profiler::Printed(output) if network.is_none() && around(output, JOINED).is_none() => bare(Meaning::NotJoined),
        Profiler::Printed(output) => told(worst(joined(output), ":").unwrap_or("")),
    }
}

impl Answer<'_> {
    pub fn write(&self) -> Vec<u8> {
        let (status, severity) = match self.meaning {
            Meaning::AskProfiler | Meaning::NotJoined => (Status::Skipped, Severity::Info),
            Meaning::Open | Meaning::Wep => (Status::Fail, Severity::High),
            Meaning::Protected => (Status::Pass, Severity::Info),
            Meaning::ProfilerFailed | Meaning::Unknown => (Status::Warn, Severity::Medium),
        };
        let mut w = Writer::default();
        w.raw(&[status as u8, severity as u8, self.meaning as u8]);
        w.optional_text(self.network);
        w.text(self.label);
        w.text(self.printed);
        w.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked<'a>(ipconfig: Option<&'a str>, networksetup: Option<&'a str>, profiler: Profiler<'a>) -> (Meaning, Option<&'a str>) {
        let answer = read(&Outputs { ipconfig, networksetup, profiler });
        (answer.meaning, answer.network)
    }

    #[test]
    fn the_words_tell_the_protection() {
        for (text, meaning, label) in [
            ("FT_SAE", Meaning::Protected, "WPA3"), ("WPA2_PSK", Meaning::Protected, "WPA2"), ("WPA/WPA2 Personal", Meaning::Protected, "WPA2"),
            ("WPA Personal", Meaning::Protected, "WPA"), ("Enhanced Open", Meaning::Protected, "Enhanced Open (OWE)"),
            ("OWE", Meaning::Protected, "Enhanced Open (OWE)"), ("None", Meaning::Open, ""), ("OPEN", Meaning::Open, ""), ("WEP", Meaning::Wep, ""),
            ("8021X", Meaning::Protected, "WPA"), ("opened", Meaning::Unknown, ""), ("wep\u{301}", Meaning::Unknown, ""), ("", Meaning::Unknown, ""),
        ] {
            assert_eq!(protection(text), (meaning, label), "{text}");
        }
    }

    #[test]
    fn the_port_is_the_device_after_the_name_of_wifi() {
        assert_eq!(port("Hardware Port: Ethernet\nDevice: en1\n\nHardware Port: Wi-Fi\nDevice:\nDevice: en0\n"), Some("en0"));
        assert_eq!(port("Device: en0\nHardware Port: AirPort\n"), None);
        assert_eq!(port("My Hardware Port: Wi-Fi\nDevice: en0"), None);
    }

    #[test]
    fn a_name_that_is_withheld_is_no_name_and_the_profiler_is_asked_only_without_ipconfig() {
        let summary = "  SSID : <redacted>\n  Security : FT_SAE\n";
        assert_eq!(asked(Some(summary), Some("Current Wi-Fi Network: Home"), Profiler::NotAsked), (Meaning::Protected, Some("Home")));
        assert_eq!(asked(None, Some("Current Wi-Fi Network: Home"), Profiler::NotAsked), (Meaning::AskProfiler, Some("Home")));
        assert_eq!(asked(None, Some("Current Wi-Fi Network: Home"), Profiler::Failed), (Meaning::ProfilerFailed, Some("Home")));
        assert_eq!(asked(None, None, Profiler::Failed), (Meaning::NotJoined, None));
        assert_eq!(asked(None, None, Profiler::Printed("Security: None")), (Meaning::NotJoined, None));
    }

    #[test]
    fn a_name_that_holds_a_security_line_hides_nothing() {
        for name in ["Cafe\n  Security : WPA2", "Cafe\r\nSecurity : WPA2", "\u{fffd}\nSecurity : WPA2", "\nSecurity : WPA2\nx"] {
            for (real, meaning) in [("NONE", Meaning::Open), ("WEP", Meaning::Wep), ("new", Meaning::Unknown), ("", Meaning::Unknown), ("WPA3", Meaning::Protected)] {
                for text in [format!("  SSID : {name}\n  Security : {real}\n"), format!("  Security : {real}\n  SSID : {name}\n")] {
                    assert_eq!(asked(Some(&text), None, Profiler::NotAsked).0, meaning, "{text}");
                }
            }
        }
        assert_eq!(asked(Some("Security : \n"), None, Profiler::NotAsked).0, Meaning::AskProfiler);
    }

    #[test]
    fn a_name_that_forges_a_line_of_the_profiler_hides_nothing() {
        let printed = |name: &str, real: &str| {
            format!("Current Network Information:\n  {name}:\n    Security: {real}\nOther Local Wi-Fi Networks:\n  Cafe:\n    Security: WPA2 Personal\n")
        };
        for name in ["Security: WPA2 Personal", "a\nSecurity: WPA2", "a\r\nSecurity: WPA2", "\u{fffd}\nSecurity: WPA2"] {
            for (real, meaning) in [("None", Meaning::Open), ("WEP", Meaning::Wep), ("new", Meaning::Unknown), ("WPA3 Personal", Meaning::Protected)] {
                assert_eq!(asked(None, None, Profiler::Printed(&printed(name, real))).0, meaning, "{name} {real}");
            }
        }
        assert_eq!(asked(None, None, Profiler::Printed(&printed("a\nOther Local Wi-Fi Networks:", "None"))).0, Meaning::Unknown);
        assert_eq!(asked(Some("SSID : Home"), None, Profiler::Printed("Other Local Wi-Fi Networks:\nSecurity: WPA2")).0, Meaning::Unknown);
    }

    #[test]
    fn a_profiler_that_failed_is_a_warning_only_while_joined() {
        let status = |networksetup| read(&Outputs { ipconfig: None, networksetup, profiler: Profiler::Failed }).write()[..3].to_vec();
        assert_eq!(status(Some("Current Wi-Fi Network: Home")), [Status::Warn as u8, Severity::Medium as u8, Meaning::ProfilerFailed as u8]);
        assert_eq!(status(None), [Status::Skipped as u8, Severity::Info as u8, Meaning::NotJoined as u8]);
    }

    #[test]
    fn a_network_nearby_says_nothing_about_the_joined_one() {
        let nearby = "Other Local Wi-Fi Networks:\n  Cafe:\n    Security: None\n";
        let printed = format!("Current Network Information:\n  Home:\n    Channel: 6\n{nearby}");
        assert_eq!(asked(None, None, Profiler::Printed(&printed)), (Meaning::Unknown, None));
        let printed = format!("Current Network Information:\n  Home:\n    Security: WPA2 Personal\n{nearby}");
        assert_eq!(asked(None, None, Profiler::Printed(&printed)), (Meaning::Protected, None));
    }
}
