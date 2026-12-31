
use super::{lines, trimmed};
use crate::wire::Writer;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    Skipped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Meaning {
    DidNotRun,
    Unrecognized,
    On,
    Off,
    PartlyOff,
    FilesystemOff,
    Incomplete,
}

pub type Answer = (Status, Severity, Meaning);

const DID_NOT_RUN: Answer = (Status::Skipped, Severity::Info, Meaning::DidNotRun);
const UNRECOGNIZED: Answer = (Status::Warn, Severity::Medium, Meaning::Unrecognized);
const ON: Answer = (Status::Pass, Severity::Info, Meaning::On);

fn integrity(output: &str) -> Answer {
    let text = output.to_ascii_lowercase();
    let status = lines(&text).find(|line| line.contains("system integrity protection status")).unwrap_or(&text);
    if status.contains("custom configuration") {
        return if text.contains("filesystem protections: disabled") {
            (Status::Fail, Severity::Critical, Meaning::FilesystemOff)
        } else {
            (Status::Warn, Severity::High, Meaning::PartlyOff)
        };
    }
    if status.contains("disabled") {
        return (Status::Fail, Severity::Critical, Meaning::Off);
    }
    if status.contains("enabled") { ON } else { UNRECOGNIZED }
}

fn one_of(output: &str, off: &str, on: &str) -> Answer {
    let text = output.to_ascii_lowercase();
    if text.contains(off) {
        return (Status::Fail, Severity::High, Meaning::Off);
    }
    if text.contains(on) { ON } else { UNRECOGNIZED }
}

const CHECKS: &str = "AutomaticCheckEnabled";
const NEEDED: [&str; 3] = ["AutomaticDownload", "AutomaticallyInstallMacOSUpdates", "CriticalUpdateInstall"];

fn updates(output: &str) -> (Answer, Vec<&'static str>, Vec<&'static str>) {
    let mut values = HashMap::new();
    for line in lines(output) {
        if let Some((key, value)) = trimmed(line).split_once('=') {
            let value = trimmed(value);
            values.insert(trimmed(key), value.strip_suffix(';').unwrap_or(value));
        }
    }
    let is_on = |value: &&str| ["1", "true", "yes"].iter().any(|on| value.eq_ignore_ascii_case(on));
    let all = std::iter::once(CHECKS).chain(NEEDED);
    let off: Vec<_> = all.clone().filter(|key| values.get(key).is_some_and(|value| !is_on(value))).collect();
    let missing: Vec<_> = NEEDED.into_iter().filter(|key| !values.contains_key(key)).collect();
    if !all.clone().any(|key| values.contains_key(key)) {
        return (UNRECOGNIZED, Vec::new(), Vec::new());
    }
    let answer = match (off.is_empty(), missing.is_empty()) {
        (true, true) => ON,
        (true, false) => (Status::Warn, Severity::Low, Meaning::Incomplete),
        (false, _) => (Status::Warn, Severity::Medium, Meaning::Incomplete),
    };
    (answer, missing, off)
}

pub fn write(check: u8, output: Option<&str>) -> Option<Vec<u8>> {
    let (mut missing, mut off) = (Vec::new(), Vec::new());
    let answer = match (check, output) {
        (0..=3, None) => DID_NOT_RUN,
        (0, Some(output)) => integrity(output),
        (1, Some(output)) => one_of(output, "off", "filevault is on"),
        (2, Some(output)) => one_of(output, "disabled", "enabled"),
        (3, Some(output)) => {
            let answer;
            (answer, missing, off) = updates(output);
            answer
        }
        _ => return None,
    };
    let mut w = Writer::default();
    w.raw(&[answer.0 as u8, answer.1 as u8, answer.2 as u8]);
    w.texts(&missing);
    w.texts(&off);
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_custom_configuration_is_not_told_by_its_single_lines() {
        let custom = "System Integrity Protection status: unknown (Custom Configuration).\n\nConfiguration:\n\tApple Internal: disabled\n";
        assert_eq!(integrity(custom).2, Meaning::PartlyOff);
        assert_eq!(integrity(&format!("{custom}\tFilesystem Protections: disabled\n")).2, Meaning::FilesystemOff);
        let on = "System Integrity Protection status: enabled.\nApple Internal: disabled\n";
        assert_eq!(integrity(on), ON);
        assert_eq!(integrity("disabled"), (Status::Fail, Severity::Critical, Meaning::Off));
        assert_eq!(integrity(""), UNRECOGNIZED);
    }

    #[test]
    fn the_last_value_of_a_key_counts_and_only_a_yes_is_on() {
        let all = "AutomaticDownload = 1;\nAutomaticallyInstallMacOSUpdates = YES;\nCriticalUpdateInstall = true;\n";
        assert_eq!(updates(all).0, ON);
        let (answer, missing, off) = updates(&format!("{all}AutomaticDownload = \"1\";\nAutomaticCheckEnabled = 0;"));
        assert_eq!((answer.1, missing.len(), off), (Severity::Medium, 0, vec![CHECKS, "AutomaticDownload"]));
        let (answer, missing, off) = updates("AutomaticCheckEnabled = 1;");
        assert_eq!((answer.1, missing, off.len()), (Severity::Low, NEEDED.to_vec(), 0));
        assert_eq!(updates("Other = 1;").0, UNRECOGNIZED);
    }

    #[test]
    fn the_disk_is_encrypted_only_when_the_tool_says_so() {
        let of = |check, text| write(check, Some(text)).unwrap()[..3].to_vec();
        let bytes = |answer: Answer| vec![answer.0 as u8, answer.1 as u8, answer.2 as u8];
        assert_eq!(of(1, "FileVault is On.\n"), bytes(ON));
        for text in ["FileVault is Off.", "FileVault is Off.\nFileVault is On."] {
            assert_eq!(of(1, text), bytes((Status::Fail, Severity::High, Meaning::Off)));
        }
        for text in ["Decryption in progress: Percent completed = 12", "d\u{e9}sactivation", "On", ""] {
            assert_eq!(of(1, text), bytes(UNRECOGNIZED), "{text}");
        }
        assert_eq!((of(2, "assessments enabled"), of(2, "assessments disabled")[2]), (bytes(ON), Meaning::Off as u8));
    }

    #[test]
    fn a_tool_that_failed_is_skipped_and_an_unknown_check_has_no_answer() {
        assert_eq!(write(1, None).map(|bytes| bytes[..3].to_vec()), Some(vec![3, 0, 0]));
        assert_eq!((write(4, None), write(4, Some("on"))), (None, None));
    }
}
