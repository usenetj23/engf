
use super::call::Call;
use super::catalog::{self, Access};
use crate::mcp::tools;

const ALWAYS_READABLE: [&str; 4] = ["status", "mode show", "settings get", "dns show"];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Origin {
    CommandLine,
    AiApp,
}

#[derive(Clone, Copy, Default, Debug)]
pub struct State {
    pub may_change: bool,
    pub may_ask: bool,
    pub is_locked: bool,
    pub is_hidden: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Refusal {
    Unknown,
    NotForAiApps,
    CommandLineOff,
    AiAppsOff,
    Hidden,
    Locked,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Self::Unknown => "That is not a command eNGF knows.",
            Self::NotForAiApps => "That is not a command AI apps may use.",
            Self::CommandLineOff => "Turn on “engfctl may change protection and read history” in eNGF Settings, Privacy & Data",
            Self::AiAppsOff => "Turn on “AI apps may read and ask for changes (MCP)” in eNGF Settings, Privacy & Data",
            Self::Hidden => "eNGF is locked",
            Self::Locked => "eNGF settings are locked",
        }
    }

    pub fn is_usage(self) -> bool {
        matches!(self, Self::Unknown | Self::NotForAiApps)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Needs {
    switch: bool,
    sight: bool,
    unlocked: bool,
}

const NOTHING: Needs = Needs { switch: false, sight: false, unlocked: false };

fn first(command: &str) -> Option<Needs> {
    Some(match command {
        "status" | "verifyAudit" | "block" | "settingsList" => NOTHING,
        "rulesList" | "rulesExport" | "alertsList" | "profilesList" | "groupsList" => Needs { sight: true, ..NOTHING },
        "log" | "backup" => Needs { switch: true, sight: true, ..NOTHING },
        "captureApplication" | "captureAddress" => Needs { switch: true, sight: true, unlocked: true },
        "profileUse" | "groupOn" | "groupOff" | "settingsSet" | "captureStop" | "restore" => Needs { switch: true, unlocked: true, ..NOTHING },
        _ => return None,
    })
}

fn tightens(command: &str, arguments: &[&str]) -> bool {
    matches!((command, arguments), ("lockdown", ["on"]) | ("risky keep", []))
}

fn needs(call: &Call, command: &catalog::Command) -> Needs {
    if tightens(command.path, &call.arguments) {
        return NOTHING;
    }
    let is_change = command.access == Access::Change;
    Needs { switch: command.access != Access::Read, sight: !ALWAYS_READABLE.contains(&command.path), unlocked: is_change }
}

pub fn refusal(origin: Origin, command: &str, call: Option<&Call>, state: State) -> Option<Refusal> {
    let of_call = || call.filter(|_| command == "operation").and_then(|call| Some((call, catalog::ALL.get(call.check().ok()?)?)));
    match origin {
        Origin::AiApp if !state.may_ask => Some(Refusal::AiAppsOff),
        Origin::AiApp => {
            let (is_change, sight) = match of_call() {
                Some((call, known)) if tools::ALL.iter().any(|tool| tool.commands.contains(&known.path)) => (known.access == Access::Change, needs(call, known).sight),
                None if command == "block" => (true, false),
                _ => return Some(Refusal::NotForAiApps),
            };
            match (is_change, state.is_locked, state.is_hidden) {
                (true, true, _) | (true, _, true) => Some(Refusal::Locked),
                (false, _, true) if sight => Some(Refusal::Hidden),
                _ => None,
            }
        }
        Origin::CommandLine => {
            let Some(needs) = first(command).or_else(|| of_call().map(|(call, known)| needs(call, known))) else { return Some(Refusal::Unknown) };
            if needs.switch && !state.may_change {
                Some(Refusal::CommandLineOff)
            } else if needs.sight && state.is_hidden {
                Some(Refusal::Hidden)
            } else {
                (needs.unlocked && state.is_locked).then_some(Refusal::Locked)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states() -> impl Iterator<Item = State> {
        (0..16_u8).map(|bits| State { may_change: bits & 1 != 0, may_ask: bits & 2 != 0, is_locked: bits & 4 != 0, is_hidden: bits & 8 != 0 })
    }

    fn call(line: &'static str) -> Call<'static> {
        Call::parse(&line.split(' ').collect::<Vec<_>>()).unwrap()
    }

    fn refused(origin: Origin, line: &'static str, state: State) -> Option<Refusal> {
        refusal(origin, "operation", Some(&call(line)), state)
    }

    const FIRST: [(&str, Needs); 18] = [
        ("status", NOTHING), ("verifyAudit", NOTHING), ("block", NOTHING), ("settingsList", NOTHING),
        ("rulesList", Needs { switch: false, sight: true, unlocked: false }), ("rulesExport", Needs { switch: false, sight: true, unlocked: false }),
        ("alertsList", Needs { switch: false, sight: true, unlocked: false }), ("profilesList", Needs { switch: false, sight: true, unlocked: false }),
        ("groupsList", Needs { switch: false, sight: true, unlocked: false }), ("log", Needs { switch: true, sight: true, unlocked: false }),
        ("backup", Needs { switch: true, sight: true, unlocked: false }), ("captureApplication", Needs { switch: true, sight: true, unlocked: true }),
        ("captureAddress", Needs { switch: true, sight: true, unlocked: true }), ("profileUse", Needs { switch: true, sight: false, unlocked: true }),
        ("groupOn", Needs { switch: true, sight: false, unlocked: true }), ("groupOff", Needs { switch: true, sight: false, unlocked: true }),
        ("settingsSet", Needs { switch: true, sight: false, unlocked: true }), ("restore", Needs { switch: true, sight: false, unlocked: true }),
    ];

    #[test]
    fn the_first_commands_need_what_was_decided() {
        for (command, needs) in FIRST {
            for state in states() {
                let expected = if needs.switch && !state.may_change {
                    Some(Refusal::CommandLineOff)
                } else if needs.sight && state.is_hidden {
                    Some(Refusal::Hidden)
                } else if needs.unlocked && state.is_locked {
                    Some(Refusal::Locked)
                } else {
                    None
                };
                assert_eq!(refusal(Origin::CommandLine, command, None, state), expected, "{command} {state:?}");
                let from_ai = refusal(Origin::AiApp, command, None, state);
                let expected = match (state.may_ask, command, state.is_locked || state.is_hidden) {
                    (false, _, _) => Some(Refusal::AiAppsOff),
                    (true, "block", true) => Some(Refusal::Locked),
                    (true, "block", false) => None,
                    (true, _, _) => Some(Refusal::NotForAiApps),
                };
                assert_eq!(from_ai, expected, "{command} {state:?}");
            }
        }
        assert_eq!(first("captureStop"), Some(Needs { switch: true, sight: false, unlocked: true }));
    }

    #[test]
    fn a_change_needs_the_switch_and_unlocked_settings() {
        let open = State { may_change: true, ..State::default() };
        for command in catalog::ALL.iter().filter(|command| command.access == Access::Change) {
            let words: Vec<&str> = command.path.split(' ').collect();
            let counts = (0..3).filter(|count| command.takes_words(*count));
            for count in counts {
                let call = Call { path: words.clone(), arguments: vec!["off"; count], ..Call::default() };
                let refused = |state| refusal(Origin::CommandLine, "operation", Some(&call), state);
                assert_eq!(refused(open), None, "{}", command.path);
                if command.path != "risky keep" {
                    assert_eq!(refused(State { may_change: false, ..open }), Some(Refusal::CommandLineOff), "{}", command.path);
                    assert_eq!(refused(State { is_locked: true, ..open }), Some(Refusal::Locked), "{}", command.path);
                    assert_eq!(refused(State { is_locked: true, is_hidden: true, ..open }), Some(Refusal::Hidden), "{}", command.path);
                }
            }
        }
    }

    #[test]
    fn only_what_tightens_passes_without_the_switch_and_the_lock() {
        for state in states() {
            for line in ["lockdown on", "risky keep", "status", "mode show", "settings get", "settings get mode", "dns show"] {
                assert_eq!(refused(Origin::CommandLine, line, state), None, "{line} {state:?}");
            }
        }
        let closed = State { is_locked: true, is_hidden: true, ..State::default() };
        for line in ["lockdown off", "lockdown ON", "risky revert", "resume", "pause 5m", "mode set deny", "blocklist on x", "service block x"] {
            assert_eq!(refused(Origin::CommandLine, line, closed), Some(Refusal::CommandLineOff), "{line}");
        }
    }

    #[test]
    fn history_needs_the_switch_and_what_is_hidden_is_not_read() {
        let hidden = State { may_change: true, is_locked: true, is_hidden: true, ..State::default() };
        for command in catalog::ALL.iter().filter(|command| command.access != Access::Change) {
            let call = Call { path: command.path.split(' ').collect(), arguments: vec!["1"; usize::from(!command.takes_words(0))], ..Call::default() };
            let refused = |state| refusal(Origin::CommandLine, "operation", Some(&call), state);
            assert_eq!(refused(State::default()), (command.access == Access::History).then_some(Refusal::CommandLineOff), "{}", command.path);
            assert_eq!(refused(State { is_hidden: false, ..hidden }), None, "{}", command.path);
            assert_eq!(refused(hidden), (!ALWAYS_READABLE.contains(&command.path)).then_some(Refusal::Hidden), "{}", command.path);
        }
        assert_eq!(ALWAYS_READABLE.iter().filter(|path| catalog::ALL.iter().any(|command| command.path == **path && command.access == Access::Read)).count(), 4);
    }

    #[test]
    fn an_ai_app_has_its_own_switch_and_only_its_tools() {
        let tools: Vec<&str> = tools::ALL.iter().flat_map(|tool| tool.commands.iter().copied()).collect();
        for command in catalog::ALL {
            let count = (0..3).find(|count| command.takes_words(*count)).unwrap();
            let call = Call { path: command.path.split(' ').collect(), arguments: vec!["on"; count], ..Call::default() };
            for state in states() {
                let refused = refusal(Origin::AiApp, "operation", Some(&call), state);
                let expected = if !state.may_ask {
                    Some(Refusal::AiAppsOff)
                } else if !tools.contains(&command.path) {
                    Some(Refusal::NotForAiApps)
                } else if command.access == Access::Change {
                    (state.is_locked || state.is_hidden).then_some(Refusal::Locked)
                } else {
                    (state.is_hidden && command.path != "status").then_some(Refusal::Hidden)
                };
                assert_eq!(refused, expected, "{} {state:?}", command.path);
            }
        }
    }

    #[test]
    fn what_nobody_knows_is_refused() {
        let open = State { may_change: true, may_ask: true, ..State::default() };
        let bad = Call { path: vec!["rules", "enable"], ..Call::default() };
        for (command, call) in [("", None), ("operation", None), ("mcp", None), ("evil", Some(&bad)), ("operation", Some(&bad))] {
            assert_eq!(refusal(Origin::CommandLine, command, call, open), Some(Refusal::Unknown), "{command}");
            assert_eq!(refusal(Origin::AiApp, command, call, open), Some(Refusal::NotForAiApps), "{command}");
        }
        assert_eq!(refusal(Origin::AiApp, "rulesList", Some(&call("rules list")), open), Some(Refusal::NotForAiApps));
        assert_eq!(
            [Refusal::Unknown, Refusal::NotForAiApps, Refusal::CommandLineOff, Refusal::AiAppsOff, Refusal::Hidden, Refusal::Locked].map(Refusal::is_usage),
            [true, true, false, false, false, false]
        );
    }
}
