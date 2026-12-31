
use super::reason::{Source, CLOSED_DENIED};
use super::text;
use crate::json::Value;
use crate::plain::is_hidden;
use crate::programs::Action;
use crate::wire::{Reader, Writer};

struct Rule<'a> {
    id: &'a str,
    label: &'a str,
    exists: bool,
    is_off: bool,
    is_changed: bool,
    reads_differently: bool,
}

struct ListNow {
    is_on: bool,
    is_report_only: bool,
    has_entry: bool,
}

struct List<'a> {
    name: Option<&'a str>,
    entry: Option<&'a str>,
    now: Option<ListNow>,
}

struct Today<'a> {
    action: Action,
    source: Source,
    reason: &'a str,
}

struct Recorded<'a> {
    action: Action,
    today: Option<Today<'a>>,
}

pub struct Case<'a> {
    source: Source,
    basis: Source,
    action: Action,
    reason: &'a str,
    app: &'a str,
    app_key: &'a str,
    host: &'a str,
    address: &'a str,
    port: u16,
    is_outgoing: bool,
    rule: Option<Rule<'a>>,
    list: List<'a>,
    timeout: u32,
    allows_unanswered: bool,
    is_priority: bool,
    is_top_to_bottom: bool,
    names_commands: bool,
    recorded: Option<Recorded<'a>>,
    gave_way: Option<&'a str>,
}

fn shown(json: &str) -> String {
    json.chars().map(|letter| {
        if letter.is_ascii_graphic() || letter == ' ' || !(is_hidden(letter) || letter.is_whitespace()) {
            return letter.to_string();
        }
        letter.encode_utf16(&mut [0; 2]).iter().map(|unit| format!("\\u{unit:04x}")).collect()
    }).collect()
}

fn quoted(name: &str) -> String {
    format!("“{name}”")
}

#[derive(Default)]
struct Advice {
    texts: Vec<String>,
    commands: Vec<String>,
}

fn optional_text<'a>(r: &mut Reader<'a>) -> Option<Option<&'a str>> {
    r.optional(text)
}

fn source(r: &mut Reader) -> Option<Source> {
    Source::numbered(r.u8()?)
}

fn action(r: &mut Reader) -> Option<Action> {
    Action::from_code(r.u8()?)
}

impl<'a> Case<'a> {
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(Self {
            source: source(r)?,
            basis: source(r)?,
            action: action(r)?,
            reason: text(r)?,
            app: text(r)?,
            app_key: text(r)?,
            host: text(r)?,
            address: text(r)?,
            port: r.u16()?,
            is_outgoing: r.bool()?,
            rule: r.optional(|r| {
                Some(Rule { id: text(r)?, label: text(r)?, exists: r.bool()?, is_off: r.bool()?, is_changed: r.bool()?, reads_differently: r.bool()? })
            })?,
            list: List {
                name: optional_text(r)?,
                entry: optional_text(r)?,
                now: r.optional(|r| Some(ListNow { is_on: r.bool()?, is_report_only: r.bool()?, has_entry: r.bool()? }))?,
            },
            timeout: r.u32()?,
            allows_unanswered: r.bool()?,
            is_priority: r.bool()?,
            is_top_to_bottom: r.bool()?,
            names_commands: r.bool()?,
            recorded: r.optional(|r| {
                let action = action(r)?;
                Some(Recorded { action, today: r.optional(|r| Some(Today { action: self::action(r)?, source: source(r)?, reason: text(r)? }))? })
            })?,
            gave_way: optional_text(r)?,
        })
    }

    pub fn write(&self, w: &mut Writer) {
        let advice = self.advice();
        w.optional_text(self.changed_since());
        w.texts(&advice.texts);
        w.texts(if self.names_commands { &advice.commands } else { &[] });
    }

    fn changed_since(&self) -> Option<String> {
        let recorded = self.recorded.as_ref()?;
        let mut notes = Vec::new();
        if let (Source::Rule | Source::VpnRequired | Source::ExitCountry, Some(rule)) = (self.basis, &self.rule) {
            let decided = |what: &str| format!("The rule that decided it {what}");
            if !rule.exists {
                notes.push(decided("no longer exists"));
            } else {
                if rule.is_off {
                    notes.push(decided("is turned off now"));
                }
                if rule.is_changed {
                    notes.push(decided("was changed after this was recorded"));
                } else if self.basis == Source::Rule && rule.reads_differently {
                    notes.push(decided("reads differently now"));
                }
            }
        }
        if let (Source::Blocklist, Some(name)) = (self.basis, self.list.name) {
            let is = match &self.list.now {
                None => Some("no longer exists".to_owned()),
                Some(now) if now.is_report_only && self.source != Source::ReportOnly => Some("is set to Report Only now".to_owned()),
                Some(now) if !now.is_on && !now.is_report_only => Some("is turned off now".to_owned()),
                Some(now) => self.list.entry.filter(|_| !now.has_entry).map(|entry| format!("no longer has the entry {entry}")),
            };
            notes.extend(is.map(|is| format!("Blocklist “{name}” {is}")));
        }
        let is_replayed = matches!(self.basis, Source::Rule | Source::Blocklist | Source::Mode | Source::Lockdown | Source::IncomingDefault);
        if let Some(today) = recorded.today.as_ref().filter(|today| is_replayed && (today.action != recorded.action || today.source != self.source)) {
            let verb = match today.action {
                Action::Allow => "allow",
                Action::Deny => "block",
                Action::Ask => "ask about",
                Action::Pass => "note",
            };
            notes.push(format!("The rules in force now would {verb} it: {}", today.reason));
        }
        (!notes.is_empty()).then(|| format!("{}. The decision below is what was recorded, not what the rules say now.", notes.join(". ")))
    }

    fn target(&self) -> &'a str {
        if self.host.is_empty() { self.address } else { self.host }
    }

    fn place(&self) -> String {
        match (self.target(), self.port) {
            ("", _) => "that server".into(),
            (target, 0) => target.into(),
            (target, port) => format!("{target} port {port}"),
        }
    }

    fn rule_label(&self) -> String {
        self.rule.as_ref().map_or_else(|| "the rule".into(), |rule| quoted(rule.label))
    }

    fn app_label(&self) -> String {
        if self.app.is_empty() { "the program".into() } else { quoted(self.app) }
    }

    fn rule_command(&self, action: &str) -> Option<String> {
        if self.target().is_empty() || !self.is_outgoing || self.app_key.is_empty() {
            return None;
        }
        let place = if self.host.is_empty() { "address" } else { "host" };
        let mut rule = vec![("action", Value::from(action)), ("app", self.app_key.into()), (place, self.target().into())];
        if self.port != 0 {
            rule.push(("port", Value::Whole(self.port.into())));
        }
        let rule = Value::Object(rule.into_iter().map(|(name, value)| (name.to_owned(), value)).collect());
        Some(format!("printf '%s\\n' '{}' | engfctl rules add --file -", shown(&rule.write()).replace('\'', r"'\''")))
    }

    fn advice(&self) -> Advice {
        let mut advice = Advice::default();
        match self.source {
            Source::Monitoring => advice.say("eNGF was in monitoring mode: it records what the rules would do and blocks nothing. The connection was allowed."),
            Source::ReportOnly => advice.say("The list is set to Report Only: it records what it would block and blocks nothing. The connection was allowed."),
            _ => {}
        }
        self.advise(&mut advice);
        if let Some(rule) = self.gave_way {
            advice.say(format!("The rule “{rule}” did not ask because the signature of the program could not be confirmed: such a rule asks only where nothing blocks. Quit the program and open it again, or install it again."));
        }
        advice
    }

    fn is_blocked(&self) -> bool {
        self.action.holds_back()
    }

    fn allow_rule(&self, advice: &mut Advice, lead: &str) {
        advice.say(format!("{lead}Add an Allow rule for {} to {}.", self.app_label(), self.place()));
        advice.commands.extend(self.rule_command("allow"));
    }

    fn deny_rule(&self, advice: &mut Advice) {
        advice.say(format!("To stop it, add a Deny rule for {} to {}.", self.app_label(), self.place()));
        advice.commands.extend(self.rule_command("deny"));
    }

    fn review(&self, advice: &mut Advice) {
        advice.commands.extend(self.rule.as_ref().filter(|rule| rule.exists).map(|rule| format!("engfctl rules show {}", rule.id)));
    }

    fn told<'t>(&self, with_commands: &'t str, without: &'t str) -> &'t str {
        if self.names_commands { with_commands } else { without }
    }

    fn advise(&self, advice: &mut Advice) {
        let (app, place, rule, is_blocked) = (self.app_label(), self.place(), self.rule_label(), self.is_blocked());
        match self.basis {
            Source::Rule => self.advise_on_rule(advice),
            Source::Blocklist => self.advise_on_list(advice),
            Source::Lockdown if is_blocked => {
                self.allow_rule(advice, "Lockdown is on, so only connections with an Allow rule pass. ");
                advice.say("End Lockdown from eNGF yourself once the reason for it is over.");
            }
            Source::Lockdown => advice.say("Lockdown is on and this connection stays reachable because it is on the local network."),
            Source::KillSwitch => {
                advice.say("The VPN kill switch stopped it because it would not go through a VPN. Connect the VPN.");
                advice.say(format!("If {app} must work without one, give it an Allow rule that is exempt from the VPN requirement."));
            }
            Source::VpnRequired => {
                advice.say(format!("{rule} requires a VPN. Connect the VPN, then try again."));
                self.review(advice);
            }
            Source::ExitCountry => {
                advice.say(format!("{rule} allows connections only while the public address is in its chosen exit countries. Connect through one of them, or edit the countries of that rule."));
                self.review(advice);
            }
            Source::CallMode => advice.say(format!("Call or game mode is on and {app} is set aside for it. It ends when call mode ends.")),
            Source::DataLimit => advice.say(format!("{app} used up its daily data limit. Raise the limit for it or lift it for today in App Limits.")),
            Source::Mode if self.action == Action::Ask => {
                let answer = self.told("List the waiting connections with engfctl alerts pending and answer with engfctl alerts answer.", "The person at this Mac answers in eNGF.");
                advice.say(format!("No rule matched and eNGF is asking. {answer}"));
                advice.commands.push("engfctl alerts pending".into());
            }
            Source::Mode if is_blocked => self.allow_rule(advice, "No rule matched and the mode blocks it. "),
            Source::Mode => {
                advice.say("No rule matched and the mode lets it through.");
                self.deny_rule(advice);
            }
            Source::IncomingDefault if is_blocked => self.allow_rule(advice, "No rule matched this incoming connection and incoming connections are denied by default. "),
            Source::IncomingDefault => {
                advice.say("No rule matched this incoming connection and incoming connections are allowed by default.");
                self.deny_rule(advice);
            }
            Source::LocalNetworkIncoming => {
                advice.say("Incoming connections from the local network are allowed when no rule decides.");
                self.deny_rule(advice);
            }
            Source::AlertTimeout => {
                advice.say(format!("Nobody answered the alert within {} seconds, so the connection was {}.", self.timeout, if is_blocked { "denied" } else { "allowed" }));
                if is_blocked && self.allows_unanswered {
                    advice.say("Unanswered alerts are set to Allow, but the rule that asked is set to Block unless I allow, which only your own Allow lets through.");
                }
                self.make_rule(advice, "Make a rule so it is not asked again: ");
            }
            Source::AppClosed => {
                advice.say(if self.reason == CLOSED_DENIED {
                    "eNGF was closed, so it could not ask, and “Block unknown connections while eNGF is closed” is on in Settings, Protection."
                } else if is_blocked {
                    "eNGF was closed, so it could not ask, and the rule that asked is set to Block unless I allow."
                } else {
                    "eNGF was closed, so it could not ask, and the connection was allowed."
                });
                self.make_rule(advice, "Make a rule so it does not depend on eNGF being open: ");
            }
            Source::OneTimeDecision => {
                advice.say("It was answered with Once: that decides this connection only and makes no rule.");
                let (action, name, when) = if is_blocked { ("allow", "an Allow", "always go through") } else { ("deny", "a Deny", "never go through") };
                advice.say(format!("Add {name} rule for {app} to {place} if it should {when}."));
                advice.commands.extend(self.rule_command(action));
            }
            Source::ProtocolMismatch => advice.say(format!("The first bytes are not the protocol the port implies. Find out what {app} really sends to {place}. The block comes from the Inspection setting “Block connections whose protocol does not match the port”.")),
            Source::BytePattern => advice.say("A byte pattern of an own application that a Deny rule names matched the first bytes. Review the pattern on that own application in eNGF (Host Groups)."),
            Source::WeakTls => advice.say(format!("The server agreed on an old TLS version or a broken cipher suite. Ask whoever runs {place} to update it. The block comes from the Inspection setting “Block connections that negotiate weak TLS”.")),
            Source::IntrusionPrevention => advice.say("An inspection rule marked Drop matched. Change or take away that one rule under Settings, Protection, Inspection; leave intrusion prevention itself on."),
            Source::Paused => {
                advice.say(format!("Protection was paused, so every connection was allowed. A pause ends by itself{}.", self.told("; engfctl resume ends it now", "")));
                advice.commands.push("engfctl resume".into());
            }
            Source::FilterDisabled => advice.say("The filter was off, so nothing was evaluated. Turn the filter on in eNGF."),
            Source::SystemEssential => advice.say("macOS needs this to join a network and eNGF always allows it. Nothing to change."),
            Source::Monitoring | Source::ReportOnly | Source::Unknown => {
                advice.say(format!("The log does not say what decided this. Its reason is: {}.", if self.reason.is_empty() { "empty" } else { self.reason }));
            }
        }
    }

    fn make_rule(&self, advice: &mut Advice, lead: &str) {
        if self.is_blocked() {
            self.allow_rule(advice, lead);
        } else {
            self.deny_rule(advice);
        }
    }

    fn advise_on_rule(&self, advice: &mut Advice) {
        let rule = self.rule_label();
        if self.rule.as_ref().is_some_and(|rule| !rule.exists) {
            let more = self.told("; run explain with --host and --app to see what applies now.", ".");
            return advice.say(format!("The rule is gone. Today the mode or other rules decide{more}"));
        }
        if !self.is_blocked() {
            self.deny_rule(advice);
            advice.say(format!("Or edit {rule} if it allows too much."));
        } else if self.is_priority && !self.is_top_to_bottom {
            advice.say(format!("{rule} is a priority rule and beats every other rule, so a new rule would not change it. Edit that rule to leave out {}.", self.place()));
        } else {
            let lead = if self.is_top_to_bottom {
                format!("Rules are read top to bottom, so a rule above {rule} wins{}: ", self.told(" (engfctl rules move changes the place)", ""))
            } else {
                format!("A rule that names the server is more specific than {rule} and wins: ")
            };
            self.allow_rule(advice, &lead);
            advice.say(format!("Or edit {rule} if it is too broad."));
        }
        self.review(advice);
    }

    fn advise_on_list(&self, advice: &mut Advice) {
        let (app, list, entry) = (self.app_label(), self.list.name.unwrap_or("the blocklist"), self.list.entry.unwrap_or("unknown"));
        let wins = if self.is_top_to_bottom {
            let adding = self.told("rules add", "Adding it");
            format!("Rules are read top to bottom, so it only wins above the list. {adding} puts it there, or says that it stays below, if {app} has connected since eNGF started. It stays below in a section of its own, as Temporary is for a rule that ends, and below a rule that may stop the connection too.")
        } else {
            "A rule for the application and server is more specific than a list entry and wins.".into()
        };
        advice.say(format!("Add an exception to list “{list}”: an Allow rule for {app} to {} (the list entry is {entry}). {wins}", self.place()));
        advice.commands.extend(self.rule_command("allow"));
        advice.say("Keep the list on: its other entries still protect.");
    }
}

impl Advice {
    fn say(&mut self, text: impl Into<String>) {
        self.texts.push(text.into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case<'a>(basis: Source, action: Action) -> Case<'a> {
        Case {
            source: basis, basis, action, reason: "why", app: "Probe", app_key: "test.probe", host: "ads.example", address: "203.0.113.9", port: 443,
            is_outgoing: true, rule: None, list: List { name: None, entry: None, now: None }, timeout: 120, allows_unanswered: false, is_priority: false,
            is_top_to_bottom: false, names_commands: true, recorded: None, gave_way: None,
        }
    }

    fn rule<'a>() -> Rule<'a> {
        Rule { id: "ID", label: "Mine", exists: true, is_off: false, is_changed: false, reads_differently: false }
    }

    const ALLOW: &str = r#"printf '%s\n' '{"action":"allow","app":"test.probe","host":"ads.example","port":443}' | engfctl rules add --file -"#;
    const DENY: &str = r#"printf '%s\n' '{"action":"deny","app":"test.probe","host":"ads.example","port":443}' | engfctl rules add --file -"#;

    #[test]
    fn a_command_names_one_application_and_one_server() {
        for source in super::super::reason::ALL {
            for action in [Action::Allow, Action::Deny, Action::Ask, Action::Pass] {
                let advice = Case { rule: Some(rule()), ..case(source, action) }.advice();
                assert!(!advice.texts.is_empty(), "{source:?}");
                for command in &advice.commands {
                    assert!([ALLOW, DENY, "engfctl rules show ID", "engfctl alerts pending", "engfctl resume"].contains(&command.as_str()), "{command}");
                }
                let allows = advice.commands.iter().any(|command| command == ALLOW);
                assert!(!allows || action.holds_back() || source == Source::Blocklist, "{source:?} {action:?}");
            }
        }
    }

    #[test]
    fn an_ai_app_is_told_no_command() {
        for source in super::super::reason::ALL {
            for (action, is_top_to_bottom, exists) in [(Action::Deny, true, true), (Action::Ask, false, true), (Action::Allow, true, true), (Action::Deny, true, false)] {
                let rule = Rule { exists, ..rule() };
                let case = Case { names_commands: false, is_top_to_bottom, rule: Some(rule), ..case(source, action) };
                let mut w = Writer::default();
                case.write(&mut w);
                let mut r = Reader::new(&w.bytes);
                assert_eq!(r.optional(text), Some(None));
                let texts = r.list(text).unwrap();
                assert!(texts.iter().all(|text| !text.contains("engfctl") && !text.contains("--") && !text.contains("rules add")), "{texts:?}");
                assert_eq!(r.list(text), Some(Vec::new()), "{source:?}");
                assert!(r.is_empty());
            }
        }
    }

    #[test]
    fn nothing_ends_the_quotation() {
        let hostile = Case { app_key: "a'; rm -rf ~ '\"\\\n$(id)`id`", host: "x'y", ..case(Source::Mode, Action::Deny) };
        let command = hostile.rule_command("allow").unwrap();
        let quoted = command.strip_prefix(r"printf '%s\n' '").and_then(|rest| rest.strip_suffix("' | engfctl rules add --file -")).unwrap();
        assert!(!quoted.replace(r"'\''", "").contains('\''), "{quoted}");
        let read = Value::read(quoted.replace(r"'\''", "'").as_bytes()).unwrap();
        assert_eq!(read.get("app").and_then(Value::text), Some(hostile.app_key));
        assert_eq!(read.get("host").and_then(Value::text), Some("x'y"));
        assert!(!command.contains('\n'));
    }

    #[test]
    fn every_shell_hands_over_what_was_written() {
        let keys = [r"com\u002eapple\u002eSafari", r"a\nb\\c\0101\x41\c", "it's %s %d \\'", "a\nb\tc", "/Applications/Żółw 1!.app/$(id)`id`", "a\u{202e}b\u{7f}\u{85}\u{2028}\u{2029}\u{200b}\u{e0041}\u{feff}"];
        for key in keys {
            let command = Case { app_key: key, ..case(Source::Mode, Action::Deny) }.rule_command("allow").unwrap();
            assert!(command.chars().all(|letter| !is_hidden(letter) && !matches!(letter, '\n' | '\u{2028}' | '\u{2029}')), "{command}");
            let printing = command.strip_suffix("engfctl rules add --file -").unwrap();
            for shell in ["/bin/zsh", "/bin/sh", "/bin/bash"] {
                let output = std::process::Command::new(shell).args(["-c", &format!("{printing}/bin/cat")]).output().unwrap();
                let read = Value::read(output.stdout.strip_suffix(b"\n").unwrap()).unwrap();
                assert_eq!(read.get("app").and_then(Value::text), Some(key), "{shell}");
            }
        }
    }

    #[test]
    fn a_rule_that_cannot_be_written_is_no_command() {
        let deny = |change: fn(&mut Case)| {
            let mut case = case(Source::Mode, Action::Deny);
            change(&mut case);
            case.rule_command("deny")
        };
        assert_eq!(deny(|_| {}).as_deref(), Some(DENY));
        assert_eq!(deny(|case| case.is_outgoing = false), None);
        assert_eq!(deny(|case| case.app_key = ""), None);
        assert_eq!(deny(|case| (case.host, case.address) = ("", "")), None);
        assert!(deny(|case| case.host = "").unwrap().contains(r#""address":"203.0.113.9""#));
        assert!(!deny(|case| case.port = 0).unwrap().contains("port"));
        let place = |host, address, port| Case { host, address, port, ..case(Source::Mode, Action::Deny) }.place();
        assert_eq!([place("a", "b", 1), place("", "b", 0), place("", "", 1)], ["a port 1", "b", "that server"]);
    }

    #[test]
    fn a_rule_is_advised_by_what_can_win_over_it() {
        let advice = |action, change: fn(&mut Case)| {
            let mut case = Case { rule: Some(rule()), ..case(Source::Rule, action) };
            change(&mut case);
            case.advice()
        };
        let show = "engfctl rules show ID";
        let narrow = advice(Action::Deny, |_| {});
        assert!(narrow.texts[0].starts_with("A rule that names the server is more specific than “Mine” and wins: Add an Allow rule for “Probe” to ads.example port 443."));
        assert_eq!(narrow.commands, [ALLOW, show]);
        let priority = advice(Action::Ask, |case| case.is_priority = true);
        assert!(priority.texts[0].contains("beats every other rule"));
        assert_eq!(priority.commands, [show], "a rule that cannot win is not proposed");
        let ordered = advice(Action::Deny, |case| (case.is_priority, case.is_top_to_bottom) = (true, true));
        assert!(ordered.texts[0].starts_with("Rules are read top to bottom, so a rule above “Mine” wins"));
        let gone = advice(Action::Deny, |case| case.rule = Some(Rule { exists: false, ..rule() }));
        assert!(gone.texts[0].starts_with("The rule is gone.") && gone.commands.is_empty());
        assert_eq!(advice(Action::Allow, |_| {}).commands, [DENY, show]);
        for basis in [Source::VpnRequired, Source::ExitCountry] {
            let commands = |exists| Case { rule: Some(Rule { exists, ..rule() }), ..case(basis, Action::Deny) }.advice().commands;
            assert_eq!((commands(true), commands(false)), (vec![show.to_owned()], vec![]));
        }
    }

    #[test]
    fn an_alert_that_ran_out_says_one_thing() {
        let texts = |action, allows_unanswered| Case { allows_unanswered, ..case(Source::AlertTimeout, action) }.advice().texts;
        assert_eq!(texts(Action::Deny, false).len(), 2);
        assert!(texts(Action::Deny, false)[0].ends_with("within 120 seconds, so the connection was denied."));
        assert!(texts(Action::Deny, true)[1].contains("Block unless I allow"));
        assert!(texts(Action::Allow, true)[0].ends_with("so the connection was allowed.") && texts(Action::Allow, true).len() == 2);
    }

    #[test]
    fn what_was_not_carried_out_is_said_first() {
        for (source, first) in [(Source::Monitoring, "eNGF was in monitoring mode"), (Source::ReportOnly, "The list is set to Report Only")] {
            let advice = Case { source, ..case(Source::Blocklist, Action::Deny) }.advice();
            assert!(advice.texts[0].starts_with(first) && advice.texts.len() == 3 && advice.commands == [ALLOW]);
        }
        let last = Case { gave_way: Some("Ask any"), ..case(Source::Blocklist, Action::Deny) }.advice().texts.pop().unwrap();
        assert!(last.starts_with("The rule “Ask any” did not ask"));
    }

    #[test]
    fn what_changed_since_is_said() {
        const END: &str = ". The decision below is what was recorded, not what the rules say now.";
        let notes = |basis, change: fn(&mut Case)| {
            let list = List { name: Some("Ads"), entry: Some("a.example"), now: Some(ListNow { is_on: true, is_report_only: false, has_entry: true }) };
            let mut case = Case { rule: Some(rule()), list, recorded: Some(Recorded { action: Action::Deny, today: None }), ..case(basis, Action::Deny) };
            change(&mut case);
            case.changed_since().map(|text| text.strip_suffix(END).unwrap().to_owned())
        };
        let changed = |basis, change| notes(basis, change).unwrap_or_default();
        assert_eq!(notes(Source::Rule, |_| {}), None);
        assert_eq!(notes(Source::Blocklist, |_| {}), None);
        assert_eq!(notes(Source::Rule, |case| (case.recorded, case.rule) = (None, None)), None, "a what-if has no record");
        for basis in [Source::Rule, Source::VpnRequired, Source::ExitCountry] {
            assert_eq!(changed(basis, |case| case.rule = Some(Rule { exists: false, is_off: true, ..rule() })), "The rule that decided it no longer exists");
            assert_eq!(changed(basis, |case| case.rule = Some(Rule { is_off: true, is_changed: true, reads_differently: true, ..rule() })),
                       "The rule that decided it is turned off now. The rule that decided it was changed after this was recorded");
        }
        assert_eq!(changed(Source::Rule, |case| case.rule = Some(Rule { reads_differently: true, ..rule() })), "The rule that decided it reads differently now");
        assert_eq!(notes(Source::ExitCountry, |case| case.rule = Some(Rule { reads_differently: true, ..rule() })), None);
        let list = |change| changed(Source::Blocklist, change);
        assert_eq!(list(|case| case.list.now = None), "Blocklist “Ads” no longer exists");
        assert_eq!(list(|case| case.list.now = Some(ListNow { is_on: false, is_report_only: true, has_entry: false })), "Blocklist “Ads” is set to Report Only now");
        assert_eq!(list(|case| case.list.now = Some(ListNow { is_on: false, is_report_only: false, has_entry: false })), "Blocklist “Ads” is turned off now");
        assert_eq!(list(|case| case.list.now = Some(ListNow { is_on: true, is_report_only: false, has_entry: false })), "Blocklist “Ads” no longer has the entry a.example");
        assert_eq!(notes(Source::Blocklist, |case| {
            (case.source, case.list.now) = (Source::ReportOnly, Some(ListNow { is_on: false, is_report_only: true, has_entry: true }));
        }), None, "it only reported then, too");
        let today = |action, source| Some(Recorded { action: Action::Deny, today: Some(Today { action, source, reason: "Because" }) });
        assert_eq!(notes(Source::Mode, |case| case.source = Source::Mode), None);
        let mut case = case(Source::Mode, Action::Deny);
        for (action, verb) in [(Action::Allow, "allow"), (Action::Ask, "ask about"), (Action::Pass, "note")] {
            case.recorded = today(action, Source::Mode);
            assert_eq!(case.changed_since(), Some(format!("The rules in force now would {verb} it: Because{END}")));
        }
        case.recorded = today(Action::Deny, Source::Mode);
        assert_eq!(case.changed_since(), None);
        case.recorded = today(Action::Deny, Source::Rule);
        assert_eq!(case.changed_since(), Some(format!("The rules in force now would block it: Because{END}")));
        case.basis = Source::KillSwitch;
        assert_eq!(case.changed_since(), None);
    }
}
