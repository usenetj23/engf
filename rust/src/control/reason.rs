
use crate::address::is_host_name;
use crate::programs::Action;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Source {
    Rule,
    Blocklist,
    Lockdown,
    KillSwitch,
    VpnRequired,
    ExitCountry,
    CallMode,
    DataLimit,
    Mode,
    IncomingDefault,
    LocalNetworkIncoming,
    AlertTimeout,
    AppClosed,
    OneTimeDecision,
    ProtocolMismatch,
    BytePattern,
    WeakTls,
    IntrusionPrevention,
    Monitoring,
    Paused,
    ReportOnly,
    FilterDisabled,
    SystemEssential,
    Unknown,
}

pub const ALL: [Source; 24] = [
    Source::Rule, Source::Blocklist, Source::Lockdown, Source::KillSwitch, Source::VpnRequired, Source::ExitCountry, Source::CallMode, Source::DataLimit,
    Source::Mode, Source::IncomingDefault, Source::LocalNetworkIncoming, Source::AlertTimeout, Source::AppClosed, Source::OneTimeDecision,
    Source::ProtocolMismatch, Source::BytePattern, Source::WeakTls, Source::IntrusionPrevention, Source::Monitoring, Source::Paused, Source::ReportOnly,
    Source::FilterDisabled, Source::SystemEssential, Source::Unknown,
];

const UNANSWERED: [&str; 2] = ["Denied because the alert was not answered in time", "Allowed because the alert was not answered in time"];
pub const CLOSED_DENIED: &str = "eNGF was closed: connections it would ask about are blocked";
const WITHOUT_APP: [&str; 4] = [
    CLOSED_DENIED, "No rule matched. Allowed because eNGF was not running to ask", "Allowed because eNGF quit before the question was answered",
    "Blocked because eNGF quit before the question was answered",
];
const CLOSED_ASKED: &str = "Blocked because eNGF was not running to ask";
const UNANSWERED_ASKED: &str = "Blocked because only your answer may allow it";
const PROGRAM_CHANGED: &str = "The program changed since its rule was made. ";
const WAS_ALLOWED: &str = "; the connection was allowed";
const NO_RULES: &str = "The rules could not be read: only what the Mac needs goes through";
const MONITORING: &str = "Monitoring mode:";
const REPORT_ONLY: &str = "Report only:";
const VPN_REQUIRED: &str = "Only through VPN:";
const EXIT_COUNTRY: &str = "Exit country:";

const BEGINNINGS: [(&str, Source); 20] = [
    (MONITORING, Source::Monitoring), (REPORT_ONLY, Source::ReportOnly), ("Blocked by blocklist", Source::Blocklist), ("Lockdown is on", Source::Lockdown),
    ("VPN kill switch", Source::KillSwitch), (VPN_REQUIRED, Source::VpnRequired), (EXIT_COUNTRY, Source::ExitCountry), ("Call or game mode", Source::CallMode),
    ("Data limit reached", Source::DataLimit), ("Dropped by IPS", Source::IntrusionPrevention), ("Protocol does not match the port", Source::ProtocolMismatch),
    ("Byte pattern of", Source::BytePattern), ("Weak TLS negotiated", Source::WeakTls), ("Allowed by you", Source::OneTimeDecision),
    ("Denied by you", Source::OneTimeDecision), ("Protection is paused", Source::Paused), ("Filter is off", Source::FilterDisabled),
    ("Network address setup", Source::SystemEssential), ("No rule matched: incoming connections from the local network", Source::LocalNetworkIncoming),
    ("No rule matched: incoming", Source::IncomingDefault),
];

const WOULD_HAVE: &str = "” would have ";

impl Source {
    pub fn numbered(number: u8) -> Option<Self> {
        ALL.get(usize::from(number)).copied()
    }

    pub fn of(reason: &str, rule: Option<Deciding>, action: Action) -> Self {
        if UNANSWERED.get(usize::from(action == Action::Allow)) == Some(&reason) {
            return Self::AlertTimeout;
        }
        if let Some(source) = Self::special(reason) {
            return source;
        }
        if let Some(rule) = rule {
            return Self::of_rule(reason, rule, action);
        }
        let reason = reason.strip_prefix(PROGRAM_CHANGED).unwrap_or(reason);
        if let Some((_, source)) = BEGINNINGS.iter().find(|(beginning, _)| reason.starts_with(beginning)) {
            return *source;
        }
        if reason.contains("No rule matched: ") { Self::Mode } else { Self::Unknown }
    }

    fn of_rule(reason: &str, rule: Deciding, action: Action) -> Self {
        if action == Action::Allow && reason.ends_with(WAS_ALLOWED) && unwrapped(reason, MONITORING).is_some_and(|(_, action)| action.holds_back()) {
            return Self::Monitoring;
        }
        let conditions = [(VPN_REQUIRED, Self::VpnRequired), (EXIT_COUNTRY, Self::ExitCountry)];
        let may_be_stopped = action == Action::Deny && rule.action != Some(Action::Deny) && !reason.ends_with(UNANSWERED_ASKED);
        let found = conditions.into_iter().find_map(|(beginning, source)| {
            let rest = reason.strip_prefix(beginning)?;
            (rule.action.is_some() || !rest.starts_with(" Deny ")).then_some(source)
        });
        found.filter(|_| may_be_stopped).unwrap_or(Self::Rule)
    }

    pub fn of_verdict(reason: &str, named: Self, rule: Option<Deciding>, action: Action) -> Self {
        if let Some(source) = Self::special(reason) {
            return source;
        }
        if named == Self::Rule {
            return Self::of_rule(reason, rule.unwrap_or_default(), action);
        }
        let wraps = [(MONITORING, Self::Monitoring), (REPORT_ONLY, Self::ReportOnly)];
        wraps.into_iter().find(|(beginning, _)| reason.starts_with(beginning)).map_or(named, |(_, source)| source)
    }

    fn special(reason: &str) -> Option<Self> {
        if WITHOUT_APP.contains(&reason) || reason.ends_with(CLOSED_ASKED) {
            return Some(Self::AppClosed);
        }
        (reason == NO_RULES).then_some(Self::Unknown)
    }
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Deciding {
    pub action: Option<Action>,
}

#[derive(Debug, PartialEq)]
pub struct Told<'a> {
    pub source: Source,
    pub basis: Source,
    pub action: Action,
    pub reason: &'a str,
    pub list: Option<List<'a>>,
}

#[derive(Debug, PartialEq)]
pub struct List<'a> {
    pub name: &'a str,
    pub entry: &'a str,
}

pub fn tell(reason: &str, rule: Option<Deciding>, action: Action, named: Option<Source>) -> Told<'_> {
    let source = named.map_or_else(|| Source::of(reason, rule, action), |named| Source::of_verdict(reason, named, rule, action));
    let wrapping = match source {
        Source::Monitoring => Some(MONITORING),
        Source::ReportOnly => Some(REPORT_ONLY),
        _ => None,
    };
    let (basis, action, reason) = match wrapping {
        None => (source, action, reason),
        Some(beginning) => {
            let (inner, action) = unwrapped(reason, beginning).unwrap_or((reason, action));
            (Source::of(inner, rule, action), action, inner)
        }
    };
    Told { source, basis, action, reason, list: if basis == Source::Blocklist { blocked(reason).map(|(list, _)| list) } else { None } }
}

fn unwrapped<'a>(reason: &'a str, beginning: &str) -> Option<(&'a str, Action)> {
    let quoted = reason.strip_prefix(beginning)?.strip_prefix(" “")?;
    let (inner, rest) = quoted.rsplit_once(WOULD_HAVE)?;
    let action = if rest.starts_with("den") {
        Action::Deny
    } else if rest.starts_with("ask") {
        Action::Ask
    } else {
        Action::Allow
    };
    Some((inner, action))
}

fn list(text: &str) -> Option<List<'_>> {
    text.rsplit_once("” (matches ").map(|(name, entry)| List { name, entry })
}

const BLOCKED: &str = "Blocked by blocklist “";

fn blocked(reason: &str) -> Option<(List<'_>, Option<Alias<'_>>)> {
    let rest = reason.strip_prefix(BLOCKED)?;
    let by_alias = rest.rsplit_once(") because ").and_then(|(front, clause)| Some((list(front)?, Some(clause_of_alias(clause)?))));
    by_alias.or_else(|| Some((list(rest.strip_suffix(')').unwrap_or(rest))?, None)))
}

#[derive(Debug, PartialEq)]
pub struct Alias<'a> {
    pub host: &'a str,
    pub alias: &'a str,
}

fn clause_of_alias(clause: &str) -> Option<Alias<'_>> {
    let (host, alias) = clause.split_once(" is an alias of ")?;
    let is_name = |name: &str| {
        let name = name.to_lowercase();
        is_host_name(name.strip_suffix('.').unwrap_or(&name).as_bytes())
    };
    (is_name(host) && is_name(alias)).then_some(Alias { host, alias })
}

pub fn alias(reason: &str) -> Option<Alias<'_>> {
    let quoted = [MONITORING, REPORT_ONLY].into_iter().find_map(|beginning| unwrapped(reason, beginning));
    blocked(quoted.map_or(reason, |(inner, _)| inner))?.1
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANY: Option<Deciding> = Some(Deciding { action: None });

    #[test]
    fn the_name_of_a_rule_is_no_source() {
        for action in [Action::Allow, Action::Deny, Action::Ask] {
            let does = match action { Action::Allow => "Allow", Action::Deny => "Deny", _ => "Ask" };
            let names = BEGINNINGS.iter().map(|(beginning, _)| *beginning).chain(["Monitoring mode: “a” would have denied it", "No rule matched: ", PROGRAM_CHANGED, "Report only: “a"]);
            for reason in names.map(|name| format!("{name}: {does} any → a.example")) {
                for named in [None, Some(Source::Rule)] {
                    assert_eq!(tell(&reason, Some(Deciding { action: Some(action) }), action, named).source, Source::Rule, "{reason}");
                    let held = format!("{reason}. {UNANSWERED_ASKED}");
                    assert_eq!(tell(&held, Some(Deciding { action: Some(Action::Ask) }), Action::Deny, named).source, Source::Rule, "{held}");
                    let quoted = format!("Monitoring mode: “{reason}” would have denied it; the connection was allowed");
                    let told = tell(&quoted, Some(Deciding { action: Some(Action::Deny) }), Action::Allow, named);
                    assert_eq!((told.source, told.basis, told.action, told.reason), (Source::Monitoring, Source::Rule, Action::Deny, reason.as_str()));
                }
            }
        }
        for (reason, source) in [("Only through VPN: Allow any → a.example", Source::VpnRequired), ("Exit country: Ask any is allowed only in Poland, the exit country is not known", Source::ExitCountry)] {
            for (action, expected) in [(None, source), (Some(Action::Allow), source), (Some(Action::Ask), source), (Some(Action::Deny), Source::Rule)] {
                for named in [None, Some(Source::Rule)] {
                    assert_eq!(tell(reason, Some(Deciding { action }), Action::Deny, named).source, expected, "{reason} {action:?}");
                }
            }
        }
        let recorded = "Monitoring mode: “Deny any” would have denied it; the connection was allowed";
        assert_eq!([Action::Allow, Action::Deny].map(|action| tell(recorded, ANY, action, None).source), [Source::Monitoring, Source::Rule]);
        assert_eq!(tell("Only through VPN: Deny any → a.example", ANY, Action::Deny, None).source, Source::Rule);
    }

    #[test]
    fn old_forms_and_notes_are_read() {
        for (word, action) in [("deny", Action::Deny), ("ask", Action::Ask), ("denied it", Action::Deny), ("asked about it", Action::Ask)] {
            let told = tell_owned(&format!("Monitoring mode: “Deny any → a.example” would have {word}; the connection was allowed"));
            assert_eq!(told, (Source::Monitoring, Source::Rule, action), "{word}");
        }
        for (reason, source) in [
            ("Lockdown is on: only connections with an Allow rule go through", Source::Lockdown), ("No rule matched: Silent Deny blocks it", Source::Mode),
            ("No rule matched: incoming connections are denied by default", Source::IncomingDefault),
        ] {
            assert_eq!((of(reason), of(&format!("{PROGRAM_CHANGED}{reason}"))), (source, source));
        }
    }

    fn tell_owned(reason: &str) -> (Source, Source, Action) {
        let told = tell(reason, ANY, Action::Allow, None);
        (told.source, told.basis, told.action)
    }

    #[test]
    fn a_name_of_a_list_is_no_entry_and_no_alias() {
        let name = "x) because b is an alias of c” would have y” (matches z) because d.example is an alias of e.example";
        let plain = format!("Blocked by blocklist “{name}” (matches entry.example)");
        let by_alias = format!("{plain} because host.example is an alias of alias.example");
        for reason in [&plain, &by_alias] {
            for asked in [reason.clone(), format!("Report only: “{reason}” would have denied it; the connection was allowed"), format!("Monitoring mode: “{reason}” would have denied it; the connection was allowed")] {
                assert_eq!(tell(&asked, None, Action::Allow, None).list, Some(List { name, entry: "entry.example" }), "{asked}");
                let expected = (reason == &by_alias).then_some(Alias { host: "host.example", alias: "alias.example" });
                assert_eq!(super::alias(&asked), expected, "{asked}");
            }
        }
    }

    fn of(reason: &str) -> Source {
        Source::of(reason, None, Action::Deny)
    }

    #[test]
    fn sources_are_known_by_their_places() {
        assert!((0..).zip(ALL).all(|(place, source)| source as u8 == place && Source::numbered(place) == Some(source)));
        assert_eq!(Source::numbered(24), None);
    }

    #[test]
    fn a_reason_names_its_source() {
        for (beginning, source) in BEGINNINGS {
            assert_eq!(of(&format!("{beginning} and more")), source, "{beginning}");
            assert_ne!(of(&format!("A rule: {beginning}")), source, "only at the start: {beginning}");
        }
        assert_eq!(of("The program changed since its rule was made. No rule matched: Alert Mode asks you"), Source::Mode);
        assert_eq!((of("Deny any → a.example"), Source::of("Deny any → a.example", ANY, Action::Deny)), (Source::Unknown, Source::Rule));
        assert_eq!((of(NO_RULES), Source::of(NO_RULES, ANY, Action::Allow)), (Source::Unknown, Source::Unknown));
        for reason in WITHOUT_APP {
            assert_eq!(of(reason), Source::AppClosed);
        }
        assert_eq!(of("Ask any. Blocked because eNGF was not running to ask"), Source::AppClosed);
        for (reason, action) in UNANSWERED.into_iter().zip([Action::Deny, Action::Allow]) {
            for asked in [Action::Deny, Action::Allow, Action::Ask] {
                let is_it = asked == action || (action == Action::Deny && asked == Action::Ask);
                assert_eq!(Source::of(reason, ANY, asked), if is_it { Source::AlertTimeout } else { Source::Rule }, "{reason}");
            }
        }
    }

    #[test]
    fn a_verdict_says_most_itself() {
        let told = |reason, named| tell(reason, ANY, Action::Deny, Some(named)).source;
        assert_eq!(told("Lockdown is on: a name", Source::Rule), Source::Rule, "a name of a rule is no source");
        assert_eq!((told("Only through VPN: a", Source::Rule), told("Exit country: a", Source::Rule)), (Source::VpnRequired, Source::ExitCountry));
        assert_eq!(told("Only through VPN: a", Source::Blocklist), Source::Blocklist);
        assert_eq!((told("Monitoring mode: a", Source::Blocklist), told("Report only: a", Source::Blocklist)), (Source::Monitoring, Source::ReportOnly));
        assert_eq!((told(CLOSED_DENIED, Source::Mode), told(NO_RULES, Source::Mode)), (Source::AppClosed, Source::Unknown));
        assert_eq!(told("Monitoring mode: x Blocked because eNGF was not running to ask", Source::Rule), Source::AppClosed);
    }

    #[test]
    fn what_was_only_recorded_is_unwrapped() {
        let reason = "Monitoring mode: “Blocked by blocklist “Ads” (matches *.ads.example)” would have denied it; the connection was allowed";
        let told = tell(reason, None, Action::Allow, None);
        assert_eq!((told.source, told.basis, told.action), (Source::Monitoring, Source::Blocklist, Action::Deny));
        assert_eq!(told.list, Some(List { name: "Ads", entry: "*.ads.example" }));
        let inner = "Lockdown is on: only Allow rules pass (“Ask any” would have asked about it)";
        let told = tell(&format!("Monitoring mode: “{inner}” would have denied it; the connection was allowed"), None, Action::Allow, None).reason.to_owned();
        assert_eq!(told, inner);
        let asked = tell("Report only: “Ask any” would have asked about it; the connection was allowed", None, Action::Allow, None);
        assert_eq!((asked.source, asked.action, asked.reason), (Source::ReportOnly, Action::Ask, "Ask any"));
        assert_eq!(tell("Monitoring mode: “Allow any” would have let it", None, Action::Deny, None).action, Action::Allow);
        for broken in ["Monitoring mode:", "Monitoring mode: “x", "Report only: x” would have denied it"] {
            let told = tell(broken, None, Action::Allow, None);
            assert_eq!((told.reason, told.basis, told.action), (broken, told.source, Action::Allow));
        }
    }

    #[test]
    fn the_list_and_the_entry_are_read() {
        let of = |reason| tell(reason, None, Action::Deny, None).list;
        assert_eq!(of("Blocked by blocklist “A “b” c” (matches 10.0.0.0/8)"), Some(List { name: "A “b” c", entry: "10.0.0.0/8" }));
        let alias = "Blocked by blocklist “Trackers” (matches *.tracker.example) because metrics.shop.example is an alias of x.tracker.example";
        assert_eq!(of(alias), Some(List { name: "Trackers", entry: "*.tracker.example" }));
        assert_eq!(super::alias(alias).map(|found| (found.host, found.alias)), Some(("metrics.shop.example", "x.tracker.example")));
        let quoted = format!("Report only: “{alias}” would have denied it; the connection was allowed");
        assert_eq!(super::alias(&quoted).map(|found| (found.host, found.alias)), Some(("metrics.shop.example", "x.tracker.example")));
        for none in ["Blocked by blocklist", "Blocked by blocklist “A”", "Blocked by blocklist A (matches b)"] {
            assert_eq!(of(none), None, "{none}");
        }
        assert_eq!(of("Blocked by blocklist “a) because b.example is an alias of c” (matches d)"), Some(List { name: "a) because b.example is an alias of c", entry: "d" }));
        let named = "Blocked by blocklist “a) because b.example is an alias of c” (matches d) because e.example is an alias of f.example";
        assert_eq!(super::alias(named).map(|found| (found.host, found.alias)), Some(("e.example", "f.example")));
        assert_eq!(of(named).map(|list| list.entry), Some("d"));
        for none in ["", ") because ", ") because  is an alias of ", ") because a b is an alias of c.example", ") because a.example is an alias of -", "a.example is an alias of b.example"] {
            assert_eq!(super::alias(none), None, "{none}");
        }
    }
}
