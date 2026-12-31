
use super::{lines, trimmed};
use crate::dns::is_space;
use crate::wire::{Reader, Writer};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Pass,
    Fail,
    NeedsAdmin,
    NotReadable,
    NotApplicable,
    Manual,
}

use State::{Fail, Manual, NeedsAdmin, NotApplicable, NotReadable, Pass};

const STATES: [State; 6] = [Pass, Fail, NeedsAdmin, NotReadable, NotApplicable, Manual];
const ALL_OF: [State; 6] = [Fail, NeedsAdmin, NotReadable, Pass, NotApplicable, Manual];
const ANY_OF: [State; 6] = [Pass, Fail, NeedsAdmin, NotReadable, NotApplicable, Manual];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Detail {
    Nothing,
    TimedOut,
    NoAnswer,
    Printed,
    On,
    Off,
    OnFor,
    NoBattery,
    Sleep,
    Immediately,
    Never,
    Seconds,
    Hints,
    Disabled,
    Enabled,
    BootArgument,
    Sealed,
    NotSealed,
    NoTimeServer,
    TimeServer,
    Retention,
    Running,
    NotLoaded,
    NoSettings,
    NoFolder,
    FolderOpen,
    SettingsOpen,
    SettingsProtected,
    Open,
    Policy,
}

#[derive(Debug, PartialEq)]
struct Answer {
    state: State,
    detail: Detail,
    numbers: Vec<i64>,
    texts: Vec<String>,
}

impl Answer {
    fn new(state: State, detail: Detail) -> Self {
        Self { state, detail, numbers: Vec::new(), texts: Vec::new() }
    }

    fn of(passes: bool, detail: Detail) -> Self {
        Self::new(if passes { Pass } else { Fail }, detail)
    }

    fn numbers(self, numbers: &[i64]) -> Self {
        Self { numbers: numbers.to_vec(), ..self }
    }

    fn write(&self) -> Vec<u8> {
        let mut w = Writer::default();
        w.raw(&[self.state as u8, self.detail as u8]);
        w.list(&self.numbers, |w, number| w.whole(*number));
        w.texts(&self.texts);
        w.bytes
    }
}

const UNREADABLE: Answer = Answer { state: NotReadable, detail: Detail::Nothing, numbers: Vec::new(), texts: Vec::new() };

struct Printed<'a> {
    text: &'a str,
    exit: i32,
}

const TIMED_OUT: i32 = -2;
const NO_SUCH_JOB: i32 = 113;

impl Printed<'_> {
    fn no_answer(&self) -> Answer {
        Answer::new(NotReadable, if self.exit == TIMED_OUT { Detail::TimedOut } else { Detail::NoAnswer })
    }
}

fn summary(text: &str) -> Vec<String> {
    lines(text).map(|line| trimmed(line.split_once("] ").map_or(line, |(_, rest)| rest))).filter(|line| !line.is_empty()).take(2).map(str::to_owned).collect()
}

fn command(printed: &Printed, contains: &[&str], lacks: &[&str], exits: &[i32]) -> Answer {
    if !exits.contains(&printed.exit) {
        return printed.no_answer();
    }
    let text = printed.text.to_ascii_lowercase();
    let passes = contains.iter().all(|part| text.contains(part)) && !lacks.iter().any(|part| text.contains(part));
    let texts = summary(printed.text);
    let detail = if texts.is_empty() { Detail::Nothing } else { Detail::Printed };
    Answer { texts, ..Answer::of(passes, detail) }
}

fn job(printed: &Printed) -> Answer {
    match printed.exit {
        0 => Answer::of(true, Detail::Running),
        NO_SUCH_JOB => Answer::of(false, Detail::NotLoaded),
        _ => printed.no_answer(),
    }
}

fn power(text: &str) -> BTreeMap<&str, BTreeMap<&str, i64>> {
    let mut sources: BTreeMap<_, BTreeMap<_, _>> = BTreeMap::new();
    let mut current = "";
    for line in lines(text) {
        if let Some(source) = line.strip_suffix(':').filter(|_| !line.starts_with(' ')) {
            current = source;
            continue;
        }
        let mut words = line.split(' ').filter(|word| !word.is_empty());
        if let Some((name, value)) = words.next().zip(words.next().and_then(|value| value.parse().ok())) {
            sources.entry(current).or_default().insert(name, value);
        }
    }
    sources
}

fn power_setting_off(printed: &Printed, name: &str) -> Answer {
    if printed.exit != 0 {
        return UNREADABLE;
    }
    let on: Vec<String> =
        power(printed.text).iter().filter(|(_, values)| values.get(name).is_some_and(|value| *value != 0)).map(|(source, _)| (*source).to_owned()).collect();
    let is_off = on.is_empty();
    Answer { texts: on, ..Answer::of(is_off, if is_off { Detail::Off } else { Detail::OnFor }) }
}

fn sleep_on_battery(printed: &Printed) -> Answer {
    if printed.exit != 0 {
        return UNREADABLE;
    }
    let sources = power(printed.text);
    let Some(battery) = sources.get("Battery Power") else { return Answer::new(NotApplicable, Detail::NoBattery) };
    let Some((sleep, display)) = battery.get("sleep").zip(battery.get("displaysleep")) else { return UNREADABLE };
    let passes = (1..=15).contains(sleep) && (1..=10).contains(display) && display <= sleep;
    Answer::of(passes, Detail::Sleep).numbers(&[*display, *sleep])
}

fn leading_digits(text: &str) -> (&str, &str) {
    text.split_at(text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len()))
}

fn screen_lock_delay(printed: &Printed, limit: i64) -> Answer {
    if printed.exit != 0 {
        return printed.no_answer();
    }
    let text = printed.text.to_ascii_lowercase();
    if text.contains("screenlock delay is immediate") {
        return Answer::of(true, Detail::Immediately);
    }
    if text.contains("screenlock is off") {
        return Answer::of(false, Detail::Never);
    }
    let delay = text.split("screenlock delay is ").skip(1).map(leading_digits).find(|(digits, rest)| !digits.is_empty() && rest.starts_with(" seconds"));
    let Some(seconds) = delay.and_then(|(digits, _)| digits.parse().ok()) else { return UNREADABLE };
    Answer::of(seconds <= limit, Detail::Seconds).numbers(&[seconds])
}

fn count(items: impl Iterator) -> i64 {
    i64::try_from(items.count()).unwrap_or(i64::MAX)
}

fn password_hints(printed: &Printed) -> Answer {
    if printed.exit != 0 {
        return printed.no_answer();
    }
    let hints = count(lines(printed.text).filter(|line| line.split_whitespace().nth(1).is_some()));
    Answer::of(hints == 0, Detail::Hints).numbers(&[hints])
}

fn root_disabled(printed: &Printed) -> Answer {
    if printed.text.contains("No such key") {
        return Answer::of(true, Detail::Disabled);
    }
    if printed.exit == 0 && printed.text.contains("AuthenticationAuthority:") { Answer::of(false, Detail::Enabled) } else { printed.no_answer() }
}

fn file_integrity(printed: &Printed) -> Answer {
    if printed.text.contains("data was not found") {
        return Answer::of(true, Detail::On);
    }
    if printed.exit != 0 {
        return printed.no_answer();
    }
    let is_off = ["amfi_get_out_of_my_way=1", "amfi_get_out_of_my_way=0x1"].iter().any(|argument| printed.text.contains(argument));
    Answer::of(!is_off, if is_off { Detail::BootArgument } else { Detail::On })
}

fn system_volume(printed: &Printed) -> Answer {
    let root = lines(printed.text).find(|line| line.contains(" on / (")).filter(|_| printed.exit == 0);
    let Some(root) = root else { return printed.no_answer() };
    let is_sealed = root.contains("sealed");
    Answer::of(is_sealed, if is_sealed { Detail::Sealed } else { Detail::NotSealed })
}

fn time_server(text: &str) -> Answer {
    let server = lines(text).map(trimmed).find_map(|line| line.strip_prefix("server ")).and_then(|rest| rest.split(' ').find(|word| !word.is_empty()));
    match server {
        Some(server) => Answer { texts: vec![server.to_owned()], ..Answer::of(true, Detail::TimeServer) },
        None => Answer::of(false, Detail::NoTimeServer),
    }
}

fn install_log(text: &str, days: i64) -> Answer {
    let lines: Vec<&str> = lines(text).filter(|line| line.contains("install.log") && !line.starts_with('#')).collect();
    if lines.is_empty() {
        return UNREADABLE;
    }
    let text = lines.join(" ");
    let kept: Option<i64> = text.split("ttl=").skip(1).map(|rest| leading_digits(rest).0).find(|digits| !digits.is_empty()).and_then(|digits| digits.parse().ok());
    let is_capped = text.contains("all_max=");
    let numbers: Vec<i64> = std::iter::once(i64::from(is_capped)).chain(kept).collect();
    Answer::of(kept.is_some_and(|kept| kept >= days) && !is_capped, Detail::Retention).numbers(&numbers)
}

fn text(number: u8, printed: &Printed, argument: &str, limit: i64) -> Option<Answer> {
    Some(match number {
        0 => job(printed),
        1 => power_setting_off(printed, argument),
        2 => sleep_on_battery(printed),
        3 => screen_lock_delay(printed, limit),
        4 => password_hints(printed),
        5 => root_disabled(printed),
        6 => file_integrity(printed),
        7 => system_volume(printed),
        8 => time_server(printed.text),
        9 => install_log(printed.text, limit),
        _ => return None,
    })
}


enum Value<'a> {
    Flag(bool),
    Whole(i64),
    Words(&'a str),
    Other,
}

impl<'a> Value<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(match r.u8()? {
            0 => Value::Flag(r.bool()?),
            1 => Value::Whole(r.i64()?),
            2 => Value::Words(words(r)?),
            3 => Value::Other,
            _ => return None,
        })
    }
}

enum Test<'a> {
    Equals(Value<'a>),
    AtMost(i64),
    AtLeast(i64),
    NonEmpty,
    Absent,
}

impl<'a> Test<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        Some(match r.u8()? {
            0 => Test::Equals(Value::read(r)?),
            1 => Test::AtMost(r.i64()?),
            2 => Test::AtLeast(r.i64()?),
            3 => Test::NonEmpty,
            4 => Test::Absent,
            _ => return None,
        })
    }
}

fn preference(value: Option<&Value>, test: &Test, missing: State) -> State {
    let Some(value) = value else { return if matches!(test, Test::Absent) { Pass } else { missing } };
    let passes = match (test, value) {
        (Test::Absent, _) => false,
        (Test::Equals(Value::Flag(wanted)), Value::Flag(found)) => wanted == found,
        (Test::Equals(Value::Flag(wanted)), Value::Whole(found)) => *wanted == (*found != 0),
        (Test::Equals(Value::Whole(wanted)), Value::Whole(found)) => wanted == found,
        (Test::Equals(Value::Whole(wanted)), Value::Flag(found)) => *wanted == i64::from(*found),
        (Test::Equals(Value::Words(wanted)), Value::Words(found)) => wanted == found,
        (Test::AtMost(limit), Value::Whole(found)) => found <= limit,
        (Test::AtLeast(limit), Value::Whole(found)) => found >= limit,
        (Test::NonEmpty, Value::Words(found)) => !found.chars().all(|c| c.is_whitespace() || is_space(c)),
        _ => return NotReadable,
    };
    if passes { Pass } else { Fail }
}


struct Rights {
    owner: i64,
    group: i64,
    bits: u32,
    has_list: bool,
}

impl Rights {
    fn read(r: &mut Reader) -> Option<Self> {
        Some(Self { owner: r.i64()?, group: r.i64()?, bits: r.u32()?, has_list: r.bool()? })
    }

    fn is_kept(&self, open: u32) -> bool {
        self.owner == 0 && self.group == 0 && self.bits & open == 0 && !self.has_list
    }
}

const OPEN_FILE: u32 = 0o337;
const OPEN_FOLDER: u32 = 0o077;

fn open_of(files: &[Rights], is_open: impl Fn(&Rights) -> bool) -> Answer {
    let open = count(files.iter().filter(|file| is_open(file)));
    Answer::of(open == 0, Detail::Open).numbers(&[open, count(files.iter())])
}

fn audit(settings: Option<&Rights>, folder: Option<&Rights>, records: Option<&[Rights]>) -> Answer {
    let Some(settings) = settings else { return Answer::of(false, Detail::NoSettings) };
    let Some(folder) = folder else { return Answer::of(false, Detail::NoFolder) };
    if !settings.is_kept(OPEN_FILE) {
        return Answer::of(false, Detail::SettingsOpen);
    }
    if !folder.is_kept(OPEN_FOLDER) {
        return Answer::of(false, Detail::FolderOpen);
    }
    records.map_or(Answer::new(NeedsAdmin, Detail::SettingsProtected), |records| open_of(records, |record| !record.is_kept(OPEN_FILE)))
}


fn password_policy(number: u8, value: Option<i64>) -> Option<Answer> {
    let passes: fn(i64) -> bool = match number {
        0 => |attempts| attempts <= 5,
        1 => |letters| letters >= 15,
        2 => |days| days <= 365,
        3 => |passwords| passwords >= 24,
        _ => return None,
    };
    let numbers: Vec<i64> = value.into_iter().collect();
    Some(Answer::of(value.is_some_and(passes), Detail::Policy).numbers(&numbers))
}

fn minimum_length(contents: &[&str]) -> Option<i64> {
    const START: &str = "policyAttributePassword matches '.{";
    let length = |content: &&str| {
        let found = content.split(START).skip(1).map(leading_digits).find(|(digits, rest)| !digits.is_empty() && rest.starts_with(','));
        found.and_then(|(digits, _)| digits.parse().ok())
    };
    contents.iter().filter_map(length).max()
}

fn whole_disk(store: &str) -> Option<&str> {
    let (digits, _) = leading_digits(store.strip_prefix("disk")?);
    if digits.is_empty() { None } else { store.get(..digits.len().checked_add(4)?) }
}

fn volumes(r: &mut Reader) -> Option<Answer> {
    let disks = r.list(words)?;
    let containers = r.list(|r| Some((r.optional(words)?, r.list(|r| Some((r.list(words)?, r.bool()?)))?)))?;
    let plain = i64::from(r.u32()?);
    let on_disks = containers.iter().filter(|(store, _)| store.and_then(whole_disk).is_some_and(|disk| disks.contains(&disk)));
    let of_user: Vec<bool> = on_disks
        .flat_map(|(_, volumes)| volumes)
        .filter(|(roles, _)| roles.is_empty() || roles.contains(&"Data") || roles.contains(&"System"))
        .map(|(_, is_encrypted)| *is_encrypted)
        .collect();
    let open = count(of_user.iter().filter(|is_encrypted| !**is_encrypted)).saturating_add(plain);
    Some(Answer::of(open == 0, Detail::Open).numbers(&[open, count(of_user.iter()).saturating_add(plain)]))
}


fn combined(states: &[State], order: &[State; 6]) -> Answer {
    let Some(state) = order.iter().find(|state| states.contains(state)) else { return UNREADABLE };
    let places: Vec<i64> = (0..).zip(states).filter(|(_, found)| *found == state).map(|(place, _)| place).collect();
    Answer::new(*state, Detail::Nothing).numbers(&places)
}

fn score(states: &[State]) -> Answer {
    let of = |state: State| count(states.iter().filter(|found| **found == state));
    let (passed, checked) = (of(Pass), of(Pass).saturating_add(of(Fail)));
    let numbers: Vec<i64> = STATES.into_iter().map(of).chain(passed.saturating_mul(100).checked_div(checked)).collect();
    Answer::new(Manual, Detail::Nothing).numbers(&numbers)
}

fn words<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    std::str::from_utf8(r.bytes()?).ok()
}

fn state(r: &mut Reader) -> Option<State> {
    STATES.get(usize::from(r.u8()?)).copied()
}

fn printed<'a>(r: &mut Reader<'a>) -> Option<Printed<'a>> {
    Some(Printed { exit: i32::from_le_bytes(r.u32()?.to_le_bytes()), text: words(r)? })
}

pub fn read(r: &mut Reader) -> Option<Vec<u8>> {
    let answer = match r.u8()? {
        0 => {
            let (contains, lacks) = (r.list(words)?, r.list(words)?);
            let exits = r.list(|r| Some(i32::from_le_bytes(r.u32()?.to_le_bytes())))?;
            command(&printed(r)?, &contains, &lacks, &exits)
        }
        1 => {
            let (number, argument, limit) = (r.u8()?, words(r)?, r.i64()?);
            text(number, &printed(r)?, argument, limit)?
        }
        2 => {
            let (value, test) = (r.optional(Value::read)?, Test::read(r)?);
            Answer::new(preference(value.as_ref(), &test, state(r)?), Detail::Nothing)
        }
        3 => open_of(&r.list(Rights::read)?, |home| !matches!(home.bits & 0o777, 0o700 | 0o711)),
        4 => open_of(&r.list(Rights::read)?, |program| program.bits & 0o002 != 0),
        5 => {
            let (settings, folder, records) = (r.optional(Rights::read)?, r.optional(Rights::read)?, r.optional(|r| r.list(Rights::read))?);
            audit(settings.as_ref(), folder.as_ref(), records.as_deref())
        }
        6 => password_policy(r.u8()?, r.optional(Reader::i64)?)?,
        7 => password_policy(1, minimum_length(&r.list(words)?))?,
        8 => volumes(r)?,
        9 => {
            let order = if r.bool()? { &ANY_OF } else { &ALL_OF };
            combined(&r.list(state)?, order)
        }
        10 => score(&r.list(state)?),
        _ => return None,
    };
    Some(answer.write())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(number: u8, text_of_tool: &str, exit: i32, argument: &str, limit: i64) -> Answer {
        text(number, &Printed { text: text_of_tool, exit }, argument, limit).unwrap()
    }

    fn says(answer: &Answer) -> (State, Detail) {
        (answer.state, answer.detail)
    }

    #[test]
    fn a_command_passes_on_its_words_whatever_their_case() {
        let ask = |text: &str, exit| command(&Printed { text, exit }, &["is on", "ready"], &["error"], &[0, 1]);
        let passed = ask("\n12:00 tool[1:2] FileVault is ON \r\n  Ready\nthird\n", 1);
        assert_eq!((says(&passed), passed.texts), ((Pass, Detail::Printed), vec!["FileVault is ON".to_owned(), "Ready".to_owned()]));
        assert_eq!(says(&ask("is on", 0)), (Fail, Detail::Printed));
        assert_eq!(says(&ask("is on, ready, Error", 0)), (Fail, Detail::Printed));
        assert_eq!(says(&ask(" \n", 0)), (Fail, Detail::Nothing));
        assert_eq!(says(&ask("is on, ready", 2)), (NotReadable, Detail::NoAnswer));
        assert_eq!(says(&ask("is on, ready", TIMED_OUT)), (NotReadable, Detail::TimedOut));
    }

    #[test]
    fn power_settings_go_by_their_source() {
        let text = "Battery Power:\n Sleep On\n womp 0\n displaysleep 10\n sleep 15\nAC Power:\r\n womp 1\r\n sleep 0\n";
        let on = answer(1, text, 0, "womp", 0);
        assert_eq!((says(&on), on.texts), ((Fail, Detail::OnFor), vec!["AC Power".to_owned()]));
        assert_eq!(says(&answer(1, text, 0, "powernap", 0)), (Pass, Detail::Off));
        assert_eq!(answer(1, text, 1, "womp", 0), UNREADABLE);
        assert_eq!(answer(2, text, 1, "", 0), UNREADABLE);
        let sleeps = |display: i64, sleep: i64| answer(2, &format!("Battery Power:\n displaysleep {display}\n sleep {sleep}"), 0, "", 0);
        assert_eq!(sleeps(10, 15), Answer::of(true, Detail::Sleep).numbers(&[10, 15]));
        for (display, sleep) in [(10, 16), (11, 15), (0, 15), (5, 0), (6, 5), (-1, 5)] {
            assert_eq!(sleeps(display, sleep).state, Fail, "{display} {sleep}");
        }
        assert_eq!(sleeps(5, 5).state, Pass);
        assert_eq!(says(&answer(2, "AC Power:\n sleep 1", 0, "", 0)), (NotApplicable, Detail::NoBattery));
        assert_eq!(answer(2, "Battery Power:\n sleep 1", 0, "", 0), UNREADABLE);
    }

    #[test]
    fn a_screen_lock_has_a_delay() {
        let ask = |text: &str| says(&answer(3, text, 0, "", 5));
        assert_eq!(ask("x screenLock delay is immediate"), (Pass, Detail::Immediately));
        assert_eq!(ask("screenLock is off"), (Fail, Detail::Never));
        assert_eq!((ask("screenLock delay is 5 seconds"), ask("screenLock delay is 6 seconds")), ((Pass, Detail::Seconds), (Fail, Detail::Seconds)));
        for text in ["", "screenLock delay is  seconds", "screenLock delay is 5 minutes", "screenLock delay is 99999999999999999999 seconds"] {
            assert_eq!(ask(text), (NotReadable, Detail::Nothing), "{text}");
        }
        assert_eq!(says(&answer(3, "screenLock is off", 1, "", 5)), (NotReadable, Detail::NoAnswer));
    }

    #[test]
    fn what_the_other_tools_say() {
        for (number, text, exit, expected) in [
            (0, "", 0, (Pass, Detail::Running)), (0, "", 113, (Fail, Detail::NotLoaded)), (0, "", 1, (NotReadable, Detail::NoAnswer)),
            (4, "a\nb  \n", 0, (Pass, Detail::Hints)), (4, "a\nb  dog\n", 0, (Fail, Detail::Hints)), (4, "", 1, (NotReadable, Detail::NoAnswer)),
            (5, "No such key: AuthenticationAuthority:", 1, (Pass, Detail::Disabled)), (5, "AuthenticationAuthority: x", 0, (Fail, Detail::Enabled)),
            (5, "AuthenticationAuthority: x", 1, (NotReadable, Detail::NoAnswer)), (5, "", 0, (NotReadable, Detail::NoAnswer)),
            (6, "'boot-args' data was not found", 1, (Pass, Detail::On)), (6, "boot-args -v", 0, (Pass, Detail::On)), (6, "", 1, (NotReadable, Detail::NoAnswer)),
            (6, "boot-args amfi_get_out_of_my_way=1", 0, (Fail, Detail::BootArgument)), (6, "amfi_get_out_of_my_way=0x1", 0, (Fail, Detail::BootArgument)),
            (7, "/dev/a on /b (apfs)\n/dev/c on / (apfs, sealed, local)", 0, (Pass, Detail::Sealed)), (7, "/dev/a on /b (sealed)\n/dev/c on / (apfs)", 0, (Fail, Detail::NotSealed)),
            (7, "/dev/c on / (sealed)", 1, (NotReadable, Detail::NoAnswer)), (7, "", 0, (NotReadable, Detail::NoAnswer)),
            (8, "", 0, (Fail, Detail::NoTimeServer)), (8, "server  \nservers a", 0, (Fail, Detail::NoTimeServer)), (8, "# x\n server  time.example iburst\nserver b", 0, (Pass, Detail::TimeServer)),
        ] {
            assert_eq!(says(&answer(number, text, exit, "", 0)), expected, "{number} {text}");
        }
        assert_eq!(answer(8, " server  time.example iburst\nserver b", 0, "", 0).texts, ["time.example"]);
        assert_eq!(answer(4, "a b\nc d\ne", 0, "", 0).numbers, [2]);
        assert_eq!(text(10, &Printed { text: "", exit: 0 }, "", 0), None);
    }

    #[test]
    fn the_log_of_installations_is_kept() {
        for (line, state, numbers) in [
            ("* file install.log ttl=365", Pass, &[0, 365][..]), ("* file install.log ttl=364", Fail, &[0, 364]), ("* file install.log ttl=400 all_max=5M", Fail, &[1, 400]),
            ("* file install.log", Fail, &[0]), ("* file install.log ttl=x all_max=1", Fail, &[1]), ("* file install.log ttl=x ttl=400", Pass, &[0, 400]),
            ("* file install.log\n> install.log ttl=365", Pass, &[0, 365]), ("* file install.log ttl=99999999999999999999", Fail, &[0]),
            ("install.log ttl=36\n5 install.log", Fail, &[0, 36]), ("400 install.log", Fail, &[0]),
        ] {
            assert_eq!(answer(9, line, 0, "", 365), Answer::new(state, Detail::Retention).numbers(numbers), "{line}");
        }
        assert_eq!(answer(9, "# install.log ttl=400\nother.log ttl=400", 0, "", 365), UNREADABLE);
    }

    #[test]
    fn a_preference_is_held_against_its_test() {
        use Test::{Absent, AtLeast, AtMost, Equals, NonEmpty};
        use Value::{Flag, Other, Whole, Words};
        for (value, test, expected) in [
            (Flag(true), Equals(Flag(true)), Pass), (Flag(false), Equals(Flag(true)), Fail), (Whole(2), Equals(Flag(true)), Pass), (Whole(0), Equals(Flag(true)), Fail),
            (Words("1"), Equals(Flag(true)), NotReadable), (Whole(2), Equals(Whole(2)), Pass), (Whole(1), Equals(Whole(2)), Fail), (Flag(true), Equals(Whole(1)), Pass),
            (Flag(true), Equals(Whole(0)), Fail), (Words("a"), Equals(Words("a")), Pass), (Words("a"), Equals(Words("A")), Fail), (Whole(1), Equals(Words("1")), NotReadable),
            (Whole(5), AtMost(5), Pass), (Whole(6), AtMost(5), Fail), (Whole(5), AtLeast(5), Pass), (Whole(4), AtLeast(5), Fail), (Flag(true), AtMost(5), NotReadable), (Flag(true), AtLeast(0), NotReadable),
            (Words(" \n"), NonEmpty, Fail), (Words(" a"), NonEmpty, Pass), (Whole(1), NonEmpty, NotReadable), (Other, Absent, Fail), (Other, Equals(Flag(true)), NotReadable),
        ] {
            assert_eq!(preference(Some(&value), &test, Manual), expected);
        }
        assert_eq!((preference(None, &Absent, Fail), preference(None, &NonEmpty, Fail)), (Pass, Fail));
    }

    #[test]
    fn files_are_root_s_alone() {
        let kept = |bits| Rights { owner: 0, group: 0, bits, has_list: false };
        let says = |settings: Option<&Rights>, folder: Option<&Rights>, records: Option<&[Rights]>| says(&audit(settings, folder, records));
        assert_eq!(says(None, Some(&kept(0o700)), None), (Fail, Detail::NoSettings));
        assert_eq!(says(Some(&kept(0o400)), None, None), (Fail, Detail::NoFolder));
        assert_eq!(says(Some(&kept(0o440)), Some(&kept(0o700)), None), (NeedsAdmin, Detail::SettingsProtected));
        assert_eq!(says(Some(&kept(0o400)), Some(&kept(0o700)), Some(&[])), (Pass, Detail::Open));
        assert_eq!(says(Some(&kept(0o400)), Some(&kept(0o700)), Some(&[kept(0o440), kept(0o444)])), (Fail, Detail::Open));
        assert_eq!(says(Some(&kept(0o400)), Some(&kept(0o700)), Some(&[kept(0o600)])), (Fail, Detail::Open));
        for bits in [0o600, 0o500, 0o420, 0o410, 0o404, 0o402, 0o401] {
            assert_eq!(says(Some(&kept(bits)), Some(&kept(0o755)), None), (Fail, Detail::SettingsOpen), "{bits:o}");
        }
        for bits in [0o740, 0o710, 0o720, 0o704, 0o702, 0o701] {
            assert_eq!(says(Some(&kept(0o400)), Some(&kept(bits)), None), (Fail, Detail::FolderOpen), "{bits:o}");
        }
        for file in [Rights { owner: 1, ..kept(0o400) }, Rights { group: 1, ..kept(0o400) }, Rights { has_list: true, ..kept(0o400) }] {
            assert_eq!(says(Some(&file), Some(&kept(0o700)), None), (Fail, Detail::SettingsOpen));
        }
    }

    fn asked(question: u8, write: impl FnOnce(&mut Writer)) -> (u8, Vec<i64>) {
        let mut w = Writer::default();
        w.u8(question);
        write(&mut w);
        let bytes = read(&mut Reader::new(&w.bytes)).unwrap();
        let mut r = Reader::new(&bytes);
        let (state, _) = (r.u8().unwrap(), r.u8());
        (state, r.list(Reader::i64).unwrap())
    }

    #[test]
    fn homes_and_programs_are_not_open() {
        let rights = |bits: &[u32]| {
            let bits = bits.to_vec();
            move |w: &mut Writer| w.list(&bits, |w, bits| { w.whole(501); w.whole(20); w.raw(&bits.to_le_bytes()); w.flag(true); })
        };
        assert_eq!(asked(3, rights(&[0o700, 0o711, 0o1700, 0o755, 0o750])), (Fail as u8, vec![2, 5]));
        assert_eq!(asked(3, rights(&[0o711])), (Pass as u8, vec![0, 1]));
        assert_eq!(asked(3, rights(&[])), (Pass as u8, vec![0, 0]));
        assert_eq!(asked(4, rights(&[0o775, 0o777, 0o755])), (Fail as u8, vec![1, 3]));
    }

    #[test]
    fn a_policy_has_a_limit() {
        for (number, passes, fails) in [(0, 5, 6), (1, 15, 14), (2, 365, 366), (3, 24, 23)] {
            let state = |value| password_policy(number, value).unwrap().state;
            assert_eq!((state(Some(passes)), state(Some(fails)), state(None)), (Pass, Fail, Fail), "{number}");
        }
        assert_eq!(password_policy(4, Some(1)), None);
        let length = |content: &str| format!("policyAttributePassword matches '.{{{content}}}+'");
        assert_eq!(minimum_length(&[&length("4,"), &length("15,"), "x", &length("20"), &length(",9")]), Some(15));
        assert_eq!(minimum_length(&[&(length("x,") + &length("7,"))]), Some(7));
        assert_eq!(minimum_length(&[]), None);
    }

    #[test]
    fn volumes_of_the_user_on_these_disks_count() {
        let ask = |plain: usize| asked(8, |w| {
            w.texts(&["disk0", "disk12"]);
            let containers: [(Option<&str>, &[(&[&str], bool)]); 5] = [
                (Some("disk0s2"), &[(&["System"], true), (&["Data"], false), (&["Preboot"], false), (&[], true)]), (Some("disk1s1"), &[(&[], false)]),
                (Some("disk12s1"), &[(&["VM", "Data"], false)]), (None, &[(&[], false)]), (Some("diskXs1"), &[(&[], false)]),
            ];
            w.list(&containers, |w, (store, volumes)| {
                w.optional_text(*store);
                w.list(volumes, |w, (roles, is_encrypted)| { w.texts(roles); w.flag(*is_encrypted); });
            });
            w.count(plain);
        });
        assert_eq!((ask(0), ask(3)), ((Fail as u8, vec![2, 4]), (Fail as u8, vec![5, 7])));
    }

    #[test]
    fn parts_come_together_by_the_first_state_that_counts() {
        let states = [Manual, NotApplicable, Pass, NotReadable, NeedsAdmin, Fail];
        for (at, state) in states.iter().enumerate() {
            assert_eq!(combined(&states[..=at], &ALL_OF).state, *state);
        }
        assert_eq!(combined(&[Fail, Pass, NeedsAdmin, Pass], &ANY_OF), Answer::new(Pass, Detail::Nothing).numbers(&[1, 3]));
        assert_eq!(combined(&[NotReadable, NeedsAdmin, Fail], &ANY_OF).state, Fail);
        assert_eq!(combined(&[], &ALL_OF), UNREADABLE);
        assert_eq!((asked(9, |w| w.raw(&[1, 2, 0, 0, 0, 1, 0])), asked(9, |w| w.raw(&[0, 2, 0, 0, 0, 1, 0]))), ((0, vec![1]), (1, vec![0])));
    }

    #[test]
    fn a_score_is_rounded_down_and_counts_only_what_was_read() {
        assert_eq!(score(&[Pass, Pass, Fail, NeedsAdmin, NotReadable, NotApplicable, Manual]).numbers, [2, 1, 1, 1, 1, 1, 66]);
        assert_eq!(score(&[NeedsAdmin, Manual]).numbers, [0, 0, 1, 0, 0, 1]);
        assert_eq!(score(&[Pass]).numbers.last(), Some(&100));
    }

    #[test]
    fn a_broken_question_gives_nothing() {
        for question in 0..=11 {
            for end in 0..40 {
                for fill in [0, 1, 2, 255] {
                    let _ = read(&mut Reader::new(&[vec![question], vec![fill; end]].concat()));
                }
            }
        }
        assert_eq!(read(&mut Reader::new(&[11])), None);
    }
}
