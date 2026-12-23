
pub const TOOLS: [&str; 4] = ["/usr/bin/osascript", "/usr/sbin/spctl", "/usr/sbin/systemsetup", "/usr/bin/dscl"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tool {
    Osascript = 0,
    Spctl = 1,
    Systemsetup = 2,
    Dscl = 3,
}

impl Tool {
    pub fn at(path: &[u8]) -> Option<Self> {
        let index = TOOLS.iter().position(|tool| tool.as_bytes() == path)?;
        [Self::Osascript, Self::Spctl, Self::Systemsetup, Self::Dscl].get(index).copied()
    }

    pub fn from_code(code: u8) -> Option<Self> {
        [Self::Osascript, Self::Spctl, Self::Systemsetup, Self::Dscl].get(usize::from(code)).copied()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Start = 0,
    RemoteLogin = 1,
    Found = 2,
}

impl State {
    pub fn from_code(code: u8) -> Self {
        match code {
            1 => Self::RemoteLogin,
            2 => Self::Found,
            _ => Self::Start,
        }
    }
}

const LONGEST: usize = 64 * 1024;

pub fn step(tool: Tool, state: State, argument: &[u8]) -> State {
    if state == State::Found {
        return state;
    }
    let argument = argument.get(..LONGEST).unwrap_or(argument);
    let found = match tool {
        Tool::Osascript => hides_answer(argument),
        Tool::Spctl => is_option(argument, &[b"global-disable", b"master-disable"]),
        Tool::Dscl => is_option(argument, &[b"authonly"]) || argument.eq_ignore_ascii_case(b"authonly"),
        Tool::Systemsetup => {
            if is_option(argument, &[b"setremotelogin"]) {
                return State::RemoteLogin;
            }
            if state == State::RemoteLogin && is_option(argument, &[b"f"]) {
                return state;
            }
            state == State::RemoteLogin && argument.eq_ignore_ascii_case(b"on")
        }
    };
    if found {
        State::Found
    } else {
        State::Start
    }
}

fn is_option(argument: &[u8], names: &[&[u8]]) -> bool {
    let Some(name) = argument.strip_prefix(b"-") else { return false };
    let name = name.strip_prefix(b"-").unwrap_or(name);
    names.iter().any(|known| name.eq_ignore_ascii_case(known))
}

fn hides_answer(script: &[u8]) -> bool {
    const WORDS: &[u8] = b"hiddenanswer";
    (0..script.len()).any(|start| {
        let Some(rest) = script.get(start..).and_then(|text| after(text, WORDS)) else { return false };
        let value = rest.iter().position(|byte| !byte.is_ascii_whitespace() && *byte != b':').and_then(|at| rest.get(at..)).unwrap_or_default();
        !ends_with(script.get(..start).unwrap_or_default(), b"without") && after(value, b"false").is_none()
    })
}

fn after<'a>(text: &'a [u8], words: &[u8]) -> Option<&'a [u8]> {
    let mut wanted = words.iter();
    let mut next = wanted.next();
    for (index, byte) in text.iter().enumerate() {
        let Some(letter) = next else { return text.get(index..) };
        if byte.eq_ignore_ascii_case(letter) {
            next = wanted.next();
        } else if index == 0 || !byte.is_ascii_whitespace() {
            return None;
        }
    }
    next.is_none().then_some(&[])
}

fn ends_with(text: &[u8], word: &[u8]) -> bool {
    let end = text.iter().rposition(|byte| !byte.is_ascii_whitespace()).and_then(|last| last.checked_add(1)).unwrap_or(0);
    let Some(start) = end.checked_sub(word.len()) else { return false };
    text.get(start..end).is_some_and(|tail| tail.eq_ignore_ascii_case(word))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tells(path: &str, arguments: &[&str]) -> bool {
        let tool = Tool::at(path.as_bytes()).unwrap();
        arguments.iter().fold(State::Start, |state, argument| step(tool, state, argument.as_bytes())) == State::Found
    }

    #[test]
    fn a_dialog_that_hides_the_answer() {
        let osascript = "/usr/bin/osascript";
        assert!(tells(osascript, &["-e", "display dialog \"Password\" default answer \"\" with hidden answer"]));
        assert!(tells(osascript, &["-e", "set x to 1", "-e", "DISPLAY DIALOG \"a\" default answer \"\" Hidden\n  Answer true"]));
        assert!(tells(osascript, &["-l", "JavaScript", "-e", "app.displayDialog('p', {defaultAnswer: '', hiddenAnswer: true})"]));
        assert!(tells(osascript, &["-e", "display dialog \"a\" without hidden answer\ndisplay dialog \"b\" with hidden answer"]));
        assert!(!tells(osascript, &["-e", "display dialog \"a\" default answer \"\" without hidden answer"]));
        assert!(!tells(osascript, &["-e", "app.displayDialog('p', {hiddenAnswer: false})"]));
        assert!(!tells(osascript, &["-e", "display dialog \"hidden\" default answer \"answer\""]));
        assert!(!tells(osascript, &["/Users/ann/script.scpt"]));
        assert!(!tells(osascript, &[]));
    }

    #[test]
    fn gatekeeper_turned_off() {
        assert!(tells("/usr/sbin/spctl", &["--global-disable"]));
        assert!(tells("/usr/sbin/spctl", &["--master-disable"]));
        assert!(!tells("/usr/sbin/spctl", &["--global-enable"]));
        assert!(!tells("/usr/sbin/spctl", &["--disable", "--label", "Mine"]));
        assert!(!tells("/usr/sbin/spctl", &["--status"]));
    }

    #[test]
    fn remote_login_turned_on() {
        let tool = "/usr/sbin/systemsetup";
        assert!(tells(tool, &["-setremotelogin", "on"]));
        assert!(tells(tool, &["-setRemoteLogin", "-f", "ON"]));
        assert!(!tells(tool, &["-f", "-setremotelogin", "off"]));
        assert!(!tells(tool, &["-setremotelogin", "off", "on"]));
        assert!(!tells(tool, &["-setremoteappleevents", "on"]));
        assert!(!tells(tool, &["-getremotelogin"]));
    }

    #[test]
    fn a_password_tried() {
        assert!(tells("/usr/bin/dscl", &["/Local/Default", "-authonly", "ann", "secret"]));
        assert!(tells("/usr/bin/dscl", &[".", "authonly", "ann", "secret"]));
        assert!(!tells("/usr/bin/dscl", &[".", "-read", "/Users/ann"]));
    }

    #[test]
    fn only_these_tools_and_never_a_panic() {
        assert_eq!(Tool::at(b"/usr/local/bin/osascript"), None);
        assert_eq!(Tool::from_code(4), None);
        for tool in [Tool::Osascript, Tool::Spctl, Tool::Systemsetup, Tool::Dscl] {
            for argument in [&b""[..], b"-", b"--", b"hiddenanswer", b"hidden", &[0xFF; 9], &vec![b'h'; LONGEST + 5]] {
                step(tool, State::Start, argument);
            }
        }
    }
}
