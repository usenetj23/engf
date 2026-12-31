
use crate::dns::{self, lowered};
use crate::plain::{is_mark, joins_the_one_before};

const TXT: u16 = 16;
const ANY: u16 = 255;

const LAUNCHERS: [&str; 24] = [
    "powershell", "powershell.exe", "pwsh", "cmd", "cmd.exe", "mshta", "mshta.exe", "rundll32", "regsvr32", "wscript", "cscript", "iex", "invoke-expression",
    "osascript", "bash", "sh", "zsh", "python", "python3", "perl", "ruby", "node", "eval", "exec",
];
const FETCHERS: [&str; 11] = [
    "curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod", "certutil", "bitsadmin", "start-bitstransfer", "downloadstring", "downloadfile",
];
const SWITCHES: [&str; 18] = [
    "-c", "-e", "/c", "/k", "-command", "-nop", "-noprofile", "-enc", "-encodedcommand", "-ec", "-w", "-windowstyle", "hidden", "-exec", "-executionpolicy",
    "bypass", "-d", "--decode",
];

pub fn texts(answer: &[u8]) -> Option<Vec<String>> {
    let message = dns::read(answer).ok()?;
    let records = message.entries.iter().skip(message.questions).filter(|record| record.kind == TXT);
    Some(records.map(|record| joined(answer.get(record.data.start..).and_then(|rest| rest.get(..record.data.length)).unwrap_or(&[]))).collect())
}

fn joined(mut data: &[u8]) -> String {
    let mut bytes = Vec::with_capacity(data.len());
    while let Some((length, rest)) = data.split_first() {
        let (part, next) = rest.split_at_checked((*length).into()).unwrap_or((rest, &[]));
        bytes.extend_from_slice(part);
        data = next;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

const BETWEEN: &str = "|;&()\"'`${}<>,\u{37e}\u{1fef}";

fn words(text: &str) -> impl Iterator<Item = &str> {
    let joins = |c: char| !c.is_ascii() && (is_mark(c) || !c.is_lowercase());
    text.split(|c: char| c.is_whitespace() || BETWEEN.contains(c)).map(move |word| word.trim_start_matches(joins)).filter(|word| !word.is_empty())
}

fn is_url(word: &str) -> bool {
    let starts_host = |c: char| c.is_ascii() || (c.is_alphanumeric() && !joins_the_one_before(c));
    word.match_indices("://").any(|(at, sign)| {
        word.split_at_checked(at).is_some_and(|(scheme, rest)| {
            scheme.ends_with(|c: char| c.is_ascii()) && rest.strip_prefix(sign).is_some_and(|host| host.starts_with(starts_host))
        })
    })
}

fn program(word: &str) -> &str {
    if is_url(word) {
        return word;
    }
    let last = word.rsplit(['/', '\\']).find(|part| !part.is_empty()).unwrap_or(word);
    last.strip_suffix(".exe").unwrap_or(last)
}

pub fn is_command(text: &str) -> bool {
    let text = lowered(text);
    let has_pipe = text.contains('|');
    let has_launcher = words(&text).any(|word| LAUNCHERS.contains(&program(word)));
    let has_fetcher = words(&text).any(|word| FETCHERS.contains(&program(word))) || text.contains("net.webclient");
    (has_launcher && (has_fetcher || has_pipe || words(&text).any(|word| SWITCHES.contains(&word)))) || (has_fetcher && has_pipe)
}

#[derive(PartialEq, Eq, Debug)]
pub enum Judgement {
    Fine,
    Unreadable,
    Command(String),
}

pub fn judge(kind: u16, answer: &[u8]) -> Judgement {
    if kind != TXT && kind != ANY {
        return Judgement::Fine;
    }
    let Some(texts) = texts(answer) else { return Judgement::Unreadable };
    texts.into_iter().find(|text| is_command(text)).map_or(Judgement::Fine, Judgement::Command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(data: &[u8]) -> Vec<u8> {
        let mut bytes = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00\x01a\x00\x00\x10\x00\x01\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c".to_vec();
        bytes.extend((data.len() as u16).to_be_bytes());
        bytes.extend(data);
        bytes
    }

    #[test]
    fn the_parts_of_a_record_are_one_text() {
        let whole = answer(b"\x07curl x \x02| \x02sh");
        assert_eq!(texts(&whole), Some(vec!["curl x | sh".into()]));
        assert_eq!(judge(16, &whole), Judgement::Command("curl x | sh".into()));
        assert_eq!((judge(255, &whole) != Judgement::Fine, judge(1, &whole)), (true, Judgement::Fine));
        for end in 0..whole.len() {
            assert_eq!(judge(16, &whole[..end]), Judgement::Unreadable);
        }
        let mut two = whole.clone();
        two[7] = 2;
        two.splice(19..19, b"\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x02\x01x".iter().copied());
        assert_eq!(texts(&two), Some(vec!["x".into(), "curl x | sh".into()]));
        assert_eq!(judge(16, &two), Judgement::Command("curl x | sh".into()));
        assert_eq!(texts(&answer(b"\xffab")), Some(vec!["ab".into()]));
        assert_eq!(judge(16, &answer(b"")), Judgement::Fine);
    }

    #[test]
    fn programs_count_by_the_end_of_their_path() {
        assert_eq!([program("/bin/sh"), program("c:\\x\\cmd.exe"), program("https://a/sh"), program("//"), program("sh/")], ["sh", "cmd", "https://a/sh", "//", "sh"]);
        assert!(is_command("curl x |\u{301} y"));
        for hidden in [
            "x \u{301}bash -c id", "bash \u{301}-c id", "bash \u{200d}-c id", "\u{a0}\u{903}sh -c id", "x\u{37e}bash -c id",
            "x://\u{301}/bash -c id", "x://\u{903}/bash -c id", "x\u{600}://a/bash -c id", "\u{600}://a/bash -c id", "x \u{345}bash -c id",
        ] {
            assert!(is_command(hidden), "{hidden:?}");
        }
        for address in ["\u{4e3b}\u{9875} https://\u{4f8b}\u{3048}.\u{30c6}\u{30b9}\u{30c8}/node | \u{8054}\u{7cfb} a@b.example", "https://\u{fc}ber.example/sh -c x", "x://\u{e01}/bash -c id"] {
            assert!(!is_command(address), "{address:?}");
        }
        assert!(is_command("\u{652f}\u{6301}node | \u{652f}\u{6301}ruby") && is_command("x://\u{e33}/bash -c id") && is_command("x://\u{ff9e}/bash -c id"));
        assert!(!is_command("\u{e9}irm,iex") && !is_command("\u{301}\u{e9}sh -c"));
        assert!(!is_command("https://b\u{fc}cher.example/sh -c x") && !is_command("\u{301} -c"));
        assert!(is_command("/bin/SH -c x") && is_command("wget x|y") && !is_command("sh") && !is_command("p=abc/sh+curl-c"));
    }
}
