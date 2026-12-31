
use super::call::{Call, Problem};
use super::{catalog, values};
use crate::address::is_blockable;
use crate::wire::Writer;

pub const MAXIMUM_BLOCK: i64 = 2_592_000;
pub const MAXIMUM_LOG_ENTRIES: i64 = 50_000;
pub const MAXIMUM_CAPTURE: i64 = 3_600;

#[derive(Default, Debug, PartialEq)]
pub struct Request<'a> {
    pub command: &'static str,
    pub target: Option<&'a str>,
    pub seconds: Option<i64>,
    pub count: Option<i64>,
    pub value: Option<&'a str>,
    pub is_stream: bool,
    pub call: Option<Call<'a>>,
}

impl Request<'_> {
    pub fn write(&self, w: &mut Writer) {
        w.text(self.command);
        w.optional_text(self.target);
        w.optional(self.seconds, Writer::whole);
        w.optional(self.count, Writer::whole);
        w.optional_text(self.value);
        w.flag(self.is_stream);
        w.optional(self.call.as_ref(), |w, call| call.write(w));
    }
}

pub fn read<'a>(words: &[&'a str]) -> Result<Request<'a>, String> {
    if let Some(request) = first(words) {
        return request.ok_or_else(catalog::usage);
    }
    match Call::parse(words) {
        Ok(call) => Ok(Request { command: "operation", call: Some(call), ..Request::default() }),
        Err(Problem::UnknownCommand) => Err(catalog::usage()),
        Err(problem) => Err(problem.message()),
    }
}

fn first<'a>(words: &[&'a str]) -> Option<Option<Request<'a>>> {
    let plain = |command| Request { command, ..Request::default() };
    let about = |command, target| Request { command, target: Some(target), ..Request::default() };
    let whole = |text: &str, most: i64| text.parse().ok().filter(|number| (1..=most).contains(number));
    Some(Some(match *words {
        ["status"] => plain("status"),
        ["verify-audit"] => plain("verifyAudit"),
        ["rules", "list"] => plain("rulesList"),
        ["rules", "export"] => plain("rulesExport"),
        ["alerts", "list"] => plain("alertsList"),
        ["block", target, "--ttl", time] => {
            let seconds = Some(time).filter(|time| is_blockable(target) && !time.ends_with('w')).and_then(|time| values::seconds(time, MAXIMUM_BLOCK));
            return Some(seconds.map(|_| Request { seconds, ..about("block", target) }));
        }
        ["profile", "list"] => plain("profilesList"),
        ["profile", "use", name] => about("profileUse", name),
        ["group", "list"] => plain("groupsList"),
        ["group", "on", name] => about("groupOn", name),
        ["group", "off", name] => about("groupOff", name),
        ["log"] => plain("log"),
        ["log", "stream"] => Request { is_stream: true, ..plain("log") },
        ["log", "query"] => return None,
        ["log", number] => {
            let count = whole(number, MAXIMUM_LOG_ENTRIES);
            return Some(count.map(|_| Request { count, ..plain("log") }));
        }
        ["backup"] => plain("backup"),
        ["settings"] => plain("settingsList"),
        ["settings", "set", name, value] => Request { value: Some(value), ..about("settingsSet", name) },
        ["capture", "stop"] => plain("captureStop"),
        ["capture", "app", name] => about("captureApplication", name),
        ["capture", "address", address] => about("captureAddress", address),
        ["capture", what @ ("app" | "address"), name, time] => {
            let seconds = whole(time, MAXIMUM_CAPTURE);
            let command = if what == "app" { "captureApplication" } else { "captureAddress" };
            return Some(seconds.map(|_| Request { seconds, ..about(command, name) }));
        }
        ["restore", path] => about("restore", path),
        _ => return None,
    }))
}
