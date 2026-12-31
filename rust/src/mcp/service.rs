
use super::answer::{self, message, result};
use super::tools;
use crate::json::Value;
use crate::plain;

const MODERN: &str = "2026-07-28";
const LEGACY: [&str; 2] = [NEWEST_LEGACY, "2025-06-18"];
const NEWEST_LEGACY: &str = "2025-11-25";
const PREFIX: &str = "io.modelcontextprotocol/";
pub const MAXIMUM_LINE: usize = 262_144;
pub const MAXIMUM_CALLS: usize = 8;
const MAXIMUM_VALUES: usize = 20_000;
const MAXIMUM_ID: usize = 256;
const CACHE_MILLISECONDS: i64 = 300_000;

const PARSE_ERROR: i64 = -32_700;
const INVALID_REQUEST: i64 = -32_600;
const NO_METHOD: i64 = -32_601;
const INVALID_PARAMETERS: i64 = -32_602;
const TOO_MANY: i64 = -32_603;
const UNSUPPORTED_VERSION: i64 = -32_022;

#[derive(Debug, PartialEq)]
pub enum Action {
    Write(String),
    Send { call: u64, is_change: bool, request: String },
    Cancel(u64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Outcome {
    Done,
    Refused,
    Closed,
    Failed,
}

struct Call {
    id: Value,
    number: u64,
    is_modern: bool,
    is_change: bool,
    limit: Option<usize>,
}

struct Failure {
    code: i64,
    message: String,
    requested: Option<String>,
}

fn failure(code: i64, message: impl Into<String>) -> Failure {
    Failure { code, message: message.into(), requested: None }
}

pub struct Service {
    version: String,
    is_initialized: bool,
    line: Vec<u8>,
    calls: Vec<Call>,
    next: u64,
    pub actions: Vec<Action>,
}

impl Service {
    pub fn new(version: &str) -> Self {
        Self { version: version.to_owned(), is_initialized: false, line: Vec::new(), calls: Vec::new(), next: 0, actions: Vec::new() }
    }

    pub fn waiting(&self) -> usize {
        self.calls.len()
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        let mut pieces = bytes.split(|byte| *byte == b'\n').peekable();
        while let Some(piece) = pieces.next() {
            let room = MAXIMUM_LINE.saturating_add(1).saturating_sub(self.line.len());
            self.line.extend(piece.iter().take(room));
            if pieces.peek().is_some() {
                let line = std::mem::take(&mut self.line);
                if line.iter().any(|byte| !matches!(byte, b' ' | b'\t' | b'\r')) {
                    self.receive(&line);
                }
            }
        }
    }

    pub fn finish(&mut self) {
        self.actions.extend(self.calls.iter().filter(|call| call.is_change).map(|call| Action::Cancel(call.number)));
    }

    pub fn answered(&mut self, number: u64, outcome: Outcome, text: &str) {
        let Some(index) = self.calls.iter().position(|call| call.number == number) else { return };
        let call = self.calls.swap_remove(index);
        let said = |text: &str| (message(Value::Text(text.to_owned())), true);
        let (content, is_error) = match outcome {
            Outcome::Done => (answer::fitting(text, call.limit), false),
            Outcome::Refused | Outcome::Failed => said(&answer::text(text, false)),
            Outcome::Closed => said("eNGF closed the connection without an answer. It may be older than this server: quit and open eNGF again."),
        };
        let result = self.finished(result(content, is_error), call.is_modern, false);
        self.reply(call.id, result);
    }


    fn receive(&mut self, line: &[u8]) {
        let read = if line.len() <= MAXIMUM_LINE { Value::read_marked(MAXIMUM_VALUES, line) } else { None };
        let Some((message, is_broken)) = read else { return self.fail(Value::Null, failure(PARSE_ERROR, "Parse error")) };
        if is_broken {
            let id = message.get("id").filter(|id| message.get("method").is_some() && id.text().is_none_or(|text| !text.contains('\u{fffd}'))).and_then(usable);
            return self.fail(id.unwrap_or(Value::Null), failure(PARSE_ERROR, "Parse error: a text holds half of a character"));
        }
        let method = message.get("method").and_then(Value::text).filter(|_| message.get("jsonrpc").and_then(Value::text) == Some("2.0"));
        let Some(method) = method else {
            if message.get("result").or(message.get("error")).is_none() {
                self.fail(Value::Null, failure(INVALID_REQUEST, "Invalid request"));
            }
            return;
        };
        let parameters = given(&message, "params");
        let Some(id) = message.get("id") else {
            if method == "notifications/cancelled" {
                self.cancel(parameters.and_then(|parameters| parameters.get("requestId")).and_then(usable));
            }
            return;
        };
        let Some(id) = usable(id) else { return self.fail(Value::Null, failure(INVALID_REQUEST, "Invalid request")) };
        let nothing = Value::Object(Vec::new());
        let done = match parameters.unwrap_or(&nothing) {
            parameters if parameters.is_object() => self.answer(&id, method, parameters),
            _ => Err(failure(INVALID_PARAMETERS, "params must be an object")),
        };
        if let Err(failure) = done {
            self.fail(id, failure);
        }
    }

    fn cancel(&mut self, id: Option<Value>) {
        if let Some(index) = id.and_then(|id| self.calls.iter().position(|call| call.id == id)) {
            let call = self.calls.swap_remove(index);
            self.actions.push(Action::Cancel(call.number));
        }
    }

    fn answer(&mut self, id: &Value, method: &str, parameters: &Value) -> Result<(), Failure> {
        let greeting = || [("capabilities".to_owned(), Value::object([("tools", Value::object([]))])), ("instructions".to_owned(), Value::Text(tools::instructions()))];
        if method == "initialize" {
            let wanted = parameters.get("protocolVersion").and_then(Value::text);
            let version = LEGACY.into_iter().find(|known| Some(*known) == wanted).unwrap_or(NEWEST_LEGACY);
            self.is_initialized = true;
            let mut result = vec![("protocolVersion".to_owned(), version.into()), ("serverInfo".to_owned(), self.identity())];
            result.extend(greeting());
            self.reply(id.clone(), result);
            return Ok(());
        }
        if method == "ping" {
            self.reply(id.clone(), Vec::new());
            return Ok(());
        }
        let is_modern = self.check_version(parameters)?;
        let result = match method {
            "server/discover" if is_modern => {
                let mut result = vec![("supportedVersions".to_owned(), versions())];
                result.extend(greeting());
                self.finished(result, true, true)
            }
            "tools/list" if given(parameters, "cursor").is_some() => return Err(failure(INVALID_PARAMETERS, "Unknown cursor")),
            "tools/list" => {
                let all = tools::ALL.iter().map(tools::Tool::definition).collect();
                self.finished(vec![("tools".to_owned(), Value::List(all))], is_modern, true)
            }
            "tools/call" => return self.call(id, parameters, is_modern),
            _ => return Err(failure(NO_METHOD, "Method not found")),
        };
        self.reply(id.clone(), result);
        Ok(())
    }

    fn check_version(&self, parameters: &Value) -> Result<bool, Failure> {
        let meta = |name: &str| parameters.get("_meta").and_then(|meta| meta.get(&format!("{PREFIX}{name}")));
        let Some(version) = meta("protocolVersion") else {
            if self.is_initialized {
                return Ok(false);
            }
            return Err(failure(INVALID_PARAMETERS, format!("Name {PREFIX}protocolVersion ({MODERN}) in _meta, or send initialize first")));
        };
        let Some(version) = version.text() else { return Err(failure(INVALID_PARAMETERS, format!("{PREFIX}protocolVersion must be a string"))) };
        if version != MODERN {
            return Err(Failure { requested: Some(plain::line(version, 40, false)), ..failure(UNSUPPORTED_VERSION, "Unsupported protocol version") });
        }
        if !meta("clientCapabilities").is_some_and(Value::is_object) {
            return Err(failure(INVALID_PARAMETERS, format!("{PREFIX}clientCapabilities is missing")));
        }
        Ok(true)
    }

    fn call(&mut self, id: &Value, parameters: &Value, is_modern: bool) -> Result<(), Failure> {
        let name = parameters.get("name").and_then(Value::text);
        let Some(tool) = tools::ALL.iter().find(|tool| Some(tool.name) == name) else { return Err(failure(INVALID_PARAMETERS, "Unknown tool")) };
        let given = match given(parameters, "arguments") {
            None => &[],
            Some(Value::Object(given)) => given.as_slice(),
            Some(_) => return Err(failure(INVALID_PARAMETERS, "arguments must be an object")),
        };
        let request = match tool.arguments(given).and_then(|arguments| (tool.request)(&arguments)) {
            Ok(request) => request,
            Err(problem) => {
                let result = self.finished(result(message(Value::Text(problem)), true), is_modern, false);
                self.reply(id.clone(), result);
                return Ok(());
            }
        };
        if self.calls.iter().any(|call| call.id == *id) {
            return Err(failure(INVALID_REQUEST, "This id is in use"));
        }
        if self.calls.len() >= MAXIMUM_CALLS {
            return Err(failure(TOO_MANY, "Too many calls at once"));
        }
        let limit = tools::rows_asked(&request);
        let (number, is_change) = (self.next, tool.effect.changes());
        self.next = self.next.wrapping_add(1);
        self.calls.push(Call { id: id.clone(), number, is_modern, is_change, limit });
        self.actions.push(Action::Send { call: number, is_change, request: request.json().write() });
        Ok(())
    }


    fn identity(&self) -> Value {
        Value::object([("name", "engf".into()), ("title", "eNGF".into()), ("version", self.version.as_str().into())])
    }

    fn finished(&self, mut result: Vec<(String, Value)>, is_modern: bool, is_cacheable: bool) -> Vec<(String, Value)> {
        if is_modern {
            result.push(("resultType".into(), "complete".into()));
            result.push(("_meta".into(), Value::Object(vec![(format!("{PREFIX}serverInfo"), self.identity())])));
            if is_cacheable {
                result.push(("ttlMs".into(), Value::Whole(CACHE_MILLISECONDS)));
                result.push(("cacheScope".into(), "private".into()));
            }
        }
        result
    }

    fn reply(&mut self, id: Value, result: Vec<(String, Value)>) {
        self.actions.push(Action::Write(Value::object([("jsonrpc", "2.0".into()), ("id", id), ("result", Value::Object(result))]).write()));
    }

    fn fail(&mut self, id: Value, failure: Failure) {
        let mut error = vec![("code".to_owned(), Value::Whole(failure.code)), ("message".to_owned(), Value::Text(failure.message))];
        if let Some(requested) = failure.requested {
            error.push(("data".into(), Value::object([("supported", versions()), ("requested", Value::Text(requested))])));
        }
        self.actions.push(Action::Write(Value::object([("jsonrpc", "2.0".into()), ("id", id), ("error", Value::Object(error))]).write()));
    }
}

fn versions() -> Value {
    Value::texts([MODERN].into_iter().chain(LEGACY))
}

fn given<'a>(object: &'a Value, name: &str) -> Option<&'a Value> {
    object.get(name).filter(|value| **value != Value::Null)
}

fn usable(id: &Value) -> Option<Value> {
    match id {
        Value::Text(text) => (text.len() <= MAXIMUM_ID).then(|| id.clone()),
        number => number.whole().map(Value::Whole),
    }
}
