
use super::call::Call;
use crate::wire::Writer;

pub const USAGE: &str = "Name one connection: --last-denied [--app <name>], --last, <log entry id>, or --host <host> --app <app> [--port N] [--proto tcp|udp].";
const TRANSPORTS: [&str; 4] = ["tcp", "udp", "quic", "icmp"];

#[derive(Debug, PartialEq)]
pub enum Named<'a> {
    LastDenied(Option<&'a str>),
    Last,
    Entry(i64),
    WhatIf { host: &'a str, app: &'a str, port: Option<u16>, transport: Option<u8> },
}

impl Named<'_> {
    pub fn write(&self, w: &mut Writer) {
        match self {
            Self::LastDenied(app) => {
                w.u8(0);
                w.optional_text(*app);
            }
            Self::Last => w.u8(1),
            Self::Entry(id) => {
                w.u8(2);
                w.whole(*id);
            }
            Self::WhatIf { host, app, port, transport } => {
                w.u8(3);
                w.text(host);
                w.text(app);
                w.optional(*port, |w, port| w.raw(&port.to_le_bytes()));
                w.optional(*transport, Writer::u8);
            }
        }
    }
}

pub fn read<'a>(call: &Call<'a>) -> Result<Named<'a>, String> {
    named(call).map_err(|problem| format!("{problem} {USAGE}"))
}

fn named<'a>(call: &Call<'a>) -> Result<Named<'a>, String> {
    if let Some((name, _)) = call.options.iter().find(|(_, values)| values.len() > 1) {
        return Err(format!("--{name} is given more than once."));
    }
    let (host, app) = (call.option("host"), call.option("app"));
    let (port, protocol) = (call.option("port"), call.option("proto"));
    let ways = [call.has("last-denied"), call.has("last"), !call.arguments.is_empty(), host.is_some()];
    match ways.iter().filter(|way| **way).count() {
        0 => return Err("Nothing says which connection.".into()),
        1 => {}
        _ => return Err("More than one way to name the connection.".into()),
    }
    let Some(host) = host else {
        return match (call.arguments.first(), app) {
            _ if port.is_some() || protocol.is_some() => Err("--port and --proto go with --host.".into()),
            _ if call.has("last-denied") => Ok(Named::LastDenied(app)),
            (Some(_), Some(_)) => Err("--app does not go with a log entry id.".into()),
            (None, Some(_)) => Err("--app does not go with --last.".into()),
            (None, None) => Ok(Named::Last),
            (Some(text), None) => text.parse().ok().filter(|id| *id > 0).map(Named::Entry).ok_or_else(|| format!("{text} is not a log entry id.")),
        };
    };
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err("--host is a host name or an address.".into());
    }
    let app = app.filter(|app| !app.is_empty()).ok_or("--host needs --app, the application the connection is from.")?;
    let port = port.map(|text| text.parse().map_err(|_| "--port is a number from 0 to 65535.")).transpose()?;
    let place = |text: &str| (0..).zip(TRANSPORTS).find(|(_, name)| *name == text.to_lowercase()).map(|(place, _)| place);
    let transport = protocol.map(|text| place(text).ok_or("--proto is tcp, udp, quic or icmp.")).transpose()?;
    Ok(Named::WhatIf { host, app, port, transport })
}
