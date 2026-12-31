
use super::block::{id, id_at};
use super::objects::{ports, Ports};
use crate::address::Range;
use crate::dns::normalize;
use crate::ffi::routing::reads_as_number;
use crate::ffi::saved::composed;
use crate::json::Value;
use crate::saved::number::real;
use crate::wire::Writer;

fn is_simulator(path: &str) -> bool {
    let mut parts = path.split('/').filter(|part| !part.is_empty());
    path.starts_with("/Library/Developer/CoreSimulator/")
        || (parts.next() == Some("Users") && parts.next().is_some() && parts.by_ref().take(3).eq(["Library", "Developer", "CoreSimulator"]) && parts.next().is_some())
}

pub trait Write {
    fn number(&mut self, value: u32);
    fn port(&mut self, value: u16);
    fn word(&mut self, words: &[&str], word: &str) -> Option<()>;
    fn named(&mut self, kind: u8, text: &str);
    fn letters(&mut self, text: &Value);
    fn time(&mut self, value: &Value) -> Option<()>;
    fn range(&mut self, range: &Range);
    fn ports(&mut self, entries: &[Value]);
    fn ids(&mut self, ids: &[Value]) -> Option<()>;
    fn each(&mut self, items: &[Value], write: impl FnMut(&mut Self, &Value) -> Option<()>) -> Option<()>;
    fn values(&mut self, items: &[Value], write: impl FnMut(&mut Self, &Value));
    fn try_optional<T>(&mut self, value: Option<T>, write: impl FnOnce(&mut Self, T) -> Option<()>) -> Option<()>;
    fn reference(&mut self, app: &Value) -> Option<()>;
    fn target(&mut self, route: &Value) -> Option<()>;
}

impl Write for Writer {
    fn number(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }

    fn port(&mut self, value: u16) {
        self.raw(&value.to_le_bytes());
    }

    fn word(&mut self, words: &[&str], word: &str) -> Option<()> {
        self.u8(u8::try_from(words.iter().position(|known| *known == word)?).ok()?);
        Some(())
    }

    fn named(&mut self, kind: u8, text: &str) {
        self.u8(kind);
        self.text(&composed(text));
    }

    fn letters(&mut self, text: &Value) {
        self.text(&composed(text.text().unwrap_or_default()));
    }

    fn time(&mut self, value: &Value) -> Option<()> {
        self.real(real(value)?);
        Some(())
    }

    fn range(&mut self, range: &Range) {
        self.bytes(range.network.bytes());
        self.u8(range.prefix);
    }

    fn ports(&mut self, entries: &[Value]) {
        let found: Vec<Ports> = entries.iter().filter_map(Value::text).flat_map(ports).collect();
        self.list(&found, |w, (low, high, transport)| {
            w.port(*low);
            w.port(*high);
            w.u8(*transport);
        });
    }

    fn ids(&mut self, ids: &[Value]) -> Option<()> {
        self.each(ids, |w, value| {
            w.raw(&id(value)?);
            Some(())
        })
    }

    fn each(&mut self, items: &[Value], mut write: impl FnMut(&mut Self, &Value) -> Option<()>) -> Option<()> {
        self.count(items.len());
        items.iter().try_for_each(|item| write(self, item))
    }

    fn values(&mut self, items: &[Value], write: impl FnMut(&mut Self, &Value)) {
        self.list(items, write);
    }

    fn try_optional<T>(&mut self, value: Option<T>, write: impl FnOnce(&mut Self, T) -> Option<()>) -> Option<()> {
        self.flag(value.is_some());
        value.map_or(Some(()), |value| write(self, value))
    }

    fn reference(&mut self, app: &Value) -> Option<()> {
        self.flag(app.text_at("identifyBy")? == "path");
        for name in ["bundleID", "teamID", "path", "pinnedHash"] {
            self.optional(app.get(name), Writer::letters);
        }
        let path = app.text_at("path").unwrap_or_default();
        self.flag(is_simulator(path));
        self.flag(path.contains("/*/") || path.ends_with("/*"));
        Some(())
    }

    fn target(&mut self, route: &Value) -> Option<()> {
        let kind = route.text_at("kind")?;
        let host = route.get("host");
        let port = || route.get("port").and_then(Value::whole).and_then(|port| u16::try_from(port).ok());
        match (kind, host) {
            ("interface", _) if route.get("name").is_some() => self.named(0, route.text_at("name")?),
            ("socks5" | "httpConnect", Some(host)) => {
                self.named(if kind == "socks5" { 1 } else { 2 }, host.text()?);
                self.port(port()?);
            }
            ("profileNetwork", _) if route.get("profile").is_some() => {
                self.u8(3);
                self.raw(&id_at(route, "profile")?);
            }
            ("anyVPN", _) => {
                self.u8(4);
                self.flag(false);
            }
            ("vpn", _) if route.get("service").is_some() => {
                self.u8(4);
                self.optional(route.get("service"), Writer::letters);
            }
            ("endpoint", Some(host)) => {
                self.named(5, host.text()?);
                self.optional(port(), Write::port);
                self.flag(reads_as_number(&normalize(host.text()?)));
            }
            _ => self.named(6, kind),
        }
        Some(())
    }
}
