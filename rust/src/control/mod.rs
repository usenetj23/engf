
pub mod advice;
pub mod call;
pub mod catalog;
pub mod desk;
pub mod explain;
pub mod find;
pub mod gate;
pub mod lookup;
pub mod reason;
pub mod request;
pub mod settings;
pub mod values;

use crate::programs::Action;
use crate::tightening::Policy;
use crate::wire::{Reader, Writer};
use call::Call;

pub fn run(question: u8, block: &[u8]) -> Option<Vec<u8>> {
    let r = &mut Reader::new(block);
    let mut w = Writer::default();
    match question {
        0 => w.list(catalog::ALL, |w, command| {
            w.texts(&command.path.split(' ').collect::<Vec<_>>());
            w.u8(command.access as u8);
            w.flag(command.file != catalog::File::None);
            w.flag(command.file == catalog::File::Needed);
            w.flag(command.access == catalog::Access::Change && !command.is_harmless);
        }),
        1 => {
            let words = r.list(text)?;
            match request::read(&words) {
                Ok(request) => {
                    w.u8(0);
                    request.write(&mut w);
                }
                Err(message) => refuse(&mut w, &message),
            }
        }
        2 => match Call::read(r)?.check() {
            Ok(place) => {
                w.u8(0);
                w.count(place);
            }
            Err(problem) => refuse(&mut w, &problem.message()),
        },
        3 => match explain::read(&Call::read(r)?) {
            Ok(named) => {
                w.u8(0);
                named.write(&mut w);
            }
            Err(message) => refuse(&mut w, &message),
        },
        4 => {
            let most = r.i64()?;
            w.whole(values::seconds(text(r)?, most)?);
        }
        5 => w.bytes(&values::weekdays(text(r)?)?),
        6 => w.list(&values::windows(text(r)?)?, |w, (start, end)| {
            w.whole(*start);
            w.whole(*end);
        }),
        7 => w.texts(&values::list(text(r)?)),
        8 => {
            let origin = match r.u8()? {
                0 => gate::Origin::CommandLine,
                1 => gate::Origin::AiApp,
                _ => return None,
            };
            let (command, call) = (text(r)?, r.optional(Call::read)?);
            let state = gate::State { may_change: r.bool()?, may_ask: r.bool()?, is_locked: r.bool()?, is_hidden: r.bool()? };
            match gate::refusal(origin, command, call.as_ref(), state) {
                None => w.u8(0),
                Some(refusal) => {
                    refuse(&mut w, refusal.message());
                    w.flag(refusal.is_usage());
                }
            }
        }
        9 => w.list(settings::ALL, |w, setting| {
            w.text(setting.name);
            w.text(&setting.allowed());
            w.flag(setting.is_writable());
        }),
        10 => match settings::named(text(r)?)?.read(text(r)?) {
            Ok(value) => {
                w.u8(0);
                w.whole(value);
            }
            Err(message) => refuse(&mut w, &message),
        },
        11 => w.flag(settings::loosens(text(r)?, r.i64()?, r.i64()?)),
        12 => {
            let written = text(r)?;
            let things = r.list(|r| Some(find::Thing { id: text(r)?, is_named: r.bool()? }))?;
            match find::find(written, &things) {
                find::Found::One(place) => {
                    w.u8(0);
                    w.count(place);
                }
                find::Found::None => w.u8(1),
                find::Found::Several => w.u8(2),
            }
        }
        13 => w.text(&find::audit_detail(&Call::read(r)?, r.optional(Reader::i64)?)),
        14 => {
            let (is_refused, message) = desk::message(r.u8()?, r.u32()?)?;
            w.flag(is_refused);
            w.text(&message);
        }
        15 => {
            let (old, new) = (policy(r)?, policy(r)?);
            let both = old.with(new);
            w.optional(both.priority, Writer::u8);
            w.u8(both.block);
            [both.notify, both.webhook, both.capture, old.gives_up(new)].into_iter().for_each(|flag| w.flag(flag));
        }
        16 => {
            let (reason, has_rule, action) = (text(r)?, r.bool()?, Action::from_code(r.u8()?)?);
            let named = r.optional(Reader::u8)?.map(|number| reason::Source::numbered(number).ok_or(())).transpose().ok()?;
            let rule = if has_rule { Some(reason::Deciding { action: r.optional(Reader::u8)?.map(|code| Action::from_code(code).ok_or(())).transpose().ok()? }) } else { None };
            let told = reason::tell(reason, rule, action, named);
            [told.source as u8, told.basis as u8, told.action as u8].into_iter().for_each(|number| w.u8(number));
            w.text(told.reason);
            w.optional(told.list, |w, list| {
                w.text(list.name);
                w.text(list.entry);
            });
        }
        17 => advice::Case::read(r)?.write(&mut w),
        18 => {
            let found = reason::alias(text(r)?)?;
            w.text(found.host);
            w.text(found.alias);
        }
        _ => return None,
    }
    r.is_empty().then_some(w.bytes)
}

fn policy(r: &mut Reader) -> Option<Policy> {
    let policy = Policy { priority: r.optional(Reader::u8)?, block: r.u8()?, notify: r.bool()?, webhook: r.bool()?, capture: r.bool()? };
    policy.is_known().then_some(policy)
}

fn text<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    std::str::from_utf8(r.bytes()?).ok()
}

fn refuse(w: &mut Writer, message: &str) {
    w.u8(1);
    w.text(message);
}

#[cfg(test)]
mod tests;
