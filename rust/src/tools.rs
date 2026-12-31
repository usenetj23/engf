
use crate::address::{Ip, Range};
use crate::exports::{ecs, entry_line, finding_line, yara_l, Entry, Finding, Origin};
use crate::alerts::allowed;
use crate::hosts_file::{write_parts, Report};
use crate::mac::wifi::Profiler;
use crate::saved::{custom_rules, packed, Model};
use crate::wire::{Reader, Writer};
use crate::{mac, neighbours, npm, pcap, ping, sigma};

fn text<'a>(r: &mut Reader<'a>) -> Option<&'a str> {
    std::str::from_utf8(r.bytes()?).ok()
}

fn range(r: &mut Reader) -> Option<Range> {
    let network = Ip::from_bytes(r.bytes()?)?;
    Some(Range { network, prefix: r.u8()? })
}

pub fn run(tool: u8, block: &[u8]) -> Option<Vec<u8>> {
    let r = &mut Reader::new(block);
    let mut w = Writer::default();
    match tool {
        0 => {
            let (folder, name) = npm::place(text(r)?)?;
            w.text(folder);
            w.text(name);
        }
        1 => w.texts(&npm::owners(text(r)?)),
        2 => return npm::Package::read(r.bytes()?, text(r)?, text(r)?).map(|package| package.write()),
        3 => w.text(npm::version(text(r)?)?),
        4 => return pcap::write::file(r),
        5 => {
            let own = r.list(|r| r.bytes().map(Ip::from_bytes))?;
            let own: Vec<Ip> = own.into_iter().flatten().collect();
            return Some(neighbours::write(&neighbours::read(r.bytes()?, &own)));
        }
        6 => w.raw(neighbours::socket_address(r.bytes()?)?.bytes()),
        7 => {
            let plan = neighbours::plan(&r.list(range)?, &r.list(range)?);
            w.texts(&plan.hosts);
            w.texts(&plan.skipped);
        }
        8 => return Some(Report::read(text(r)?).write()),
        9 => return Some(write_parts(text(r)?)),
        10 => {
            let (is_cef, origin) = (r.bool()?, Origin::read(r)?);
            w.text(&finding_line(&Finding::read(r)?, &origin, is_cef));
        }
        11 => {
            let (is_cef, origin) = (r.bool()?, Origin::read(r)?);
            w.text(&entry_line(&Entry::read(r)?, &origin, is_cef));
        }
        12 => w.raw(ecs(&r.list(Finding::read)?).as_bytes()),
        13 => w.raw(yara_l(&r.list(Finding::read)?).as_bytes()),
        14 => w.raw(&ping::request(r.u16()?, r.u16()?, r.bool()?)),
        15 => w.raw(&ping::reply(r.bytes()?, r.u16()?)?.to_le_bytes()),
        16 => sigma::read(r.bytes()?).write(&mut w),
        17 => allowed::check(r)?.write(&mut w),
        18 => w.bytes(&allowed::Field::read(r)?.operators().iter().map(|operator| *operator as u8).collect::<Vec<_>>()),
        32 => return mac::checkup::write(r.u8()?, r.optional(text)?),
        33 => w.text(mac::wifi::port(text(r)?)?),
        34 => {
            let (ipconfig, networksetup) = (r.optional(text)?, r.optional(text)?);
            let profiler = match r.u8()? {
                0 => Profiler::NotAsked,
                1 => Profiler::Failed,
                _ => Profiler::Printed(text(r)?),
            };
            return Some(mac::wifi::read(&mac::wifi::Outputs { ipconfig, networksetup, profiler }).write());
        }
        35 => w.raw(&mac::settings::read(r.u8()?, text(r)?)?.into_iter().map(|state| state as u8).collect::<Vec<_>>()),
        36 => return mac::exposure::open(r),
        37 => return mac::exposure::rows(r),
        38 => return mac::benchmark::read(r),
        39 => return packed::read(Model::numbered(r.u8()?)?, text(r)?),
        40 => w.raw(packed::write(Model::numbered(r.u8()?)?, r)?.as_bytes()),
        41 => custom_rules::read(text(r)?).write(&mut w)?,
        42 => w.raw(custom_rules::file(r)?.as_bytes()),
        _ => return None,
    }
    Some(w.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_block_gives_nothing() {
        for tool in 0..=u8::MAX {
            for block in [&[][..], &[1], &[255; 9], &[1, 0, 0, 0, 0xff]] {
                let _ = run(tool, block);
            }
        }
        assert_eq!(run(200, &[0; 64]), None);
        assert_eq!(run(14, &[1, 0]), None);
    }

    #[test]
    fn a_tool_reads_its_values_and_writes_its_own() {
        let mut block = Writer::default();
        block.text("/a/node_modules/@s/y/z");
        let mut answer = Writer::default();
        answer.text("/a/node_modules/");
        answer.text("@s/y");
        assert_eq!(run(0, &block.bytes), Some(answer.bytes));
        assert_eq!(run(14, &[1, 0, 2, 0, 1]).map(|packet| packet.len()), Some(18));
    }
}
