
mod exposure;
mod models;
mod popularity;
mod reputation;

use crate::wire::Writer;

pub fn read(kind: u8, bytes: &[u8], about: &str) -> Option<Vec<u8>> {
    let mut w = Writer::default();
    match kind {
        0 => reputation::abuse_ipdb(bytes)?.write(&mut w),
        1 => reputation::otx(bytes)?.write(&mut w),
        2 => reputation::virus_total(bytes)?.write(&mut w),
        3 => reputation::open_cti(bytes, about)?.write(&mut w),
        4 => reputation::virus_total_report(bytes, &mut w)?,
        5 => exposure::shodan(bytes, &mut w)?,
        6 => exposure::internet_db(bytes, &mut w)?,
        7 => w.text(&exposure::shodan_refusal(bytes, about)?),
        8 => exposure::censys(bytes, &mut w)?,
        9 => exposure::urlscan(bytes, &mut w)?,
        10 => popularity::sans(bytes, &mut w)?,
        11 => popularity::tranco(bytes, &mut w)?,
        12 => models::chat(bytes, false).write(&mut w),
        13 => models::chat(bytes, true).write(&mut w),
        14 => w.texts(&models::hosted(bytes)),
        15 => w.texts(&models::local(bytes)?),
        16 => w.text(models::json_in(std::str::from_utf8(bytes).ok()?)?),
        _ => return None,
    }
    Some(w.bytes)
}
