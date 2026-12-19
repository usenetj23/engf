
use super::slice;
use crate::nettop::{parse, End, Line, Part};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct NettopLine {
    pub first: Part,
    pub has_first: bool,
    pub remote: Part,
    pub has_remote: bool,
    pub interface: Part,
    pub state: Part,
    pub local_port: i32,
    pub remote_port: i32,
    pub pid: i32,
    pub family: u8,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

fn port(end: &End) -> i32 {
    end.port.map_or(-1, i32::from)
}

#[no_mangle]
pub unsafe extern "C" fn engf_nettop_line(line: *const u8, length: usize, out: *mut NettopLine) -> u8 {
    let (line, out) = unsafe { (slice(line, length), out.as_mut()) };
    let (kind, read) = match parse(line) {
        None => (0, NettopLine::default()),
        Some(Line::Header) => (1, NettopLine::default()),
        Some(Line::Process { name, pid }) => (2, NettopLine { first: name, has_first: true, pid, ..NettopLine::default() }),
        Some(Line::Socket(socket)) => (3, NettopLine {
            first: socket.local.address.unwrap_or_default(),
            has_first: socket.local.address.is_some(),
            remote: socket.remote.address.unwrap_or_default(),
            has_remote: socket.remote.address.is_some(),
            interface: socket.interface,
            state: socket.state,
            local_port: port(&socket.local),
            remote_port: port(&socket.remote),
            pid: 0,
            family: socket.family as u8,
            bytes_in: socket.bytes_in,
            bytes_out: socket.bytes_out,
        }),
    };
    if let Some(out) = out {
        *out = read;
    }
    kind
}
