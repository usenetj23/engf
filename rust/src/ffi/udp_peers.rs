
use super::slice;
use crate::udp_peers::UdpPeers;

unsafe fn text<'a>(text: *const u8, length: usize) -> &'a str {
    std::str::from_utf8(unsafe { slice(text, length) }).unwrap_or("")
}

#[no_mangle]
pub extern "C" fn engf_udp_peers_new(lifetime: f64, capacity: usize) -> *mut UdpPeers {
    Box::into_raw(Box::new(UdpPeers::new(lifetime, capacity)))
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_copy(peers: *const UdpPeers) -> *mut UdpPeers {
    unsafe { peers.as_ref() }.map_or(std::ptr::null_mut(), |peers| Box::into_raw(Box::new(peers.clone())))
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_free(peers: *mut UdpPeers) {
    if !peers.is_null() {
        drop(unsafe { Box::from_raw(peers) });
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_count(peers: *const UdpPeers) -> usize {
    unsafe { peers.as_ref() }.map_or(0, UdpPeers::len)
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_note(peers: *mut UdpPeers, pid: i32, address: *const u8, length: usize, port: u16, now: f64) {
    if let Some(peers) = unsafe { peers.as_mut() } {
        peers.note(pid, unsafe { text(address, length) }, port, now);
    }
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_is_reply(peers: *const UdpPeers, pid: i32, address: *const u8, length: usize, port: u16, now: f64) -> bool {
    unsafe { peers.as_ref() }.is_some_and(|peers| peers.is_reply(pid, unsafe { text(address, length) }, port, now))
}

#[no_mangle]
pub unsafe extern "C" fn engf_udp_peers_prune(peers: *mut UdpPeers, now: f64) {
    if let Some(peers) = unsafe { peers.as_mut() } {
        peers.prune(now);
    }
}
