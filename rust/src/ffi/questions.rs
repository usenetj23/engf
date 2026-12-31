
use super::open_flows::EngfFlowId;
use super::slice;
use crate::open_flows::OpenFlows;
use crate::questions::Allowed;

const TELLS: u8 = 16;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EngfAllowed {
    suspect: EngfFlowId,
    has_suspect: bool,
    has_read: bool,
    is_loopback: bool,
    is_by_rule: bool,
    only_monitors: bool,
    has_app: bool,
    is_new_server: bool,
    host: *const u8,
    host_length: usize,
    server: *const u8,
    server_length: usize,
}

#[no_mangle]
pub unsafe extern "C" fn engf_questions_ask(flows: *mut OpenFlows, c: EngfAllowed) -> u8 {
    let Some(flows) = (unsafe { flows.as_mut() }) else { return 0 };
    let (host, server) = unsafe { (slice(c.host, c.host_length), slice(c.server, c.server_length)) };
    let question = flows.questions.ask(&Allowed {
        suspect: c.has_suspect.then(|| (c.suspect.number(), c.has_read)),
        is_loopback: c.is_loopback, is_by_rule: c.is_by_rule, only_monitors: c.only_monitors, has_app: c.has_app, is_new_server: c.is_new_server, host, server,
    });
    question.about as u8 | if question.tells { TELLS } else { 0 }
}

#[no_mangle]
pub unsafe extern "C" fn engf_questions_allow_server(flows: *mut OpenFlows, server: *const u8, length: usize) {
    unsafe {
        if let Some(flows) = flows.as_mut() {
            flows.questions.allow_server(slice(server, length));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::open_flows::Limits;
    use crate::questions::About;
    use std::ptr::{null, null_mut};

    const LIMITS: Limits = Limits { open: 4, idle_age: 600.0, closed: 2, peers: 8, peer_lifetime: 300.0, inspected: 2, queries: 4, refused: 2, held: 2, remembered: 9 };

    fn allowed(host: &str, server: &str) -> EngfAllowed {
        EngfAllowed {
            suspect: EngfFlowId::of(7), has_suspect: false, has_read: false, is_loopback: false, is_by_rule: true, only_monitors: false, has_app: true, is_new_server: false,
            host: host.as_ptr(), host_length: host.len(), server: server.as_ptr(), server_length: server.len(),
        }
    }

    fn ask(flows: &mut OpenFlows, c: EngfAllowed) -> (u8, bool) {
        let answer = unsafe { engf_questions_ask(flows, c) };
        (answer & !TELLS, answer & TELLS != 0)
    }

    #[test]
    fn every_fact_reaches_the_question() {
        let mut flows = OpenFlows::new(&LIMITS);
        let (plain, changed, read) = (allowed("a", "s"), EngfAllowed { has_suspect: true, ..allowed("a", "s") }, EngfAllowed { has_suspect: true, has_read: true, ..allowed("a", "s") });
        let new = EngfAllowed { is_new_server: true, ..plain };
        let nothing = (About::Nothing as u8, false);
        assert_eq!([plain, changed, read, new].map(|c| ask(&mut flows, c)),
                   [nothing, (About::ChangedCode as u8, false), (About::ReadSecret as u8, true), (About::NewServer as u8, false)]);
        assert_eq!(ask(&mut flows, EngfAllowed { has_read: true, ..allowed("b", "s") }), nothing);
        for without in [EngfAllowed { is_loopback: true, ..changed }, EngfAllowed { is_by_rule: false, ..changed }, EngfAllowed { only_monitors: true, ..changed },
                        EngfAllowed { has_app: false, ..changed }] {
            assert_eq!(ask(&mut flows, without), nothing);
        }
    }

    #[test]
    fn a_program_is_told_by_host_and_a_server_allowed_by_its_key() {
        let mut flows = OpenFlows::new(&LIMITS);
        let read = |host, server, program| EngfAllowed { suspect: EngfFlowId::of(program), has_suspect: true, has_read: true, ..allowed(host, server) };
        assert_eq!([read("a", "s", 7), read("a", "t", 7), read("b", "s", 7), read("a", "s", 8)].map(|c| ask(&mut flows, c).1), [true, false, true, true]);
        let new = |host, server| EngfAllowed { is_new_server: true, ..allowed(host, server) };
        unsafe { engf_questions_allow_server(&mut flows, "s".as_ptr(), 1) };
        assert_eq!([new("a", "s"), new("b", "s"), new("s", "t")].map(|c| ask(&mut flows, c).0), [About::Nothing, About::Nothing, About::NewServer].map(|about| about as u8));
    }

    #[test]
    fn without_a_state_nothing_is_asked() {
        unsafe {
            assert_eq!(engf_questions_ask(null_mut(), EngfAllowed { is_new_server: true, ..allowed("a", "s") }), 0);
            engf_questions_allow_server(null_mut(), null(), 0);
        }
    }
}
