
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum About {
    Nothing = 0,
    ChangedCode = 1,
    ReadSecret = 2,
    NewServer = 3,
}

#[derive(Clone, Copy)]
pub struct Allowed<'a> {
    pub suspect: Option<(u128, bool)>,
    pub is_loopback: bool,
    pub is_by_rule: bool,
    pub only_monitors: bool,
    pub has_app: bool,
    pub is_new_server: bool,
    pub host: &'a [u8],
    pub server: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Question {
    pub about: About,
    pub tells: bool,
}

pub struct Questions {
    told: HashSet<(u128, Box<[u8]>)>,
    allowed: HashSet<Box<[u8]>>,
    capacity: usize,
}

fn note<T: Eq + std::hash::Hash>(seen: &mut HashSet<T>, one: T, capacity: usize) -> bool {
    if seen.len() >= capacity {
        seen.clear();
    }
    seen.insert(one)
}

impl Questions {
    pub fn new(capacity: usize) -> Self {
        Self { told: HashSet::new(), allowed: HashSet::new(), capacity }
    }

    pub fn ask(&mut self, c: &Allowed) -> Question {
        if c.is_loopback {
            return Question { about: About::Nothing, tells: false };
        }
        let read = c.suspect.filter(|(_, has_read)| *has_read).map(|(suspect, _)| suspect);
        let tells = read.is_some_and(|suspect| note(&mut self.told, (suspect, c.host.into()), self.capacity));
        let is_new = c.is_new_server && c.has_app && !self.allowed.contains(c.server);
        let about = match c.suspect {
            Some((_, has_read)) if (has_read || c.is_by_rule) && !c.only_monitors && c.has_app => if has_read { About::ReadSecret } else { About::ChangedCode },
            _ if is_new => About::NewServer,
            _ => About::Nothing,
        };
        Question { about, tells }
    }

    pub fn allow_server(&mut self, server: &[u8]) {
        note(&mut self.allowed, server.into(), self.capacity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAIN: Allowed = Allowed {
        suspect: None, is_loopback: false, is_by_rule: true, only_monitors: false, has_app: true, is_new_server: false, host: b"a.test", server: b"/a|a.test",
    };

    fn about(c: Allowed) -> About {
        Questions::new(4).ask(&c).about
    }

    #[test]
    fn a_program_is_asked_about_when_somebody_can_answer() {
        let (changed, read, new) = (Allowed { suspect: Some((1, false)), ..PLAIN }, Allowed { suspect: Some((1, true)), ..PLAIN }, Allowed { is_new_server: true, ..PLAIN });
        assert_eq!([PLAIN, changed, read, new].map(about), [About::Nothing, About::ChangedCode, About::ReadSecret, About::NewServer]);
        for c in [changed, read, new] {
            for without in [Allowed { has_app: false, ..c }, Allowed { is_loopback: true, ..c }] {
                assert_eq!(about(without), About::Nothing);
            }
        }
        assert_eq!([changed, read].map(|c| about(Allowed { only_monitors: true, ..c })), [About::Nothing; 2]);
        assert_eq!([changed, read, new].map(|c| about(Allowed { is_by_rule: false, ..c })), [About::Nothing, About::ReadSecret, About::NewServer]);
        assert_eq!(about(Allowed { is_by_rule: false, is_new_server: true, ..changed }), About::NewServer);
        assert_eq!(about(Allowed { is_new_server: true, ..read }), About::ReadSecret);
    }

    #[test]
    fn a_reader_of_secrets_is_told_once_for_each_host() {
        let (mut questions, read) = (Questions::new(2), Allowed { suspect: Some((1, true)), has_app: false, ..PLAIN });
        let mut tells = |c: Allowed| questions.ask(&c).tells;
        assert!(tells(read) && !tells(read) && tells(Allowed { host: b"b.test", ..read }));
        assert!(!tells(Allowed { is_loopback: true, host: b"c.test", ..read }) && !tells(Allowed { suspect: Some((1, false)), host: b"c.test", ..read }));
        assert!(tells(Allowed { suspect: Some((2, true)), ..read }) && tells(read));
    }

    #[test]
    fn a_server_the_person_allowed_is_not_asked_about_again() {
        let (mut questions, new) = (Questions::new(2), Allowed { is_new_server: true, ..PLAIN });
        assert_eq!([questions.ask(&new).about, questions.ask(&new).about], [About::NewServer; 2]);
        questions.allow_server(new.server);
        let other = Allowed { server: b"/b|a.test", ..new };
        assert_eq!([questions.ask(&new).about, questions.ask(&other).about], [About::Nothing, About::NewServer]);
        questions.allow_server(b"1");
        questions.allow_server(b"2");
        assert_eq!(questions.ask(&new).about, About::NewServer);
    }
}
