
use crate::patience::Patience;
use std::cmp::Ordering;

pub const SECONDS: f64 = 60.0;

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Answer {
    Approved = 1,
    Refused,
    NotByHand,
    TimedOut,
    ScreenLocked,
    CallerGone,
}

impl Answer {
    pub fn of(code: u8) -> Self {
        [Self::Approved, Self::NotByHand, Self::TimedOut, Self::ScreenLocked, Self::CallerGone].into_iter().find(|answer| *answer as u8 == code).unwrap_or(Self::Refused)
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Obstacle {
    Busy,
    Wait(u32),
    NoScreen,
}

#[derive(Clone, Copy)]
pub struct Now {
    pub time: f64,
    pub is_screen_there: bool,
    pub is_connected: bool,
}

#[derive(PartialEq, Debug)]
enum State {
    Asked,
    Approved,
    Over,
}

struct Question {
    ticket: u64,
    programs: Vec<String>,
    until: f64,
    state: State,
}

pub struct Desk {
    patience: Patience,
    question: Option<Question>,
    tickets: u64,
}

impl Desk {
    pub fn new(own: Option<String>) -> Self {
        Self { patience: Patience::new(own), question: None, tickets: 0 }
    }

    pub fn obstacle(&self, now: Now, programs: &[&str]) -> Option<Obstacle> {
        if self.question.is_some() {
            return Some(Obstacle::Busy);
        }
        match self.patience.seconds_left(now.time, programs) {
            0 => (!now.is_screen_there).then_some(Obstacle::NoScreen),
            seconds => Some(Obstacle::Wait(seconds)),
        }
    }

    pub fn open(&mut self, now: Now, programs: &[&str]) -> Result<u64, Obstacle> {
        if let Some(obstacle) = self.obstacle(now, programs) {
            return Err(obstacle);
        }
        self.tickets = self.tickets.wrapping_add(1);
        let programs = programs.iter().map(|program| (*program).to_owned()).collect();
        self.question = Some(Question { ticket: self.tickets, programs, until: now.time + SECONDS, state: State::Asked });
        Ok(self.tickets)
    }

    fn asked(&self, ticket: u64) -> Option<&Question> {
        self.question.as_ref().filter(|question| question.ticket == ticket && question.state == State::Asked)
    }

    pub fn ending(&self, ticket: u64, now: Now) -> Option<Answer> {
        let Some(question) = self.asked(ticket) else { return Some(Answer::TimedOut) };
        if !now.is_screen_there {
            Some(Answer::ScreenLocked)
        } else if !now.is_connected {
            Some(Answer::CallerGone)
        } else {
            (now.time.partial_cmp(&question.until) != Some(Ordering::Less)).then_some(Answer::TimedOut)
        }
    }

    pub fn answer(&mut self, ticket: u64, given: Answer, may_act: bool, now: Now) -> Answer {
        if self.asked(ticket).is_none() {
            return Answer::Refused;
        }
        let answer = match (given, self.ending(ticket, now)) {
            (Answer::Approved, Some(ended)) => ended,
            (Answer::Approved, None) if !may_act => Answer::NotByHand,
            _ => given,
        };
        let Some(question) = self.question.as_mut() else { return Answer::Refused };
        question.state = if answer == Answer::Approved { State::Approved } else { State::Over };
        let programs: Vec<&str> = question.programs.iter().map(String::as_str).collect();
        match answer {
            Answer::Approved => self.patience.accepted(&programs),
            Answer::Refused | Answer::NotByHand | Answer::TimedOut => self.patience.refused(now.time, &programs),
            Answer::CallerGone => self.patience.abandoned(now.time, &programs),
            Answer::ScreenLocked => self.patience.interrupted(now.time),
        }
        answer
    }

    pub fn takes(&mut self, ticket: u64, is_same: bool) -> bool {
        self.question.as_mut().filter(|question| question.ticket == ticket).is_some_and(|question| std::mem::replace(&mut question.state, State::Over) == State::Approved && is_same)
    }

    pub fn close(&mut self, ticket: u64) {
        self.question.take_if(|question| question.ticket == ticket);
    }

    pub fn seconds_to_lookup(&self, now: f64, programs: &[&str]) -> u32 {
        self.patience.seconds_to_lookup(now, programs)
    }

    pub fn stalled(&mut self, now: f64, programs: &[&str]) {
        self.patience.stalled(now, programs);
    }
}

pub fn message(code: u8, seconds: u32) -> Option<(bool, String)> {
    let (is_refused, text) = match code {
        1 | 2 => (true, "The change was refused in eNGF. Nothing was changed."),
        3 => (true, "The answer did not come from a real click or key press. Nothing was changed."),
        4 => (false, "Nobody answered the question in eNGF in time. Nothing was changed."),
        5 => (false, "This change needs a yes in eNGF, but the screen is locked or off. Nothing was changed."),
        6 => (false, "engfctl stopped waiting. Nothing was changed."),
        7 => (false, "eNGF is already asking about another command. Nothing was changed."),
        8 => return Some((false, format!("The last question of engfctl did not end with a yes, so eNGF asks again in {seconds} s at the earliest. Nothing was changed."))),
        9 => (false, "The configuration changed while eNGF asked. Nothing was done, run the command again."),
        _ => return None,
    };
    Some((is_refused, text.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUDE: &[&str] = &["/tmp/rude"];

    fn at(time: f64) -> Now {
        Now { time, is_screen_there: true, is_connected: true }
    }

    #[test]
    fn a_yes_covers_one_command_once() {
        let mut desk = Desk::new(None);
        let ticket = desk.open(at(0.0), RUDE).unwrap();
        assert!(!desk.takes(ticket, true), "nobody said yes yet");
        desk.close(ticket);
        let ticket = desk.open(at(0.0), RUDE).unwrap();
        assert_eq!(desk.answer(ticket, Answer::Approved, true, at(59.9)), Answer::Approved);
        assert!(!desk.takes(ticket + 1, true) && desk.takes(ticket, true) && !desk.takes(ticket, true));
        assert_eq!(desk.answer(ticket, Answer::Approved, true, at(59.9)), Answer::Refused, "and it is no question any more");
        assert!(!desk.takes(ticket, true));
        desk.close(ticket);
        let next = desk.open(at(60.0), RUDE).unwrap();
        assert!(next != ticket && !desk.takes(next, true) && !desk.takes(ticket, true), "never for a later command");
    }

    #[test]
    fn a_yes_is_for_the_setup_that_was_asked_about() {
        let mut desk = Desk::new(None);
        let ticket = desk.open(at(0.0), RUDE).unwrap();
        desk.answer(ticket, Answer::Approved, true, at(1.0));
        assert!(!desk.takes(ticket, false) && !desk.takes(ticket, true), "a yes that did not fit is used up");
    }

    #[test]
    fn a_question_ends_by_itself() {
        let mut desk = Desk::new(None);
        let ticket = desk.open(at(100.0), RUDE).unwrap();
        assert_eq!((desk.ending(ticket, at(159.9)), desk.ending(ticket, at(160.0)), desk.ending(ticket, at(f64::NAN))), (None, Some(Answer::TimedOut), Some(Answer::TimedOut)));
        let gone = Now { is_connected: false, ..at(160.0) };
        assert_eq!(desk.ending(ticket, gone), Some(Answer::CallerGone));
        assert_eq!(desk.ending(ticket, Now { is_screen_there: false, ..gone }), Some(Answer::ScreenLocked));
        assert_eq!(desk.ending(ticket + 1, at(100.0)), Some(Answer::TimedOut));
        desk.answer(ticket, Answer::Refused, true, at(101.0));
        assert_eq!(desk.ending(ticket, at(101.0)), Some(Answer::TimedOut));
    }

    #[test]
    fn a_yes_too_late_or_by_a_program_is_none() {
        let answered = |given: Answer, may_act: bool, now: Now| {
            let mut desk = Desk::new(None);
            let ticket = desk.open(at(0.0), RUDE).unwrap();
            let answer = desk.answer(ticket, given, may_act, now);
            assert_eq!(desk.takes(ticket, true), answer == Answer::Approved);
            answer
        };
        assert_eq!(answered(Answer::Approved, true, at(60.0)), Answer::TimedOut);
        assert_eq!(answered(Answer::Approved, true, Now { is_connected: false, ..at(1.0) }), Answer::CallerGone);
        assert_eq!(answered(Answer::Approved, true, Now { is_screen_there: false, ..at(1.0) }), Answer::ScreenLocked);
        assert_eq!(answered(Answer::Approved, false, at(1.0)), Answer::NotByHand);
        assert_eq!(answered(Answer::Approved, false, at(60.0)), Answer::TimedOut);
        for given in [Answer::Refused, Answer::NotByHand, Answer::TimedOut, Answer::ScreenLocked, Answer::CallerGone] {
            assert_eq!(answered(given, true, at(1.0)), given);
        }
    }

    #[test]
    fn one_question_at_a_time_and_a_wait_after_anything_but_yes() {
        let after = |given: Answer, programs: &[&str]| {
            let mut desk = Desk::new(None);
            let ticket = desk.open(at(0.0), RUDE).unwrap();
            assert_eq!(desk.open(at(0.0), &["/tmp/other"]), Err(Obstacle::Busy));
            desk.answer(ticket, given, true, at(0.0));
            assert_eq!(desk.obstacle(at(500.0), programs), Some(Obstacle::Busy), "until it is closed, as a restore goes on after the yes");
            desk.close(ticket + 1);
            assert_eq!(desk.obstacle(at(500.0), programs), Some(Obstacle::Busy));
            desk.close(ticket);
            desk.obstacle(at(0.0), programs)
        };
        assert_eq!(after(Answer::Approved, RUDE), None);
        for given in [Answer::Refused, Answer::NotByHand, Answer::TimedOut, Answer::ScreenLocked, Answer::CallerGone] {
            assert_eq!((after(given, RUDE), after(given, &["/tmp/other"])), (Some(Obstacle::Wait(60)), Some(Obstacle::Wait(60))), "{given:?}");
        }
        for (given, own, others) in [(Answer::ScreenLocked, 60, 60), (Answer::Refused, 120, 120), (Answer::NotByHand, 120, 120), (Answer::TimedOut, 120, 120), (Answer::CallerGone, 120, 60)] {
            let mut desk = Desk::new(None);
            for time in [0.0, 1_000.0] {
                let ticket = desk.open(at(time), RUDE).unwrap();
                desk.answer(ticket, given, true, at(time));
                desk.close(ticket);
            }
            assert_eq!((desk.obstacle(at(1_000.0), RUDE), desk.obstacle(at(1_000.0), &["/tmp/other"])), (Some(Obstacle::Wait(own)), Some(Obstacle::Wait(others))), "{given:?}");
        }
        let desk = Desk::new(None);
        assert_eq!(desk.obstacle(Now { is_screen_there: false, ..at(0.0) }, RUDE), Some(Obstacle::NoScreen));
    }

    #[test]
    fn a_lookup_that_took_too_long_holds_only_its_program_up() {
        let mut desk = Desk::new(None);
        desk.stalled(0.0, RUDE);
        assert_eq!((desk.seconds_to_lookup(0.0, RUDE), desk.seconds_to_lookup(0.0, &["/tmp/other"])), (60, 0));
        assert_eq!(desk.obstacle(at(0.0), &["/tmp/other"]), None);
    }

    #[test]
    fn what_nobody_knows_is_a_no() {
        for code in 0..=u8::MAX {
            assert_eq!(Answer::of(code) == Answer::Approved, code == 1);
            assert_eq!(message(code, 7).is_some(), (1..=9).contains(&code));
        }
        assert_eq!((1..=6).map(|code| Answer::of(code) as u8).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 6]);
        assert_eq!((1..=9).map(|code| message(code, 7).unwrap().0).collect::<Vec<_>>(), [true, true, true, false, false, false, false, false, false]);
        assert!(message(8, 7).unwrap().1.contains(" 7 s "));
    }
}
