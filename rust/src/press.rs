
const TAB_SECONDS: f64 = 0.25;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Down,
    Up,
    Space,
    Tab,
    Focus,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Event {
    pub kind: Kind,
    pub time: f64,
    pub is_hardware: bool,
    pub is_on_button: bool,
}

#[derive(Debug, Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Verdict {
    ByHand,
    Other,
    Used,
    Synthetic,
    OffButton,
    TooEarly,
    NoMouseDown,
    FocusNotByTab,
}

#[derive(Default)]
pub struct Press {
    down: Option<Event>,
    tab: Option<f64>,
    focused: Option<f64>,
    last_used: Option<f64>,
}

impl Press {
    pub fn note(&mut self, event: Event) {
        let tab = self.tab.take();
        match event.kind {
            Kind::Down => self.down = Some(event),
            Kind::Tab => self.tab = event.is_hardware.then_some(event.time),
            Kind::Focus => self.focused = tab.filter(|time| event.is_on_button && (0.0..TAB_SECONDS).contains(&(event.time - time))),
            Kind::Up | Kind::Space | Kind::Other => {}
        }
    }

    pub fn judge(&mut self, event: Event, armed_at: f64) -> Verdict {
        let down = self.down.take();
        self.tab = None;
        if !matches!(event.kind, Kind::Up | Kind::Space) {
            return Verdict::Other;
        }
        if self.last_used.is_some_and(|used| event.time <= used) {
            return Verdict::Used;
        }
        let verdict = flaw(event, armed_at);
        if verdict != Verdict::ByHand {
            return verdict;
        }
        self.last_used = Some(event.time);
        if event.kind == Kind::Space {
            return if self.focused.is_some_and(|time| time >= armed_at) { Verdict::ByHand } else { Verdict::FocusNotByTab };
        }
        let went_down = down.is_some_and(|down| down.time <= event.time && flaw(down, armed_at) == Verdict::ByHand);
        if went_down { Verdict::ByHand } else { Verdict::NoMouseDown }
    }
}

fn flaw(event: Event, armed_at: f64) -> Verdict {
    if !event.is_hardware {
        Verdict::Synthetic
    } else if !event.is_on_button {
        Verdict::OffButton
    } else if event.time >= armed_at {
        Verdict::ByHand
    } else {
        Verdict::TooEarly
    }
}

#[cfg(test)]
mod tests {
    use super::Kind::{Down, Focus, Other, Space, Tab, Up};
    use super::*;

    fn event(kind: Kind, time: f64) -> Event {
        Event { kind, time, is_hardware: true, is_on_button: true }
    }

    fn off(event: Event) -> Event {
        Event { is_on_button: false, ..event }
    }

    fn posted(event: Event) -> Event {
        Event { is_hardware: false, ..event }
    }

    fn judged(noted: &[Event], last: Event) -> Verdict {
        let mut press = Press::default();
        noted.iter().for_each(|event| press.note(*event));
        press.judge(last, 102.0)
    }

    #[test]
    fn a_click_goes_down_and_up_on_the_button() {
        assert_eq!(judged(&[event(Down, 105.0)], event(Up, 105.1)), Verdict::ByHand);
        for (noted, last, verdict) in [
            (vec![event(Down, 100.5)], event(Up, 105.1), Verdict::NoMouseDown),
            (vec![event(Down, 100.5)], event(Up, 100.6), Verdict::TooEarly),
            (vec![off(event(Down, 105.0))], event(Up, 105.1), Verdict::NoMouseDown),
            (vec![event(Down, 105.0)], off(event(Up, 105.1)), Verdict::OffButton),
            (vec![event(Down, 105.0)], event(Down, 105.0), Verdict::Other),
            (vec![event(Down, 105.0), off(event(Down, 105.05))], event(Up, 105.1), Verdict::NoMouseDown),
            (vec![], event(Up, 105.1), Verdict::NoMouseDown),
            (vec![posted(event(Down, 105.0))], event(Up, 105.1), Verdict::NoMouseDown),
            (vec![event(Down, 105.0)], posted(event(Up, 105.1)), Verdict::Synthetic),
            (vec![], event(Other, 105.0), Verdict::Other),
        ] {
            assert_eq!(judged(&noted, last), verdict, "{noted:?} {last:?}");
        }
    }

    #[test]
    fn space_needs_a_tab_that_moved_the_focus() {
        let tabbed = [off(event(Tab, 104.0)), event(Focus, 104.001)];
        assert_eq!(judged(&tabbed, event(Space, 105.0)), Verdict::ByHand);
        for (noted, last, verdict) in [
            (vec![], event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![event(Focus, 104.0)], event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![posted(event(Tab, 104.0)), event(Focus, 104.001)], event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![event(Tab, 104.0), event(Focus, 104.6)], event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![event(Tab, 104.0), event(Other, 104.001), event(Focus, 104.002)], event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![event(Tab, 104.0), off(event(Focus, 104.001)), event(Focus, 104.002)], event(Space, 105.0), Verdict::FocusNotByTab),
            ([&tabbed[..], &[off(event(Focus, 104.1)), event(Focus, 104.2)]].concat(), event(Space, 105.0), Verdict::FocusNotByTab),
            (vec![event(Tab, 101.0), event(Focus, 101.001)], event(Space, 105.0), Verdict::FocusNotByTab),
            (tabbed.to_vec(), event(Space, 101.0), Verdict::TooEarly),
            (tabbed.to_vec(), off(event(Space, 105.0)), Verdict::OffButton),
            (tabbed.to_vec(), posted(event(Space, 105.0)), Verdict::Synthetic),
        ] {
            assert_eq!(judged(&noted, last), verdict, "{noted:?} {last:?}");
        }
    }

    #[test]
    fn a_tab_and_a_mouse_down_belong_to_what_follows_them() {
        let mut press = Press::default();
        press.note(event(Tab, 104.0));
        assert_eq!(press.judge(event(Other, 104.0), 102.0), Verdict::Other);
        press.note(event(Focus, 104.001));
        assert_eq!(press.judge(event(Space, 105.0), 102.0), Verdict::FocusNotByTab);
        assert_eq!(judged(&[event(Down, 105.2)], event(Up, 105.1)), Verdict::NoMouseDown);
        assert_eq!(judged(&[event(Tab, 104.0), event(Focus, 103.9)], event(Space, 105.0)), Verdict::FocusNotByTab);
        assert_eq!(judged(&[event(Tab, 104.0), event(Focus, 104.25)], event(Space, 105.0)), Verdict::FocusNotByTab);
    }

    #[test]
    fn each_event_counts_once() {
        let mut press = Press::default();
        press.note(event(Down, 105.0));
        assert_eq!(press.judge(event(Up, 105.1), 102.0), Verdict::ByHand);
        press.note(event(Down, 105.0));
        assert_eq!(press.judge(event(Up, 105.1), 102.0), Verdict::Used);
    }
}
