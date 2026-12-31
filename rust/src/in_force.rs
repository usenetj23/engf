
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    Again,
    Saved,
    App,
    Reverted,
    Managed,
}

impl Source {
    pub fn from_code(code: u8) -> Option<Self> {
        [Self::Again, Self::Saved, Self::App, Self::Reverted, Self::Managed].get(usize::from(code)).copied()
    }

    fn is_in_force(self) -> bool {
        matches!(self, Self::Again | Self::Managed)
    }
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Way {
    pub is_strict: bool,
    pub trusts_vpn: bool,
    pub trusts_exit: bool,
    pub validates: bool,
    pub saves: bool,
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    Rejected = 0,
    RejectedFirst = 1,
    OnlyEssentials = 2,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Saved {
    Missing,
    Ready,
    KeySilent,
    KeyGone,
    Damaged,
}

impl Saved {
    pub fn from_code(code: u8) -> Self {
        [Self::Missing, Self::Ready, Self::KeySilent, Self::KeyGone].get(usize::from(code)).copied().unwrap_or(Self::Damaged)
    }
}

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Start {
    Nothing = 0,
    Main = 1,
    Copy = 2,
    WaitsSilent = 3,
    WaitsGone = 4,
    Unusable = 5,
    AsksCopy = 6,
}

impl Start {
    pub fn from_code(code: u8) -> Option<Self> {
        [Self::Nothing, Self::Main, Self::Copy, Self::WaitsSilent, Self::WaitsGone, Self::Unusable].get(usize::from(code)).copied()
    }
}

pub fn start(main: Saved, copy: Option<Saved>, was_saved: bool) -> Start {
    match (main, copy) {
        (Saved::Ready, _) => Start::Main,
        (Saved::KeySilent, _) => Start::WaitsSilent,
        (_, None) => Start::AsksCopy,
        (_, Some(Saved::Ready)) => Start::Copy,
        (_, Some(Saved::KeySilent)) => Start::WaitsSilent,
        (Saved::Missing, Some(Saved::Missing)) if !was_saved => Start::Nothing,
        (Saved::KeyGone, _) | (_, Some(Saved::KeyGone)) => Start::WaitsGone,
        _ => Start::Unusable,
    }
}

pub const VPN_DELAY: f64 = 5.0;

const CLOSE_TRIES: u32 = 30;

#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub struct InForce {
    pub has_app: bool,
    pub had_rules: bool,
    pub is_strict: bool,
    pub is_vpn_trusted: bool,
    pub is_vpn_up: bool,
    pub has_network_changed: bool,
    pub key_answers: u32,
    pub key_gone: u32,
    pub vpn_up_since: f64,
    pub network_changed_at: f64,
}

impl InForce {
    pub fn begin(&self, source: Source, exit_read_at: Option<f64>) -> Way {
        let is_from_app = source == Source::App || (self.has_app && source != Source::Saved);
        Way {
            is_strict: self.is_strict && source.is_in_force(),
            trusts_vpn: self.is_vpn_trusted,
            trusts_exit: is_from_app && exit_read_at.is_some_and(|read| !self.has_network_changed || read > self.network_changed_at),
            validates: matches!(source, Source::Again | Source::App),
            saves: matches!(source, Source::App | Source::Reverted),
        }
    }

    pub fn built(&mut self, source: Source) -> bool {
        self.is_strict = false;
        self.had_rules |= !source.is_in_force();
        self.has_app |= source == Source::App;
        !source.is_in_force()
    }

    pub fn refused(&self, is_unread: bool) -> (Refusal, bool) {
        let told = match (self.had_rules, is_unread || self.is_strict) {
            (true, _) => Refusal::Rejected,
            (false, true) => Refusal::OnlyEssentials,
            (false, false) => Refusal::RejectedFirst,
        };
        (told, is_unread && !self.had_rules)
    }

    pub fn strict(&mut self) {
        self.is_strict = true;
    }

    pub fn network_changed(&mut self, now: f64) {
        (self.has_network_changed, self.network_changed_at) = (true, now);
    }

    pub fn observe_vpn(&mut self, carries: bool, now: f64) -> bool {
        if !carries {
            self.is_vpn_up = false;
            return std::mem::take(&mut self.is_vpn_trusted);
        }
        if !self.is_vpn_up {
            (self.is_vpn_up, self.vpn_up_since) = (true, now);
        }
        self.settle_vpn(now)
    }

    pub fn settle_vpn(&mut self, now: f64) -> bool {
        let is_up_long = self.is_vpn_up && now - self.vpn_up_since >= VPN_DELAY;
        is_up_long && !std::mem::replace(&mut self.is_vpn_trusted, true)
    }

    pub fn count_anew(&mut self) {
        (self.key_answers, self.key_gone) = (0, 0);
    }

    pub fn retry(&mut self, last: Start) -> Option<u32> {
        if self.has_app {
            return None;
        }
        self.key_answers = self.key_answers.saturating_add(1);
        match last {
            Start::WaitsSilent => Some(if self.key_answers <= CLOSE_TRIES { 1 } else { 10 }),
            Start::WaitsGone => {
                self.key_gone = self.key_gone.saturating_add(1);
                (self.key_gone <= CLOSE_TRIES).then_some(1)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
