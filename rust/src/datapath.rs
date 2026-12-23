
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rest {
    Allow = 0,
    PassAndWatch = 1,
    PassAndReadAll = 2,
    Drop = 3,
}

pub fn rest(lookup: bool, awaits_proxy: bool, overdue: bool) -> Rest {
    if overdue {
        Rest::Drop
    } else if lookup {
        Rest::PassAndReadAll
    } else if awaits_proxy {
        Rest::PassAndWatch
    } else {
        Rest::Allow
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counting {
    Keep = 0,
    LetGo = 1,
    KeepAtLargestStep = 2,
}

pub fn counting(sniffing: bool, inspecting: bool, due: bool) -> Counting {
    if !due {
        Counting::Keep
    } else if inspecting {
        Counting::KeepAtLargestStep
    } else if sniffing {
        Counting::Keep
    } else {
        Counting::LetGo
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_lookups_stay_read_and_admitted_flows_stay_watched() {
        assert_eq!(rest(true, false, false), Rest::PassAndReadAll);
        assert_eq!(rest(true, true, false), Rest::PassAndReadAll);
        assert_eq!(rest(false, true, false), Rest::PassAndWatch);
        assert_eq!(rest(false, false, false), Rest::Allow);
    }

    #[test]
    fn an_admitted_flow_past_its_grace_is_dropped_not_let_out() {
        assert_eq!(rest(false, false, true), Rest::Drop);
        assert_eq!(rest(true, true, true), Rest::Drop);
    }

    #[test]
    fn a_counted_flow_leaves_at_its_age() {
        assert_eq!(counting(false, false, false), Counting::Keep);
        assert_eq!(counting(false, true, false), Counting::Keep);
        assert_eq!(counting(false, false, true), Counting::LetGo);
    }

    #[test]
    fn an_open_inspection_keeps_the_flow_past_its_age() {
        assert_eq!(counting(false, true, true), Counting::KeepAtLargestStep);
        assert_eq!(counting(true, true, true), Counting::KeepAtLargestStep);
    }

    #[test]
    fn a_name_still_read_keeps_the_flow() {
        assert_eq!(counting(true, false, true), Counting::Keep);
    }
}
