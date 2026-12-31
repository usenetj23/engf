
use super::{End, Kind, Link, Now, Op, Part, Relay, Task, OWN};

const CHUNK: i64 = 65_536;
const LEAST_READ: i64 = 2_048;

impl Relay {
    pub(super) fn app_read(&mut self, bytes: i64, now: Now) {
        if bytes <= 0 {
            return self.tasks.push_back(Task::EndSending);
        }
        let wait = self.limiter.delay(&self.app, true, bytes, self.up, now.time);
        self.take_turn_after(wait, Part::Up);
    }

    pub(super) fn send_on(&mut self, link: &Link, task: Task) {
        if task == Task::Chunk {
            return self.ops.push_back(Op::about(Kind::SendChunk, link));
        }
        self.ops.push_back(Op::about(Kind::EndSending, link));
        self.is_sending_done = true;
        self.finish_if_both_done();
    }

    pub(super) fn sent(&mut self, is_ok: bool) {
        if is_ok { self.ops.push_back(Op::new(Kind::ReadApp)) } else { self.finish(End::Quiet, false) }
    }

    pub(super) fn read_server(&mut self) {
        let Some(link) = self.links.get(&OWN) else { return };
        let count = self.down.map_or(CHUNK, |rate| rate.checked_div(4).unwrap_or(0).clamp(LEAST_READ, CHUNK));
        self.ops.push_back(Op { count, ..Op::about(Kind::ReadServer, link) });
    }

    pub(super) fn server_read(&mut self, bytes: i64, ends: (bool, bool), now: Now) {
        self.down_ends = ends;
        if bytes <= 0 {
            return self.after_chunk();
        }
        let wait = self.limiter.delay(&self.app, false, bytes, self.down, now.time);
        self.take_turn_after(wait, Part::Down);
    }

    pub(super) fn written(&mut self, is_ok: bool) {
        if is_ok { self.after_chunk() } else { self.finish(End::Quiet, false) }
    }

    fn after_chunk(&mut self) {
        match self.down_ends {
            (_, true) => self.finish(End::Quiet, false),
            (true, false) => {
                self.ops.push_back(Op::new(Kind::EndWriting));
                self.is_receiving_done = true;
                self.finish_if_both_done();
            }
            (false, false) => self.read_server(),
        }
    }

    fn finish_if_both_done(&mut self) {
        if self.is_sending_done && self.is_receiving_done {
            self.finish(End::Quiet, false);
        }
    }
}
