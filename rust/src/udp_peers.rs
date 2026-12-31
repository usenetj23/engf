
use crate::address::Ip;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Peer {
    pub pid: i32,
    pub address: Ip,
    pub port: u16,
}

#[derive(Clone, Debug)]
pub struct UdpPeers {
    last_sent: HashMap<Peer, f64>,
    sent: Vec<(Peer, f64)>,
    next: usize,
    lifetime: f64,
    capacity: usize,
}

impl UdpPeers {
    pub fn new(lifetime: f64, capacity: usize) -> Self {
        Self { last_sent: HashMap::new(), sent: Vec::new(), next: 0, lifetime, capacity: capacity.max(1) }
    }

    pub fn len(&self) -> usize {
        self.last_sent.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last_sent.is_empty()
    }

    pub fn note(&mut self, peer: Peer, now: f64) {
        self.last_sent.insert(peer, now);
        self.sent.push((peer, now));
        while let Some((oldest, at)) = self.sent.get(self.next).copied() {
            if self.last_sent.len() <= self.capacity && now - at <= self.lifetime {
                break;
            }
            self.next = self.next.saturating_add(1);
            if self.last_sent.get(&oldest) == Some(&at) {
                self.last_sent.remove(&oldest);
            }
        }
        self.tidy();
    }

    pub fn is_reply(&self, peer: Peer, now: f64) -> bool {
        self.last_sent.get(&peer).is_some_and(|at| now - at <= self.lifetime)
    }

    fn tidy(&mut self) {
        let waiting = self.sent.len().saturating_sub(self.next);
        let most = self.capacity.max(256).saturating_mul(4);
        if waiting > most {
            let last_sent = &self.last_sent;
            let kept: Vec<(Peer, f64)> = self.sent.iter().skip(self.next).filter(|(peer, at)| last_sent.get(peer) == Some(at)).copied().collect();
            self.sent = kept;
            self.next = 0;
        } else if self.next > 1024 {
            self.sent.drain(..self.next);
            self.next = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: i32, address: &str) -> Peer {
        Peer { pid, address: Ip::read(address).unwrap(), port: 443 }
    }

    #[test]
    fn a_reply_comes_from_where_the_process_sent() {
        let mut peers = UdpPeers::new(300.0, 8192);
        peers.note(peer(42, "2404:6800:4005:806::200e"), 0.0);
        assert!(peers.is_reply(peer(42, "2404:6800:4005:806:0:0:0:200e"), 300.0));
        assert!(!peers.is_reply(peer(42, "2404:6800:4005:806::200e"), 301.0));
        assert!(!peers.is_reply(peer(43, "2404:6800:4005:806::200e"), 1.0));
    }

    #[test]
    fn the_oldest_go_past_the_capacity() {
        let mut peers = UdpPeers::new(3600.0, 2);
        for (index, address) in ["10.0.0.1", "10.0.0.2", "10.0.0.3"].into_iter().enumerate() {
            peers.note(peer(1, address), index as f64);
        }
        assert_eq!(peers.len(), 2);
        assert!(!peers.is_reply(peer(1, "10.0.0.1"), 3.0));
        assert!(peers.is_reply(peer(1, "10.0.0.3"), 3.0));
    }

    #[test]
    fn the_list_stays_small_when_the_same_peers_repeat() {
        let mut peers = UdpPeers::new(300.0, 8);
        for step in 0..10_000 {
            peers.note(peer(1, "10.0.0.1"), f64::from(step) * 0.001);
        }
        assert!(peers.sent.len() <= 1100);
        assert_eq!(peers.len(), 1);
    }
}
