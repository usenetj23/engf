
use crate::address::Ip;
use crate::wire::Reader;

const MAGIC: u32 = 0xa1b2_c3d4;
const LONGEST_PACKET: u32 = 262_144;
const EPOCH: f64 = 978_307_200.0;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMP_V6: u8 = 58;

pub struct Flow {
    remote: Ip,
    port: u16,
    is_outgoing: bool,
    protocol: u8,
    first: f64,
    last: f64,
}

impl Flow {
    fn read(r: &mut Reader) -> Option<Option<Flow>> {
        let (remote, port, is_outgoing, protocol) = (r.bytes()?, r.u16()?, r.bool()?, r.u8()?);
        let (first, last) = (r.f64()?, r.f64()?);
        let remote = std::str::from_utf8(remote).ok().and_then(Ip::read);
        Some(remote.map(|remote| Flow { remote, port, is_outgoing, protocol, first, last }))
    }

    fn packet(&self) -> Vec<u8> {
        let is_v4 = self.remote.bytes().len() == 4;
        let ports = if self.is_outgoing { [0, self.port] } else { [self.port, 0] };
        let mut transport: Vec<u8> = ports.iter().flat_map(|port| port.to_be_bytes()).collect();
        let protocol = match self.protocol {
            ICMP => {
                transport.clear();
                if is_v4 { ICMP } else { ICMP_V6 }
            }
            UDP => {
                transport.extend_from_slice(&[0, 8, 0, 0]);
                UDP
            }
            _ => {
                transport.extend_from_slice(&[0; 8]);
                transport.extend_from_slice(&[0x50, 0, 0, 0, 0, 0, 0, 0]);
                TCP
            }
        };
        let length = |header: usize| u16::try_from(transport.len().saturating_add(header)).unwrap_or(u16::MAX).to_be_bytes();
        let mut packet = if is_v4 {
            let [high, low] = length(20);
            vec![0x45, 0, high, low, 0, 0, 0x40, 0, 64, protocol, 0, 0]
        } else {
            let [high, low] = length(0);
            vec![0x60, 0, 0, 0, high, low, protocol, 64]
        };
        let own: &[u8] = if is_v4 { &[127, 0, 0, 1] } else { &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] };
        let (source, destination) = if self.is_outgoing { (own, self.remote.bytes()) } else { (self.remote.bytes(), own) };
        packet.extend_from_slice(source);
        packet.extend_from_slice(destination);
        if is_v4 {
            let checksum = crate::ping::checksum(&packet).to_be_bytes();
            packet.iter_mut().skip(10).zip(checksum).for_each(|(byte, sum)| *byte = sum);
        }
        packet.append(&mut transport);
        packet
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn moment(seconds: f64) -> (u32, u32) {
    let value = seconds + EPOCH;
    if !value.is_finite() || value < 0.0 {
        return (0, 0);
    }
    let (mut whole, mut micro) = (value.floor(), ((value - value.floor()) * 1e6).round());
    if micro >= 1e6 {
        (whole, micro) = (whole + 1.0, micro - 1e6);
    }
    if whole < f64::from(u32::MAX) { (whole as u32, micro as u32) } else { (u32::MAX, 0) }
}

pub fn file(r: &mut Reader) -> Option<Vec<u8>> {
    let link = r.u32()?;
    let flows = r.list(Flow::read)?;
    let mut packets: Vec<(f64, Vec<u8>)> = Vec::with_capacity(flows.len().saturating_mul(2));
    for flow in flows.into_iter().flatten() {
        let packet = flow.packet();
        if flow.last - flow.first >= 1e-6 {
            packets.push((flow.last, packet.clone()));
        }
        packets.push((flow.first, packet));
    }
    packets.sort_by(|a, b| a.0.total_cmp(&b.0));
    let mut out = Vec::with_capacity(packets.len().saturating_mul(56).saturating_add(24));
    for field in [MAGIC, 0x0002_0004, 0, 0, LONGEST_PACKET, link] {
        out.extend_from_slice(&field.to_be_bytes());
    }
    for (at, packet) in packets {
        let (seconds, micro) = moment(at);
        let length = u32::try_from(packet.len()).unwrap_or(u32::MAX);
        for field in [seconds, micro, length, length] {
            out.extend_from_slice(&field.to_be_bytes());
        }
        out.extend_from_slice(&packet);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(remote: &str, protocol: u8, is_outgoing: bool) -> Flow {
        Flow { remote: Ip::read(remote).unwrap(), port: 443, is_outgoing, protocol, first: 0.0, last: 0.0 }
    }

    #[test]
    fn a_packet_is_a_header_with_the_known_values() {
        let packet = flow("1.2.3.4", TCP, true).packet();
        assert_eq!((packet.len(), &packet[..4], packet[9]), (40, &[0x45, 0, 0, 40][..], TCP));
        assert_eq!((&packet[12..20], &packet[20..24]), (&[127, 0, 0, 1, 1, 2, 3, 4][..], &[0, 0, 1, 187][..]));
        assert_eq!(crate::ping::checksum(&packet[..20]), 0);
        let incoming = flow("1.2.3.4", UDP, false).packet();
        assert_eq!((incoming.len(), &incoming[12..24]), (28, &[1, 2, 3, 4, 127, 0, 0, 1, 1, 187, 0, 0][..]));
        let wide = flow("2001:db8::1", TCP, true).packet();
        assert_eq!((wide.len(), &wide[..8], wide[23]), (60, &[0x60, 0, 0, 0, 0, 20, TCP, 64][..], 1));
        assert_eq!((flow("1.2.3.4", ICMP, true).packet().len(), flow("::2", ICMP, true).packet()[6]), (20, ICMP_V6));
    }

    #[test]
    fn a_moment_fits_the_file() {
        assert_eq!(moment(0.25), (978_307_200, 250_000));
        assert_eq!(moment(0.999_999_9), (978_307_201, 0));
        assert_eq!((moment(-1e10), moment(f64::NAN), moment(1e10)), ((0, 0), (0, 0), (u32::MAX, 0)));
    }

    #[test]
    fn a_file_is_in_the_order_of_time() {
        let mut block = Vec::new();
        block.extend_from_slice(&101_u32.to_le_bytes());
        block.extend_from_slice(&3_u32.to_le_bytes());
        for (address, first, last) in [("1.1.1.1", 5.0_f64, 9.0_f64), ("nowhere", 1.0, 2.0), ("2.2.2.2", 7.0, 7.0)] {
            block.extend_from_slice(&u32::try_from(address.len()).unwrap().to_le_bytes());
            block.extend_from_slice(address.as_bytes());
            block.extend_from_slice(&[187, 1, 1, UDP]);
            block.extend_from_slice(&first.to_le_bytes());
            block.extend_from_slice(&last.to_le_bytes());
        }
        let file = file(&mut Reader::new(&block)).unwrap();
        assert_eq!(&file[..24], [0xa1, 0xb2, 0xc3, 0xd4, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 101]);
        let seconds: Vec<u8> = file[24..].chunks(44).map(|record| record[3]).collect();
        let start = moment(0.0).0.to_be_bytes()[3];
        assert_eq!(seconds, [5, 7, 9].map(|s| start + s));
        assert!(super::file(&mut Reader::new(&block[..20])).is_none());
    }
}
