//! Source fragmentation of locally generated UDP datagrams.

use std::net::SocketAddr;

use bytes::Bytes;

const IPV4: usize = 20;
const IPV6: usize = 40;
const UDP: u8 = 17;
const FRAGMENT: u8 = 44;

fn sum(data: &[u8]) -> u32 {
    let mut pairs = data.chunks_exact(2);
    let mut sum = 0;
    for pair in &mut pairs {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&high) = pairs.remainder().first() {
        sum += u32::from(high) << 8;
    }
    sum
}

fn finish(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(super) fn checksum(data: &[u8]) -> u16 {
    finish(sum(data))
}

/// Both pseudoheaders contribute the address pair, the protocol and the UDP
/// length. The extra words of the IPv6 pseudoheader are zero for these sizes.
pub(super) fn udp_checksum(addresses: &[u8], udp: &[u8]) -> u16 {
    finish(sum(addresses) + u32::from(UDP) + udp.len() as u32 + sum(udp))
}

fn set_ipv4_checksum(header: &mut [u8]) {
    header[10..12].fill(0);
    let check = checksum(header);
    header[10..12].copy_from_slice(&check.to_be_bytes());
}

/// Build one UDP datagram with its checksum over the entire message. The
/// caller may then fragment the resulting packet at its local IP interface.
pub fn build_udp(source: SocketAddr, destination: SocketAddr, payload: &[u8]) -> Option<Bytes> {
    let udp_len = u16::try_from(payload.len()).ok()?.checked_add(8)?;
    let (mut packet, header, addresses) = match (source, destination) {
        (SocketAddr::V4(src), SocketAddr::V4(dst)) => {
            let len = udp_len.checked_add(IPV4 as u16)?;
            let mut packet = vec![0; usize::from(len)];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&len.to_be_bytes());
            packet[8] = 64;
            packet[9] = UDP;
            packet[12..16].copy_from_slice(&src.ip().octets());
            packet[16..20].copy_from_slice(&dst.ip().octets());
            set_ipv4_checksum(&mut packet[..IPV4]);
            (packet, IPV4, 12..20)
        }
        (SocketAddr::V6(src), SocketAddr::V6(dst)) => {
            let mut packet = vec![0; IPV6 + usize::from(udp_len)];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&udp_len.to_be_bytes());
            packet[6] = UDP;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&src.ip().octets());
            packet[24..40].copy_from_slice(&dst.ip().octets());
            (packet, IPV6, 8..40)
        }
        _ => return None,
    };
    let (ip, udp) = packet.split_at_mut(header);
    udp[..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[8..].copy_from_slice(payload);
    let check = udp_checksum(&ip[addresses], udp);
    let wire = if check == 0 { u16::MAX } else { check };
    udp[6..8].copy_from_slice(&wire.to_be_bytes());
    Some(packet.into())
}

/// A packet that fits passes through unchanged. Otherwise emit the fragments
/// one by one so that a full output queue only needs to retain one datagram.
/// Only plain, locally built UDP packets are accepted. The caller supplies
/// an identification value for this datagram (low 16 bits for IPv4).
pub fn fragment(packet: Bytes, mtu: usize, id: u32) -> Option<Fragments> {
    let header = match packet.first()? >> 4 {
        4 if packet.len() >= IPV4 + 8
            && packet[0] == 0x45
            && packet[9] == UDP
            && usize::from(u16::from_be_bytes([packet[2], packet[3]])) == packet.len()
            && packet[6] & !0x40 == 0
            && packet[7] == 0
            && (packet[6] == 0 || packet.len() <= mtu) =>
        {
            IPV4
        }
        6 if packet.len() >= IPV6 + 8
            && packet[6] == UDP
            && usize::from(u16::from_be_bytes([packet[4], packet[5]])) == packet.len() - IPV6
            && packet[IPV6 + 6..IPV6 + 8] != [0, 0] =>
        {
            IPV6
        }
        _ => return None,
    };
    let udp_len = u16::from_be_bytes([packet[header + 4], packet[header + 5]]);
    if usize::from(udp_len) != packet.len() - header {
        return None;
    }
    let (header, room) = if packet.len() <= mtu {
        (0, mtu)
    } else {
        let room = mtu.checked_sub(if header == IPV4 { IPV4 } else { IPV6 + 8 })?;
        if room < 8 {
            return None;
        }
        (header, room)
    };
    Some(Fragments {
        packet,
        header,
        room,
        id,
        offset: 0,
    })
}

#[derive(Debug)]
pub struct Fragments {
    packet: Bytes,
    /// Zero for a packet that passes through intact.
    header: usize,
    room: usize,
    id: u32,
    /// Byte offset in the original UDP message.
    offset: usize,
}

impl Iterator for Fragments {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        if self.header == 0 {
            return (!self.packet.is_empty()).then(|| std::mem::take(&mut self.packet));
        }
        let remaining = &self.packet[self.header + self.offset..];
        if remaining.is_empty() {
            return None;
        }
        let more = remaining.len() > self.room;
        let len = if more {
            self.room & !7
        } else {
            remaining.len()
        };
        let mut out = if self.header == IPV4 {
            let mut out = Vec::with_capacity(IPV4 + len);
            out.extend_from_slice(&self.packet[..IPV4]);
            out[2..4].copy_from_slice(&((IPV4 + len) as u16).to_be_bytes());
            out[4..6].copy_from_slice(&(self.id as u16).to_be_bytes());
            let field = (self.offset / 8) as u16 | if more { 0x2000 } else { 0 };
            out[6..8].copy_from_slice(&field.to_be_bytes());
            set_ipv4_checksum(&mut out);
            out
        } else {
            let mut out = Vec::with_capacity(IPV6 + 8 + len);
            out.extend_from_slice(&self.packet[..IPV6]);
            out[4..6].copy_from_slice(&((8 + len) as u16).to_be_bytes());
            out[6] = FRAGMENT;
            out.extend_from_slice(&[UDP, 0]);
            // IPv6 places the offset in the high 13 bits of this field.
            let field = self.offset as u16 | u16::from(more);
            out.extend_from_slice(&field.to_be_bytes());
            out.extend_from_slice(&self.id.to_be_bytes());
            out
        };
        out.extend_from_slice(&remaining[..len]);
        self.offset += len;
        Some(out.into())
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        let remaining = self.packet.len() - self.header - self.offset;
        let count = if remaining <= self.room {
            usize::from(remaining != 0)
        } else {
            // Only the last fragment can use a non-aligned MTU in full.
            1 + (remaining - self.room).div_ceil(self.room & !7)
        };
        (count, Some(count))
    }
}

impl ExactSizeIterator for Fragments {}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(v6: bool, payload: &[u8]) -> Bytes {
        let (src, dst) = if v6 {
            ("[2001:db8::1]:1234", "[2001:db8::2]:5678")
        } else {
            ("192.0.2.1:1234", "198.51.100.2:5678")
        };
        build_udp(src.parse().unwrap(), dst.parse().unwrap(), payload).unwrap()
    }

    #[test]
    fn udp_checksums_include_the_pseudoheader_and_odd_byte() {
        for (v6, header, expected, zero) in [
            (false, IPV4, 0xb4ca_u16, 0xf8a2_u16),
            (true, IPV6, 0x458d, 0x8965),
        ] {
            let p = packet(v6, b"hello");
            assert_eq!(p[header + 6..header + 8], expected.to_be_bytes());
            let p = packet(v6, &zero.to_be_bytes());
            assert_eq!(p[header + 6..header + 8], [0xff, 0xff]);
        }
    }

    #[test]
    fn udp_fragment_headers_and_lengths_match_the_original_datagram() {
        const ID: u32 = 0x1234_abcd;
        // The last fragment can use the whole MTU even when the preceding
        // fragments had to leave a few bytes unused for alignment.
        for (v6, header, wire_header) in [(false, IPV4, IPV4), (true, IPV6, IPV6 + 8)] {
            for mtu in [1280, 1420, 1501] {
                let room = mtu - wire_header;
                let aligned = room & !7;
                for payload_len in [
                    mtu - header - 8,
                    mtu - header - 7,
                    aligned + room - 8,
                    3000,
                    if v6 { 65_527 } else { 65_507 },
                ] {
                    let payload: Vec<u8> = (0..payload_len).map(|i| i as u8).collect();
                    let original = packet(v6, &payload);
                    let mut fragments = fragment(original.clone(), mtu, ID).unwrap();
                    if original.len() == mtu {
                        assert_eq!(fragments.len(), 1);
                        let only = fragments.next().unwrap();
                        assert_eq!(only.as_ptr(), original.as_ptr());
                        assert_eq!(only, original);
                    } else {
                        let mut offset = 0;
                        let count = fragments.len();
                        if payload_len == aligned + room - 8 {
                            assert_eq!(count, 2);
                        }
                        for i in 0..count {
                            assert_eq!(fragments.len(), count - i);
                            let p = fragments.next().unwrap();
                            assert!(p.len() <= mtu);
                            let more = i + 1 < count;
                            if more {
                                assert_eq!(p.len(), wire_header + aligned);
                            }
                            if v6 {
                                assert_eq!(&p[8..40], &original[8..40]);
                                assert_eq!(p[4..6], ((p.len() - IPV6) as u16).to_be_bytes());
                                assert_eq!(p[6], 44);
                                assert_eq!(&p[40..42], &[17, 0]);
                                let field = u16::from_be_bytes([p[42], p[43]]);
                                assert_eq!(usize::from(field & !7), offset);
                                assert_eq!(field & 7, u16::from(more));
                                assert_eq!(p[44..48], ID.to_be_bytes());
                            } else {
                                assert_eq!(&p[12..20], &original[12..20]);
                                assert_eq!(p[2..4], (p.len() as u16).to_be_bytes());
                                assert_eq!(p[4..6], [0xab, 0xcd]);
                                let field = u16::from_be_bytes([p[6], p[7]]);
                                assert_eq!(usize::from(field & 0x1fff) * 8, offset);
                                assert_eq!(field >> 13, u16::from(more));
                                assert_eq!(checksum(&p[..IPV4]), 0);
                            }
                            let data = &p[wire_header..];
                            let start = header + offset;
                            assert_eq!(data, &original[start..start + data.len()]);
                            offset += data.len();
                        }
                        assert_eq!(offset, original.len() - header);
                    }
                    assert_eq!(fragments.len(), 0);
                    assert!(fragments.next().is_none());
                }
            }
        }
    }

    #[test]
    fn no_refragmentation_or_fragmentation_against_df() {
        let mut df = packet(false, &[0; 1500]).to_vec();
        df[6] = 0x40;
        set_ipv4_checksum(&mut df[..IPV4]);
        let df = Bytes::from(df);
        assert!(fragment(df.clone(), 1500, 1).is_none());
        assert_eq!(fragment(df.clone(), df.len(), 1).unwrap().next(), Some(df));
        for v6 in [false, true] {
            let p = packet(v6, &[0; 3000]);
            assert!(fragment(p.clone(), 0, 1).is_none());
            assert!(fragment(p.clone(), if v6 { 55 } else { 27 }, 1).is_none());
            for part in fragment(p, 1500, 1).unwrap() {
                assert!(fragment(part, 1500, 2).is_none());
            }
        }
    }
}
