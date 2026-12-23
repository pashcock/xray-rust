//! UDP at a local IP endpoint. Each interface owns its reassembly state.
//! Only IPv4 without options and IPv6 with Fragment directly before UDP
//! enter the collector. The caller retains its policy for other protocols.

mod emit;

use std::collections::VecDeque;
use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;

pub use emit::{build_udp, fragment, Fragments};

const MAX_SETS: usize = 64;
const MAX_BYTES: usize = 512 * 1024;
const MAX_PARTS: usize = 128;
const LIFETIME: Duration = Duration::from_secs(60);

/// Only a complete, validated datagram may enter the ordinary UDP path.
#[derive(Debug, PartialEq, Eq)]
pub enum Reassembly {
    /// Not a UDP fragment. Process the original packet normally.
    Pass,
    Pending,
    Dropped,
    /// An IP packet with the fragmentation fields removed and lengths fixed.
    Complete(Bytes),
}

/// The interface and protocol (UDP) are implicit in the table.
#[derive(Debug, PartialEq, Eq)]
enum Key {
    V4([u8; 8], u16),
    V6([u8; 32], u32),
}

struct Piece<'a> {
    key: Key,
    header: &'a [u8],
    offset: usize,
    more: bool,
    data: &'a [u8],
}

fn word(bytes: &[u8], at: usize) -> usize {
    usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
}

impl<'a> Piece<'a> {
    fn parse(packet: &'a [u8]) -> Result<Self, Reassembly> {
        let piece = match packet.first().map(|b| b >> 4) {
            Some(4) if packet.len() >= 20 && packet[9] == 17 && word(packet, 6) & 0x3fff != 0 => {
                let field = word(packet, 6);
                if packet[0] != 0x45 || field & 0xc000 != 0 || emit::checksum(&packet[..20]) != 0 {
                    return Err(Reassembly::Dropped);
                }
                Self {
                    key: Key::V4(packet[12..20].try_into().unwrap(), word(packet, 4) as u16),
                    header: &packet[..20],
                    offset: (field & 0x1fff) * 8,
                    more: field & 0x2000 != 0,
                    data: packet.get(20..word(packet, 2)).ok_or(Reassembly::Dropped)?,
                }
            }
            Some(6) if packet.len() >= 41 && packet[6] == 44 && packet[40] == 17 => {
                let data = packet
                    .get(48..40 + word(packet, 4))
                    .ok_or(Reassembly::Dropped)?;
                let field = word(packet, 42);
                Self {
                    key: Key::V6(
                        packet[8..40].try_into().unwrap(),
                        u32::from_be_bytes(packet[44..48].try_into().unwrap()),
                    ),
                    header: &packet[..40],
                    offset: field & 0xfff8,
                    more: field & 1 != 0,
                    data,
                }
            }
            _ => return Err(Reassembly::Pass),
        };
        let limit = if matches!(piece.key, Key::V4(..)) {
            65535 - 20
        } else {
            65535
        };
        if piece.data.is_empty()
            || piece.offset + piece.data.len() > limit
            || piece.more && !piece.data.len().is_multiple_of(8)
            || piece.offset == 0 && piece.data.len() < 8
        {
            return Err(Reassembly::Dropped);
        }
        Ok(piece)
    }
}

#[derive(Debug, Default)]
struct Datagram {
    // Sparse fragments never allocate the space before their offset.
    parts: Vec<(usize, Box<[u8]>)>,
    header: Option<Box<[u8]>>,
    // Piece::parse bounds every end offset by the 16-bit IP length.
    last: Option<u16>,
    progress: u32,
    bytes: usize,
}

impl Datagram {
    // Reject duplicates and conflicting ranges before any other set can
    // be displaced. An exact duplicate makes no progress.
    fn position(&self, p: &Piece<'_>) -> Result<usize, Reassembly> {
        let end = p.offset + p.data.len();
        let index = self.parts.partition_point(|(offset, _)| *offset < p.offset);
        if let Some((offset, bytes)) = self.parts.get(index) {
            let was_final = self.last.map(usize::from) == Some(*offset + bytes.len());
            if *offset == p.offset && bytes.as_ref() == p.data && p.more != was_final {
                return Err(Reassembly::Pending);
            }
            if *offset < end || !p.more {
                return Err(Reassembly::Dropped);
            }
        }
        if index > 0 {
            let (offset, data) = &self.parts[index - 1];
            if offset + data.len() > p.offset {
                return Err(Reassembly::Dropped);
            }
        }
        if self.parts.len() >= MAX_PARTS
            || self
                .last
                .is_some_and(|last| !p.more || end >= usize::from(last))
        {
            return Err(Reassembly::Dropped);
        }
        let first = if p.offset == 0 {
            Some(p.data)
        } else {
            self.header.as_ref().map(|_| self.parts[0].1.as_ref())
        };
        if let Some(first) = first {
            let declared = word(first, 4);
            let final_end = if p.more {
                self.last.map(usize::from)
            } else {
                Some(end)
            };
            let furthest = self
                .parts
                .last()
                .map_or(end, |(start, data)| end.max(start + data.len()));
            if final_end.map_or(furthest >= declared, |last| last != declared)
                || matches!(p.key, Key::V4(..)) && declared > 65535 - 20
            {
                return Err(Reassembly::Dropped);
            }
        }
        Ok(index)
    }

    fn insert(&mut self, p: &Piece<'_>, index: usize) -> Reassembly {
        if p.offset == 0 {
            self.header = Some(p.header.into());
        }
        if !p.more {
            self.last = Some((p.offset + p.data.len()) as u16);
        }
        self.parts.insert(index, (p.offset, p.data.into()));
        self.bytes += p.data.len();
        // Disjoint, nonempty ranges covering as many bytes as the terminal
        // offset must cover [0, end) with no gaps.
        if self.last.map(usize::from) != Some(self.bytes) {
            return Reassembly::Pending;
        }
        self.finish()
    }

    fn finish(&self) -> Reassembly {
        let header = self.header.as_deref().expect("coverage starts at zero");
        let mut packet = Vec::with_capacity(header.len() + self.bytes);
        packet.extend_from_slice(header);
        for (_, data) in &self.parts {
            packet.extend_from_slice(data);
        }
        let (ip, udp) = packet.split_at_mut(header.len());
        let addresses = if header.len() == 20 {
            ip[2..4].copy_from_slice(&((20 + self.bytes) as u16).to_be_bytes());
            ip[6..8].fill(0);
            ip[10..12].fill(0);
            let sum = emit::checksum(ip);
            ip[10..12].copy_from_slice(&sum.to_be_bytes());
            &ip[12..20]
        } else {
            ip[4..6].copy_from_slice(&(self.bytes as u16).to_be_bytes());
            ip[6] = 17;
            &ip[8..40]
        };
        let valid = if word(udp, 6) == 0 {
            header.len() == 20
        } else {
            emit::udp_checksum(addresses, udp) == 0
        };
        if valid {
            Reassembly::Complete(packet.into())
        } else {
            Reassembly::Dropped
        }
    }
}

#[derive(Debug)]
struct Entry {
    key: Key,
    until: Instant,
    // A conflicting set releases the bytes immediately. Keep its key until
    // expiry so the remaining fragments cannot resurrect the datagram.
    datagram: Option<Datagram>,
}

/// Bounded, per-interface reassembly. Deadlines run from the first observed
/// fragment and never slide when later fragments arrive.
#[derive(Debug, Default)]
pub struct Reassembler {
    entries: VecDeque<Entry>,
    // The global payload budget is 512 KiB. Share one 64-bit word with
    // a serial so fragments arriving on the same clock tick stay ordered.
    bytes: u32,
    progress: u32,
}

impl Reassembler {
    pub fn deadline(&self) -> Option<Instant> {
        self.entries.front().map(|entry| entry.until)
    }

    pub fn expire(&mut self, now: Instant) {
        while self.deadline().is_some_and(|until| until <= now) {
            if let Some(data) = self.entries.pop_front().unwrap().datagram {
                self.bytes -= data.bytes as u32;
            }
        }
    }

    // The deque stays in expiry order. Scan only under pressure. The
    // current set is being updated and poisoned keys must live until expiry.
    fn make_room(&mut self, current: &mut Option<usize>, added: usize) -> bool {
        while (current.is_none() && self.entries.len() >= MAX_SETS)
            || self.bytes as usize + added > MAX_BYTES
        {
            let victim = self
                .entries
                .iter()
                .enumerate()
                .filter_map(|(i, entry)| {
                    let data = entry.datagram.as_ref()?;
                    Some((self.progress.wrapping_sub(data.progress), i))
                })
                .max_by_key(|&(age, _)| age);
            let Some((_, i)) = victim else { return false };
            let data = self.entries.remove(i).unwrap().datagram.unwrap();
            self.bytes -= data.bytes as u32;
            if let Some(index) = current {
                if i < *index {
                    *index -= 1;
                }
            }
        }
        true
    }

    /// The caller supplies its monotonic clock and schedules idle expiry at
    /// [Self::deadline]. No state or packet copy for ordinary traffic.
    pub fn process(&mut self, packet: &[u8], now: Instant) -> Reassembly {
        let p = match Piece::parse(packet) {
            Ok(p) => p,
            Err(outcome) => return outcome,
        };
        // An IPv6 atomic fragment is independent, even when its ID collides
        // with a fragmented datagram already in flight (RFC 6946).
        if p.offset == 0 && !p.more {
            let mut data = Datagram::default();
            return match data.position(&p) {
                Ok(at) => data.insert(&p, at),
                Err(result) => result,
            };
        }
        self.expire(now);
        let mut index = self.entries.iter().position(|entry| entry.key == p.key);
        let mut data = match index {
            Some(i) => match self.entries[i].datagram.take() {
                Some(data) => data,
                None => return Reassembly::Dropped,
            },
            None => Datagram::default(),
        };
        let previous = data.bytes;
        let result = match data.position(&p) {
            Ok(at) => {
                if !self.make_room(&mut index, p.data.len()) {
                    // Only a new key can be refused: one set fits by itself.
                    debug_assert!(index.is_none());
                    return Reassembly::Dropped;
                }
                self.progress = self.progress.wrapping_add(1);
                data.progress = self.progress;
                data.insert(&p, at)
            }
            Err(result) => result,
        };
        self.bytes -= previous as u32;
        if matches!(result, Reassembly::Complete(_)) {
            if let Some(i) = index {
                self.entries.remove(i);
            }
        } else {
            let datagram = (result == Reassembly::Pending).then_some(data);
            if let Some(data) = &datagram {
                self.bytes += data.bytes as u32;
            }
            if let Some(i) = index {
                self.entries[i].datagram = datagram;
            } else if self.entries.len() < MAX_SETS {
                self.entries.push_back(Entry {
                    key: p.key,
                    until: now + LIFETIME,
                    datagram,
                });
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(id: u32, chunk: usize) -> Bytes {
        let packet = build_udp(
            "[fd00::1]:1000".parse().unwrap(),
            "[fd00::2]:2000".parse().unwrap(),
            &vec![7; chunk + 8],
        )
        .unwrap();
        fragment(packet, chunk + 48, id).unwrap().next().unwrap()
    }

    #[test]
    fn new_progress_protects_a_set_but_duplicates_do_not() {
        let now = Instant::now();
        let mut rx = Reassembler {
            progress: u32::MAX - 2,
            ..Default::default()
        };
        let packet = build_udp(
            "[fd00::1]:1000".parse().unwrap(),
            "[fd00::2]:2000".parse().unwrap(),
            &[7; 3000],
        )
        .unwrap();
        let mut active = fragment(packet.clone(), 1328, 0).unwrap();
        assert_eq!(
            rx.process(&active.next().unwrap(), now),
            Reassembly::Pending
        );
        for id in 1..MAX_SETS {
            assert_eq!(
                rx.process(&first(id as u32, 1280), now),
                Reassembly::Pending
            );
        }
        let later = now + Duration::from_secs(30);
        assert_eq!(
            rx.process(&active.next().unwrap(), later),
            Reassembly::Pending
        );
        assert_eq!(rx.process(&first(1, 1280), later), Reassembly::Pending);
        assert_eq!(rx.process(&first(90, 1280), later), Reassembly::Pending);
        assert_eq!(rx.deadline(), Some(now + LIFETIME));
        assert!(!rx
            .entries
            .iter()
            .any(|entry| matches!(entry.key, Key::V6(_, 1))));
        assert_eq!(
            rx.process(&active.next().unwrap(), later),
            Reassembly::Complete(packet)
        );
        rx.expire(now + LIFETIME);
        assert_eq!(rx.entries.len(), 1);
        assert_eq!(rx.bytes, 1280);
    }

    #[test]
    fn pressure_preserves_poisoned_keys_and_refuses_invalid_new_pieces() {
        let now = Instant::now();
        let mut rx = Reassembler::default();
        for id in 0..MAX_SETS as u32 {
            assert_eq!(rx.process(&first(id, 1280), now), Reassembly::Pending);
            let mut conflict = first(id, 1280).to_vec();
            conflict[56] ^= 1;
            assert_eq!(rx.process(&conflict, now), Reassembly::Dropped);
        }
        assert_eq!(rx.bytes, 0);
        assert_eq!(rx.process(&first(100, 1280), now), Reassembly::Dropped);
        assert_eq!(rx.process(&first(0, 1280), now), Reassembly::Dropped);
        assert_eq!(
            rx.process(&first(100, 1280), now + LIFETIME),
            Reassembly::Pending
        );
    }

    #[test]
    fn byte_pressure_makes_room_for_a_continuation_without_evicting_it() {
        let now = Instant::now();
        let mut rx = Reassembler::default();
        let packet = build_udp(
            "[fd00::1]:1000".parse().unwrap(),
            "[fd00::2]:2000".parse().unwrap(),
            &[7; 24000],
        )
        .unwrap();
        let mut active = fragment(packet.clone(), 8240, 80).unwrap();
        for id in 0..63 {
            assert_eq!(rx.process(&first(id, 8192), now), Reassembly::Pending);
        }
        assert_eq!(
            rx.process(&active.next().unwrap(), now),
            Reassembly::Pending
        );
        let mut malformed = first(100, 8192).to_vec();
        malformed[52..54].fill(0);
        assert_eq!(rx.process(&malformed, now), Reassembly::Dropped);
        assert_eq!(rx.bytes as usize, MAX_BYTES);
        assert_eq!(
            rx.process(&active.next().unwrap(), now),
            Reassembly::Pending
        );
        assert_eq!(rx.bytes as usize, MAX_BYTES);
        assert_eq!(
            rx.process(&active.next().unwrap(), now),
            Reassembly::Complete(packet)
        );
        assert_eq!(rx.bytes, 61 * 8192);
    }

    #[test]
    fn reassembly_bounds_payload_bytes_and_keys_independently() {
        let now = Instant::now();
        for (limit, chunk) in [(MAX_SETS, 1280), (MAX_BYTES / 32768, 32768)] {
            let mut rx = Reassembler::default();
            for id in 0..limit {
                assert_eq!(
                    rx.process(&first(id as u32, chunk), now),
                    Reassembly::Pending
                );
            }
            assert_eq!(rx.process(&first(0, chunk), now), Reassembly::Pending);
            let other = first(limit as u32, chunk);
            assert_eq!(rx.process(&other, now), Reassembly::Pending);
            assert_eq!(rx.bytes as usize, limit * chunk);
            assert_eq!(rx.entries.len(), limit);
            // An overlap at the byte ceiling must still invalidate the set.
            let mut conflict = first(1, chunk).to_vec();
            conflict[56] ^= 1;
            assert_eq!(rx.process(&conflict, now), Reassembly::Dropped);
            assert_eq!(rx.bytes as usize, (limit - 1) * chunk);
            rx.expire(now + LIFETIME);
            assert_eq!(rx.bytes, 0);
            assert!(rx.deadline().is_none());
            assert_eq!(rx.process(&other, now + LIFETIME), Reassembly::Pending);
        }
    }

    #[test]
    fn tiny_fragments_cannot_exhaust_bookkeeping() {
        let packet = build_udp(
            "[fd00::1]:1000".parse().unwrap(),
            "[fd00::2]:2000".parse().unwrap(),
            &[7; 8 * MAX_PARTS],
        )
        .unwrap();
        let mut parts = fragment(packet, 56, 1).unwrap();
        let mut rx = Reassembler::default();
        let now = Instant::now();
        for part in parts.by_ref().take(MAX_PARTS) {
            assert_eq!(rx.process(&part, now), Reassembly::Pending);
        }
        assert_eq!(rx.process(&parts.next().unwrap(), now), Reassembly::Dropped);
        assert_eq!(rx.bytes, 0);
    }
}
