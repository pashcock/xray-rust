use std::time::Duration;

use bytes::Bytes;
use tokio::time::Instant;
use xray_tun::udp_ip::{build_udp, fragment, Reassembler, Reassembly};

fn packet(v6: bool, payload: &[u8]) -> Bytes {
    let (src, dst) = if v6 {
        ("[2001:db8::1]:12001", "[2001:db8::2]:9000")
    } else {
        ("192.0.2.1:12001", "192.0.2.2:9000")
    };
    build_udp(src.parse().unwrap(), dst.parse().unwrap(), payload).unwrap()
}

fn pieces(packet: &Bytes, id: u32) -> [Bytes; 3] {
    let mut parts = fragment(packet.clone(), 1280, id).unwrap();
    assert_eq!(parts.len(), 3);
    std::array::from_fn(|_| parts.next().unwrap())
}

fn complete(result: Reassembly, packet: &Bytes) {
    let Reassembly::Complete(actual) = result else {
        panic!("missing reassembled packet");
    };
    // The IPv4 header has a new identification and header checksum.
    let start = if packet[0] >> 4 == 4 { 12 } else { 0 };
    assert_eq!(actual[..4], packet[..4]);
    assert_eq!(actual[start..], packet[start..]);
}

#[test]
fn interleaved_datagrams_reassemble_out_of_order_with_duplicates() {
    let now = Instant::now();
    let mut rx = Reassembler::default();
    for v6 in [false, true] {
        let payload: Vec<_> = (0..3001).map(|i| (i % 251) as u8).collect();
        let a = packet(v6, &payload);
        let b = packet(v6, &[42; 3001]);
        let first = pieces(&a, 1);
        let second = pieces(&b, 2);
        for part in [&first[2], &second[1], &first[2], &second[0], &first[1]] {
            assert!(matches!(rx.process(part, now), Reassembly::Pending));
        }
        complete(rx.process(&second[2], now), &b);
        complete(rx.process(&first[0], now), &a);
        assert!(rx.deadline().is_none());
    }
}

#[test]
fn ipv6_atomic_fragment_does_not_consume_a_matching_partial_datagram() {
    let now = Instant::now();
    let mut rx = Reassembler::default();
    let original = packet(true, &[17; 3001]);
    let [first, middle, last] = pieces(&original, 123);
    assert!(matches!(rx.process(&first, now), Reassembly::Pending));

    let tiny = packet(true, b"single");
    let mut atomic = tiny[..40].to_vec();
    atomic[6] = 44;
    atomic.extend_from_slice(&[17, 0, 0, 0]);
    atomic.extend_from_slice(&123u32.to_be_bytes());
    atomic.extend_from_slice(&tiny[40..]);
    let len = (atomic.len() - 40) as u16;
    atomic[4..6].copy_from_slice(&len.to_be_bytes());
    complete(rx.process(&atomic, now), &tiny);
    assert!(matches!(rx.process(&last, now), Reassembly::Pending));
    complete(rx.process(&middle, now), &original);
}

#[test]
fn overlap_or_conflicting_end_discards_the_partial_datagram() {
    let now = Instant::now();
    let [first, middle, last] = pieces(&packet(true, &[13; 3001]), 21);
    let mut overlap = middle.to_vec();
    let offset_and_flags = u16::from_be_bytes([middle[42], middle[43]]);
    overlap[42..44].copy_from_slice(&(offset_and_flags - 8).to_be_bytes());
    let mut shorter = last[..last.len() - 1].to_vec();
    let len = (shorter.len() - 40) as u16;
    shorter[4..6].copy_from_slice(&len.to_be_bytes());

    for (start, conflict, remaining) in [
        (&first, overlap, [&middle, &last]),
        (&last, shorter, [&middle, &first]),
    ] {
        let mut rx = Reassembler::default();
        assert!(matches!(rx.process(start, now), Reassembly::Pending));
        assert!(matches!(rx.process(&conflict, now), Reassembly::Dropped));
        for part in remaining.into_iter().chain([start]) {
            assert!(matches!(rx.process(part, now), Reassembly::Dropped));
        }
    }
}

#[test]
fn invalid_ipv4_fragment_header_is_rejected_before_collection() {
    let now = Instant::now();
    let mut rx = Reassembler::default();
    let original = packet(false, &[17; 3001]);
    assert!(matches!(rx.process(&original, now), Reassembly::Pass));
    let [_, middle, _] = pieces(&original, 34);
    let mut bad = middle.to_vec();
    bad[8] ^= 1; // Change TTL without correcting the IPv4 checksum.
    assert!(matches!(rx.process(&bad, now), Reassembly::Dropped));
    assert!(rx.deadline().is_none());
}

#[test]
fn udp_checksum_covers_the_last_fragment_and_is_mandatory_for_ipv6() {
    let now = Instant::now();
    for v6 in [false, true] {
        let [first, middle, last] = pieces(&packet(v6, &[0; 3001]), 9);
        let mut rx = Reassembler::default();
        let mut corrupt = last.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(matches!(rx.process(&first, now), Reassembly::Pending));
        assert!(matches!(rx.process(&middle, now), Reassembly::Pending));
        assert!(matches!(rx.process(&corrupt, now), Reassembly::Dropped));

        let mut rx = Reassembler::default();
        let mut unchecked = first.to_vec();
        if v6 {
            // Move the checksum into a zero payload word. The one's-complement
            // sum still verifies, so this needs an explicit zero-field check.
            unchecked.copy_within(54..56, 56);
            unchecked[54..56].fill(0);
        } else {
            unchecked[26..28].fill(0);
        }
        assert!(matches!(rx.process(&middle, now), Reassembly::Pending));
        assert!(matches!(rx.process(&last, now), Reassembly::Pending));
        let result = rx.process(&unchecked, now);
        if v6 {
            assert!(matches!(result, Reassembly::Dropped));
        } else {
            assert!(matches!(result, Reassembly::Complete(_)));
        }
    }
}

#[test]
fn udp_length_must_match_the_reassembled_ip_payload_even_without_a_checksum() {
    let now = Instant::now();
    let [first, middle, last] = pieces(&packet(false, &[7; 3001]), 10);
    for declared in [3008u16, 3010] {
        let mut rx = Reassembler::default();
        let mut wrong = first.to_vec();
        wrong[24..26].copy_from_slice(&declared.to_be_bytes());
        wrong[26..28].fill(0);
        assert!(matches!(rx.process(&middle, now), Reassembly::Pending));
        assert!(matches!(rx.process(&last, now), Reassembly::Pending));
        assert!(matches!(rx.process(&wrong, now), Reassembly::Dropped));
    }
}

#[test]
fn later_fragments_do_not_extend_the_reassembly_deadline() {
    let now = Instant::now();
    let mut rx = Reassembler::default();
    let [first, middle, last] = pieces(&packet(true, &[8; 3001]), 11);
    assert!(matches!(rx.process(&last, now), Reassembly::Pending));
    let later = now + Duration::from_secs(59);
    assert!(matches!(rx.process(&first, later), Reassembly::Pending));
    let deadline = now + Duration::from_secs(60);
    assert_eq!(rx.deadline(), Some(deadline));
    rx.expire(deadline);
    assert_eq!(rx.deadline(), None);
    assert!(matches!(rx.process(&middle, deadline), Reassembly::Pending));
}
