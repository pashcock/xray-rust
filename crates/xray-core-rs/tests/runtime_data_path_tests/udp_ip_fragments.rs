use super::*;
use xray_core_rs::{TunAdmissionPolicy, TunFlow};
use xray_tun::udp_ip::{build_udp, fragment};

const MTU: usize = 1500;

async fn endpoints(ipv6: bool) -> (SocketAddr, UdpSocket) {
    let (client, host) = if ipv6 {
        ("[fd00:7872::2]:49152", IpAddr::V6(Ipv6Addr::LOCALHOST))
    } else {
        ("10.10.0.2:49152", IpAddr::V4(Ipv4Addr::LOCALHOST))
    };
    (
        client.parse().unwrap(),
        UdpSocket::bind((host, 0)).await.unwrap(),
    )
}

// Inspect the IP headers and reconstruct the UDP bytes independently of
// the receiver in the core. A second UDP header at a split is an error.
async fn check_reply(tun: &TunEndpoint, src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> usize {
    let mut udp = Vec::new();
    let mut id = None;
    let mut count = 0;
    loop {
        let packet = tun.poll_outbound().await.unwrap();
        count += 1;
        assert!(packet.len() <= MTU);
        let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
        let (offset, more, identifier, data) = match (src.ip(), dst.ip()) {
            (IpAddr::V4(from), IpAddr::V4(to)) => {
                assert_eq!(packet[0], 0x45);
                assert_eq!(usize::from(word(2)), packet.len());
                assert_eq!(packet[9], UDP_PROTOCOL);
                assert_eq!(packet[12..16], from.octets());
                assert_eq!(packet[16..20], to.octets());
                assert_eq!(internet_checksum(&packet[..20]), 0);
                let flags = word(6);
                if flags & 0x3fff != 0 {
                    assert_eq!(flags & 0xc000, 0);
                }
                (
                    8 * (flags & 0x1fff),
                    flags & 0x2000 != 0,
                    u32::from(word(4)),
                    &packet[20..],
                )
            }
            (IpAddr::V6(from), IpAddr::V6(to)) => {
                assert_eq!(packet[0] >> 4, 6);
                assert_eq!(usize::from(word(4)) + 40, packet.len());
                assert_eq!(packet[8..24], from.octets());
                assert_eq!(packet[24..40], to.octets());
                if packet[6] == UDP_PROTOCOL {
                    (0, false, 0, &packet[40..])
                } else {
                    assert_eq!(packet[6], 44);
                    assert_eq!(packet[40..42], [UDP_PROTOCOL, 0]);
                    let flags = word(42);
                    assert_eq!(flags & 6, 0);
                    let id = u32::from_be_bytes(packet[44..48].try_into().unwrap());
                    (flags & !7, flags & 1 != 0, id, &packet[48..])
                }
            }
            _ => unreachable!(),
        };
        assert_eq!(*id.get_or_insert(identifier), identifier);
        assert_eq!(usize::from(offset), udp.len());
        assert!(!data.is_empty());
        udp.extend_from_slice(data);
        if !more {
            break;
        }
        assert_eq!(data.len() % 8, 0);
    }
    assert_eq!(udp[..2], src.port().to_be_bytes());
    assert_eq!(udp[2..4], dst.port().to_be_bytes());
    assert_eq!(udp[4..6], (udp.len() as u16).to_be_bytes());
    assert_ne!(udp[6..8], [0, 0]);
    match (src.ip(), dst.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => assert_eq!(ipv4_udp_checksum(from, to, &udp), 0),
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            assert_eq!(ipv6_transport_checksum(from, to, UDP_PROTOCOL, &udp), 0);
        }
        _ => unreachable!(),
    }
    assert_eq!(&udp[8..], payload);
    count
}

#[tokio::test]
async fn out_of_order_udp_fragments_round_trip_as_one_datagram() {
    for ipv6 in [false, true] {
        let (client, server) = endpoints(ipv6).await;
        // The independent echo socket must also be able to send 20,000 bytes.
        #[cfg(target_vendor = "apple")]
        socket2::SockRef::from(&server)
            .set_send_buffer_size(64 * 1024)
            .unwrap();
        let target = server.local_addr().unwrap();
        let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
        core.start().await.unwrap();
        let tun = core.tun();
        assert_eq!(tun.mtu(), MTU);
        timeout(Duration::from_secs(3), async {
            let payload: Vec<_> = (0..20_000).map(|i| (i % 251) as u8).collect();
            // Corrupt only the final fragment. The full UDP checksum must
            // reject this set before it reaches Freedom.
            let request = build_udp(client, target, &payload[..3000]).unwrap();
            let mut bad = fragment(request, MTU, 1).unwrap().collect::<Vec<_>>();
            let mut last = bad.pop().unwrap().to_vec();
            *last.last_mut().unwrap() ^= 1;
            bad.push(Bytes::from(last));
            for part in bad {
                tun.push_inbound(part).await.unwrap();
            }
            let limit = MTU - if ipv6 { 48 } else { 28 };
            let mut total = 0;
            let mut first_peer = None;
            let mut data = vec![0; payload.len()];
            for (id, len, count) in [
                (2, 3000, 3),
                (3, limit, 1),
                (4, limit + 1, 2),
                (5, 20_000, 14),
                (6, 4, 1),
            ] {
                let expected = &payload[..len];
                let request = build_udp(client, target, expected).unwrap();
                let parts = fragment(request, MTU, id).unwrap().collect::<Vec<_>>();
                assert_eq!(parts.len(), count);
                for part in parts.into_iter().rev() {
                    tun.push_inbound(part).await.unwrap();
                }
                let (n, peer) = server.recv_from(&mut data).await.unwrap();
                assert_eq!(*first_peer.get_or_insert(peer), peer);
                assert_eq!(&data[..n], expected);
                server.send_to(&data[..n], peer).await.unwrap();
                assert_eq!(check_reply(tun, target, client, expected).await, count);
                total += len as u64;
            }
            let stats = tun.stats().await;
            assert_eq!(stats.udp_remote_written_bytes, total);
            assert_eq!(stats.udp_remote_read_bytes, total);
            assert_eq!(stats.outbound_dropped_packets, 0);
        })
        .await
        .unwrap();
        core.stop().await.unwrap();
    }
}

#[tokio::test]
async fn fragmented_query_reaches_local_fake_dns_with_its_original_tuple() {
    let config = runtime_tun_config_with_fake_ip_domain_routed_freedom_outbound(
        allocate_unused_loopback_port(),
    );
    let mut core = Core::new(config)
        .unwrap()
        .with_fake_ip_store(own_fake_ip_store());
    core.start().await.unwrap();
    let client = "10.10.0.2:53002".parse().unwrap();
    let resolver = "198.18.0.1:53".parse().unwrap();
    let mut query = build_dns_query(0x2244, "www.example.com", 65, 1);
    let request = build_udp(client, resolver, &query).unwrap();
    let mut packets = fragment(request, 44, 7).unwrap().collect::<Vec<_>>();
    assert_eq!(packets.len(), 2);
    while let Some(part) = packets.pop() {
        core.tun().push_inbound(part).await.unwrap();
    }
    // FakeDNS returns NODATA for HTTPS. An incomplete first fragment
    // would not even contain the question.
    query[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    let count = timeout(
        Duration::from_secs(2),
        check_reply(core.tun(), resolver, client, &query),
    )
    .await
    .unwrap();
    assert_eq!(count, 1);
    core.stop().await.unwrap();
}

#[tokio::test]
async fn admission_rejects_fragments_before_calling_the_host() {
    for ipv6 in [false, true] {
        let (client, server) = endpoints(ipv6).await;
        let target = server.local_addr().unwrap();
        let mut core = Core::new(runtime_tun_config_with_freedom_outbound()).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let capture = Arc::clone(&seen);
        let policy = TunAdmissionPolicy::new(
            Arc::new(move |flow: TunFlow| {
                capture.lock().unwrap().push(flow.source);
                true
            }),
            Duration::from_secs(1),
            false,
        )
        .unwrap();
        core.set_tun_admission(Some(policy)).unwrap();
        core.start().await.unwrap();
        let large = build_udp(client, target, &[7; 3000]).unwrap();
        for part in fragment(large, MTU, 1).unwrap() {
            core.tun().push_inbound(part).await.unwrap();
        }
        let allowed = SocketAddr::new(client.ip(), client.port() + 1);
        core.tun()
            .push_inbound(build_udp(allowed, target, b"ok").unwrap())
            .await
            .unwrap();
        let mut data = [0; 4096];
        timeout(Duration::from_secs(2), async {
            let (n, peer) = server.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..n], b"ok");
            server.send_to(&data[..n], peer).await.unwrap();
            assert_eq!(check_reply(core.tun(), target, allowed, b"ok").await, 1);
        })
        .await
        .unwrap();
        assert_eq!(*seen.lock().unwrap(), [allowed]);
        assert_eq!(core.tun().stats().await.udp_remote_written_bytes, 2);
        core.stop().await.unwrap();
    }
}
