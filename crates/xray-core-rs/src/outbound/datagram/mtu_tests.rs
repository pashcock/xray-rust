use std::future::ready;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use xray_routing::{Network, Target, TargetAddr};
use xray_tun::udp_ip::{Reassembler, Reassembly};
use xray_tun::{TunConfig, TunEndpoint};
use xray_wireguard::Netstack;

use super::{relay_udp, Session};
use crate::connection::ConnectionTraffic;
use crate::udp_ingress::{InboundDatagram, QueuedBytes, QueuedDatagram};

#[tokio::test]
async fn wireguard_relay_honors_each_datagrams_fragmentation_preference() {
    const MTU: u16 = 1280;
    for (local, remote, header_len) in [
        ("10.66.0.2", "192.0.2.10:5353", 20 + 8),
        ("fd00::2", "[2001:db8::10]:5353", 40 + 8),
    ] {
        tokio::time::timeout(Duration::from_secs(3), async {
            let (stack, mut packets) = Netstack::start(vec![local.parse().unwrap()], MTU).unwrap();
            let remote: SocketAddr = remote.parse().unwrap();
            let target = Target::new(TargetAddr::Ip(remote.ip()), remote.port(), Network::Udp);
            let session = Session::Wireguard {
                session: stack.open_udp(remote).await.unwrap(),
                requested: target.clone(),
            };
            let tun = TunEndpoint::new(TunConfig {
                mtu: 1500,
                queue_depth: 8,
            });
            let traffic = ConnectionTraffic::default();
            let limit = usize::from(MTU) - header_len;
            let oversized = |byte| InboundDatagram {
                payload: Bytes::from(vec![byte; limit + 1]),
                dont_fragment: true,
            };
            let large = Bytes::from(vec![3; limit + 1]);
            let small = Bytes::from_static(b"after");
            let counted = Arc::new(QueuedBytes::new(Arc::new(AtomicUsize::new(0))));
            let (tx, rx) = mpsc::channel(3);
            for packet in [
                oversized(2),
                InboundDatagram {
                    payload: large.clone(),
                    dont_fragment: false,
                },
                InboundDatagram {
                    payload: small.clone(),
                    dont_fragment: true,
                },
            ] {
                tx.try_send(QueuedDatagram::new(packet, counted.clone()))
                    .unwrap();
            }
            drop(tx);

            let mut dropped = Vec::new();
            relay_udp(
                &session,
                &target,
                rx.into(),
                oversized(1),
                &traffic,
                Duration::from_secs(2),
                Some(&tun),
                false,
                |joined, packet, max_payload| {
                    dropped.push((joined, packet, max_payload));
                    ready(())
                },
                |_, _, _| async { panic!("unexpected inbound UDP packet") },
            )
            .await
            .unwrap();
            assert_eq!(
                dropped,
                [(None, oversized(1), limit), (None, oversized(2), limit)]
            );

            let mut reassembler = Reassembler::default();
            let first = packets.outgoing.recv().await.unwrap();
            let last = packets.outgoing.recv().await.unwrap();
            assert!(first.len() <= usize::from(MTU) && last.len() <= usize::from(MTU));
            assert_eq!(
                reassembler.process(&first, Instant::now()),
                Reassembly::Pending
            );
            let Reassembly::Complete(packet) = reassembler.process(&last, Instant::now()) else {
                panic!("second fragment did not complete the large datagram");
            };
            assert_eq!(&packet[header_len..], large.as_ref());

            let packet = packets.outgoing.recv().await.unwrap();
            assert_eq!(
                reassembler.process(&packet, Instant::now()),
                Reassembly::Pass
            );
            assert_eq!(&packet[header_len..], small.as_ref());
            let accepted_bytes = (large.len() + small.len()) as u64;
            let stats = tun.stats().await;
            assert_eq!(stats.udp_remote_written_bytes, accepted_bytes);
            assert_eq!(stats.udp_remote_write_errors, 0);
            assert_eq!(traffic.uplink_bytes.load(Ordering::Relaxed), accepted_bytes);
            stack.shutdown().await;
        })
        .await
        .unwrap_or_else(|_| panic!("UDP relay timed out for {remote}"));
    }
}
