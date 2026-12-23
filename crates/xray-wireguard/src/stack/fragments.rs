//! Oversized UDP at the two inner IP interfaces. Keep the usual smoltcp
//! socket queues for ordinary traffic and allocate large buffers only for
//! datagrams that actually need them.

use super::*;
use smoltcp::wire::{Ipv4Packet, Ipv6Packet, UdpPacket};
use std::collections::VecDeque;
use tokio::sync::Semaphore;
use xray_tun::udp_ip::{build_udp, fragment, Fragments};

/// At most one socket queue of large sends per stack, each a single IPv4
/// or IPv6 packet before fragmentation. Return traffic has a shared byte
/// limit too, independent of how many clients stop reading.
const REPLY_BYTES: usize = PACKET_QUEUE * 65_536;
const BURST: usize = IP_PACKET_QUEUE / 4;

pub(super) struct Datagrams {
    pending: VecDeque<(u64, Fragments)>,
    first: bool,
    identification: u32,
    reply_bytes: Arc<Semaphore>,
}

impl Datagrams {
    pub(super) fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            first: false,
            identification: rand::random(),
            reply_bytes: Arc::new(Semaphore::new(REPLY_BYTES)),
        }
    }

    pub(super) fn send(
        &mut self,
        flow: &UdpFlow,
        socket: &mut udp::Socket<'_>,
        payload: &[u8],
        mtu: usize,
    ) -> Result<UdpSendOutcome, Error> {
        let id = flow.flow.id;
        let overhead = match flow.remote.addr {
            IpAddress::Ipv4(_) => 28,
            IpAddress::Ipv6(_) => 48,
        };
        // A small datagram queued after a fragmented one on the same socket
        // follows it, even if the carrier has room for only one more packet.
        if payload.len() + overhead <= mtu && !self.pending.iter().any(|(key, _)| *key == id) {
            return match socket.send_slice(payload, flow.remote) {
                Ok(()) => Ok(UdpSendOutcome::Accepted),
                Err(udp::SendError::BufferFull) => Ok(UdpSendOutcome::DroppedFull),
                Err(_) => Err(Error::NoRoute),
            };
        }
        if self.pending.len() >= PACKET_QUEUE || !socket.can_send() {
            return Ok(UdpSendOutcome::DroppedFull);
        }
        let local = socket.endpoint().addr.ok_or(Error::NoRoute)?;
        let packet = build_udp(
            SocketAddr::new(local.into(), flow.port),
            flow.remote.into(),
            payload,
        )
        .ok_or(Error::PacketTooLarge)?;
        let parts = fragment(packet, mtu, self.identification).ok_or(Error::PacketTooLarge)?;
        self.identification = self.identification.wrapping_add(1);
        if self.pending.is_empty() {
            self.first = false;
        }
        self.pending.push_back((id, parts));
        Ok(UdpSendOutcome::Accepted)
    }

    pub(super) fn first_turn<P>(&mut self, tx: &mpsc::Sender<P>) -> bool {
        if self.pending.is_empty() || tx.capacity() == 0 {
            return false;
        }
        let first = self.first;
        self.first = !first;
        first
    }

    /// Keep a cursor across carrier stalls. Even a maximum-size UDP message
    /// can cross a channel with fewer slots than the number of fragments.
    pub(super) fn flush<P: IpPacket>(
        &mut self,
        flows: &HashMap<u64, Entry>,
        sockets: &SocketSet<'_>,
        tx: &mpsc::Sender<P>,
    ) -> bool {
        let mut progress = false;
        for _ in 0..BURST {
            let Some((id, parts)) = self.pending.front_mut() else {
                break;
            };
            let Some(Entry::Udp(flow)) = flows.get(id) else {
                self.pending.pop_front();
                continue;
            };
            if flow.flow.closed.load(Ordering::Acquire) {
                self.pending.pop_front();
                continue;
            }
            // Earlier small sends on this flow still belong to smoltcp.
            if sockets.get::<udp::Socket>(flow.handle).send_queue() != 0 {
                break;
            }
            let Ok(slot) = tx.try_reserve() else {
                break;
            };
            let part = parts.next().expect("pending datagram has a fragment");
            if let Some(packet) = P::from_ip_bytes(part.into()) {
                slot.send(packet);
            }
            if parts.len() == 0 {
                self.pending.pop_front();
            }
            progress = true;
        }
        progress
    }

    /// Reassembly has already checked IP lengths and the UDP checksum.
    /// A complete message can exceed the socket's entire receive ring.
    /// Deliver only to the same bound local endpoint and connected peer.
    pub(super) fn receive(
        &self,
        datagram: Bytes,
        flows: &HashMap<u64, Entry>,
        sockets: &mut SocketSet<'_>,
    ) {
        // The payload slice holds the entire reassembled IP allocation.
        let charge = datagram.len() as u32;
        let Some((peer, local, payload)) = unpack(datagram) else {
            return;
        };
        for entry in flows.values() {
            let Entry::Udp(flow) = entry else { continue };
            if flow.port != local.port || flow.remote != peer {
                continue;
            }
            let socket = sockets.get_mut::<udp::Socket>(flow.handle);
            if socket.endpoint().addr != Some(local.addr)
                || flow.flow.closed.load(Ordering::Acquire)
            {
                return;
            }
            // Ordinary replies may have arrived earlier in this input batch.
            flow.drain(socket);
            let Ok(slot) = flow.incoming.try_reserve() else {
                return;
            };
            let Ok(budget) = self.reply_bytes.clone().try_acquire_many_owned(charge) else {
                return;
            };
            slot.send(ReceivedDatagram {
                payload,
                _budget: Some(budget),
            });
            return;
        }
    }
}

fn unpack(packet: Bytes) -> Option<(IpEndpoint, IpEndpoint, Bytes)> {
    let (src, dst, start) = match packet.first()? >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(&packet[..]).ok()?;
            (
                IpAddress::Ipv4(ip.src_addr()),
                IpAddress::Ipv4(ip.dst_addr()),
                usize::from(ip.header_len()),
            )
        }
        6 => {
            let ip = Ipv6Packet::new_checked(&packet[..]).ok()?;
            (
                IpAddress::Ipv6(ip.src_addr()),
                IpAddress::Ipv6(ip.dst_addr()),
                40,
            )
        }
        _ => return None,
    };
    let udp = UdpPacket::new_checked(&packet[start..]).ok()?;
    Some((
        IpEndpoint::new(src, udp.src_port()),
        IpEndpoint::new(dst, udp.dst_port()),
        packet.slice(start + 8..),
    ))
}

impl UdpFlow {
    pub(super) fn drain(&self, socket: &mut udp::Socket<'_>) -> bool {
        let mut progress = false;
        while let Ok((payload, meta)) = socket.recv() {
            if meta.endpoint == self.remote {
                // Reserve before copying. A stalled application drops UDP,
                // leaving bounded storage and other flows able to progress.
                if let Ok(slot) = self.incoming.try_reserve() {
                    slot.send(ReceivedDatagram {
                        payload: Bytes::copy_from_slice(payload),
                        _budget: None,
                    });
                }
            }
            progress = true;
        }
        progress
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{Flows, Routes, COMMAND_QUEUE};
    use crate::{FlowLimits, Netstack};

    /// Relay one datagram using either carrier's packet type. Reversing the
    /// packets puts the header last. No packet on the wire exceeds the MTU.
    async fn relay<P: IpPacket, Q: IpPacket>(
        outgoing: &mut mpsc::Receiver<P>,
        incoming: &mpsc::Sender<Q>,
        mtu: u16,
    ) -> usize {
        let mut batch = Vec::new();
        loop {
            let item = outgoing.recv().await.unwrap();
            let packet = item.as_ip_bytes();
            assert!(packet.len() <= usize::from(mtu));
            let more = match packet[0] >> 4 {
                4 => packet[6] & 0x20 != 0,
                6 => packet[6] == 44 && packet[43] & 1 != 0,
                _ => panic!("invalid IP packet"),
            };
            batch.push(Q::from_ip_bytes(BytesMut::from(packet)).unwrap());
            if !more {
                break;
            }
        }
        let count = batch.len();
        for packet in batch.into_iter().rev() {
            incoming.send(packet).await.unwrap();
        }
        count
    }

    async fn cross_stacks(local: IpAddr, peer: SocketAddr, mtu: u16) {
        let (bare, mut wire) = Netstack::start(vec![local], mtu).unwrap();
        let client = bare.open_udp(peer).await.unwrap();
        client.send(b"probe").await.unwrap();
        let (from, to, _) = unpack(wire.outgoing.recv().await.unwrap()).unwrap();
        assert_eq!(SocketAddr::from(to), peer);

        // A packet peer using WireGuard's real buffer type and a known
        // ephemeral port. The other end uses the CONNECT-IP byte channel.
        let (out, mut replies) = mpsc::channel(IP_PACKET_QUEUE);
        let (input, incoming) = mpsc::channel(IP_PACKET_QUEUE);
        let (commands, requests) = mpsc::channel(COMMAND_QUEUE);
        let stop = Stop::new();
        let wake = Arc::new(Notify::new());
        let limits = FlowLimits::MOBILE;
        let mut stack = Stack::<Packet<Ip>>::new(
            &[peer.ip()],
            mtu,
            limits.tcp_buffer(),
            out,
            incoming,
            requests,
            wake.clone(),
        );
        stack.port = peer.port() - 1;
        let task = tokio::spawn(stack.run(stop.clone()));
        let flows = Flows::new(
            vec![peer.ip()],
            Routes::Everywhere,
            commands,
            stop.clone(),
            wake,
            limits,
            mtu,
        );
        let server = flows.open_udp(from.into()).await.unwrap();
        let overhead = if local.is_ipv4() { 28 } else { 48 };
        let single = usize::from(mtu) - overhead;
        let maximum = if local.is_ipv4() { 65_507 } else { 65_527 };
        assert_eq!(client.max_payload(), maximum);
        assert_eq!(client.unfragmented_payload_limit(), single);
        assert!(matches!(
            client.send(&vec![0; maximum + 1]).await,
            Err(Error::PacketTooLarge)
        ));
        for size in [single, single + 1, 3000, maximum, 16] {
            let payload: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            client.send(&payload).await.unwrap();
            let count = relay(&mut wire.outgoing, &input, mtu).await;
            assert_eq!(count > 1, size > single);
            if size == maximum {
                assert!(count > IP_PACKET_QUEUE);
            }
            assert_eq!(server.recv().await.unwrap(), payload);
            server.send(&payload).await.unwrap();
            assert_eq!(relay(&mut replies, &wire.incoming, mtu).await, count);
            assert_eq!(client.recv().await.unwrap(), payload);
        }
        stop.close();
        task.await.unwrap();
        bare.shutdown().await;
    }

    #[tokio::test]
    async fn fragmented_udp_crosses_both_inner_stacks_in_reverse_order() {
        tokio::time::timeout(Duration::from_secs(8), async {
            for mtu in [1280, 1420] {
                cross_stacks(
                    "10.66.0.2".parse().unwrap(),
                    "192.0.2.10:60000".parse().unwrap(),
                    mtu,
                )
                .await;
                cross_stacks(
                    "fd00::2".parse().unwrap(),
                    "[2001:db8::10]:60000".parse().unwrap(),
                    mtu,
                )
                .await;
            }
        })
        .await
        .unwrap();
    }
}
