//! TUN TCP and UDP through the MASQUE outbound, over HTTP/3 and HTTP/2, to
//! Xray-core v26.10.31's own MASQUE server, whose freedom outbound redirects
//! each flow from its documentation address to the loopback echo servers.
use super::*;
use sha2::Digest as _;
use xray_tun::udp_ip::{fragment, Reassembler, Reassembly};

const MASQUE_USER: &str = "masque@test";
const MASQUE_PASS: &str = "synthetic-masque-pass";
const ECHO: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

struct Reference {
    child: std::process::Child,
    directory: std::path::PathBuf,
    port: u16,
    pin: String,
}

impl Drop for Reference {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "xray log:\n{}",
                std::fs::read_to_string(self.directory.join("xray.log")).unwrap_or_default()
            );
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine as _;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// Xray-core's MASQUE server on `alpn`: HTTP/3 on UDP, HTTP/2 on TCP.
async fn reference(alpn: &str) -> Reference {
    let binary =
        std::env::var_os("XRAY_CLIENT_PROTOCOL_BINARY").expect("run check-masque-interop.sh");
    let directory = std::env::temp_dir().join(format!(
        "xray-masque-tun-{}-{:016x}",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::create_dir(&directory).unwrap();
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["masque.test".to_owned()]).unwrap();
    std::fs::write(directory.join("cert.pem"), pem("CERTIFICATE", cert.der())).unwrap();
    std::fs::write(
        directory.join("key.pem"),
        pem("PRIVATE KEY", &signing_key.serialize_der()),
    )
    .unwrap();
    let pin = Sha256::digest(cert.der())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let port = if alpn == "h3" {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    } else {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let config = serde_json::json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "masque",
            "settings": {"users": [{"email": MASQUE_USER, "pass": MASQUE_PASS}],
                "address": ["10.78.0.1/24"]},
            "streamSettings": {"network": "masque", "security": "tls",
                "tlsSettings": {"alpn": [alpn], "certificates": [{
                    "certificateFile": directory.join("cert.pem"),
                    "keyFile": directory.join("key.pem")}]}}}],
        // Since v26.11.9 freedom blocks private addresses for the MASQUE
        // inbound unless a rule allows them.
        "outbounds": [{"protocol": "freedom",
            "settings": {"redirect": "127.0.0.1:0", "finalRules": [{"action": "allow"}]}}]
    });
    std::fs::write(directory.join("config.json"), config.to_string()).unwrap();
    let log = std::fs::File::create(directory.join("xray.log")).unwrap();
    let child = std::process::Command::new(binary)
        .args(["run", "-config"])
        .arg(directory.join("config.json"))
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let reference = Reference {
        child,
        directory,
        port,
        pin,
    };
    let deadline = TokioInstant::now() + Duration::from_secs(10);
    while !std::fs::read_to_string(reference.directory.join("xray.log"))
        .unwrap_or_default()
        .contains("started")
    {
        assert!(TokioInstant::now() < deadline, "Xray-core did not start");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    reference
}

#[tokio::test]
#[ignore = "requires a pinned Xray-core; run check-masque-interop.sh"]
async fn masque_tun_tcp_and_udp_reach_xrays_masque_server() {
    tun_tcp_and_udp("h3").await;
}

#[tokio::test]
#[ignore = "requires a pinned Xray-core; run check-masque-interop.sh"]
async fn masque_tun_over_h2_tcp_and_udp_reach_xrays_masque_server() {
    tun_tcp_and_udp("h2").await;
}

async fn tun_tcp_and_udp(alpn: &str) {
    timeout(Duration::from_secs(60), async {
        let server = reference(alpn).await;
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp_port = tcp.local_addr().unwrap().port();
        let _tcp = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    let (mut reader, mut writer) = stream.split();
                    let _ = tokio::io::copy(&mut reader, &mut writer).await;
                });
            }
        });
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let udp_port = udp.local_addr().unwrap().port();
        let _udp = tokio::spawn(async move {
            let mut buf = vec![0; 65536];
            while let Ok((n, from)) = udp.recv_from(&mut buf).await {
                let _ = udp.send_to(&buf[..n], from).await;
            }
        });
        let profile = serde_json::json!({
            "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
            "outbounds": [{"tag": "masque", "protocol": "masque",
                "settings": {"address": "127.0.0.1", "port": server.port},
                "streamSettings": {"network": "masque", "security": "tls",
                    "tlsSettings": {"serverName": "masque.test", "alpn": [alpn],
                    "pinnedPeerCertSha256": server.pin},
                    "masqueSettings": {"user": MASQUE_USER, "pass": MASQUE_PASS}}}]
        });
        let mut core = Core::new(parse_xray_json(&profile.to_string()).unwrap().config).unwrap();
        core.start().await.unwrap();

        let mut client = TunTcpClient::new();
        client.connect(SocketAddr::from((ECHO, tcp_port)));
        // The first flow waits for the tunnel.
        pump_tun_until_with_timeout(
            &mut client,
            core.tun(),
            Duration::from_secs(10),
            TunTcpClient::may_send,
        )
        .await;
        // One write the client's 8 KiB buffer takes whole.
        let payload: Vec<u8> = (0..6000u32).map(|n| (n * 31 + 7) as u8).collect();
        client.send_payload(&payload);
        let mut received = Vec::new();
        pump_tun_until_with_timeout(&mut client, core.tun(), Duration::from_secs(10), |client| {
            received.extend_from_slice(&client.recv_available());
            received.len() >= payload.len()
        })
        .await;
        assert_eq!(
            received, payload,
            "the TUN TCP echo through the tunnel differs"
        );

        let client_ip = Ipv4Addr::new(10, 10, 0, 2);
        let client_port = 49154;
        let tun = core.tun();
        assert_eq!(tun.mtu(), 1500);
        // Cross the inner MTU (1280), then both it and the host MTU (1500).
        // The next small datagram must still use the same flow.
        let mut id = 0;
        let mut replies = Reassembler::default();
        for (len, dont_fragment) in [
            (1200, false),
            (1253, true),
            (1253, false),
            (3000, false),
            (32, false),
        ] {
            if dont_fragment {
                let payload = vec![0xff; len];
                let mut request = ipv4_udp_packet(client_ip, client_port, ECHO, udp_port, &payload);
                assert_eq!(request.len(), 1281);
                request[6] |= 0x40;
                request[10..12].fill(0);
                let checksum = internet_checksum(&request[..20]);
                request[10..12].copy_from_slice(&checksum.to_be_bytes());

                tun.push_inbound(Bytes::copy_from_slice(&request))
                    .await
                    .unwrap();
                let reply = timeout(Duration::from_secs(10), async {
                    loop {
                        let packet = tun.poll_outbound().await.unwrap();
                        assert_ne!(
                            ipv4_udp_payload(&packet),
                            Some(payload.as_slice()),
                            "the IPv4 DF probe reached the UDP echo server"
                        );
                        if packet.get(9) == Some(&ICMPV4_PROTOCOL) {
                            break packet;
                        }
                    }
                })
                .await
                .expect("no ICMPv4 fragmentation-needed reply");

                assert!(reply.len() >= 56);
                assert_eq!(reply[0], 0x45);
                assert_eq!(
                    usize::from(u16::from_be_bytes([reply[2], reply[3]])),
                    reply.len()
                );
                assert_eq!(&reply[12..16], &ECHO.octets());
                assert_eq!(&reply[16..20], &client_ip.octets());
                assert_eq!(internet_checksum(&reply[..20]), 0);
                let icmp = &reply[20..];
                assert_eq!(&icmp[..2], &[3, 4]);
                assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 1280);
                assert_eq!(internet_checksum(icmp), 0);
                assert_eq!(&icmp[8..36], &request[..28]);
                continue;
            }

            let udp_payload: Vec<_> = (0..len).map(|i| (i % 251) as u8).collect();
            let request = Bytes::from(ipv4_udp_packet(
                client_ip,
                client_port,
                ECHO,
                udp_port,
                &udp_payload,
            ));
            let reply = loop {
                id += 1;
                for part in fragment(request.clone(), tun.mtu(), id).unwrap() {
                    tun.push_inbound(part).await.unwrap();
                }
                let reply = timeout(Duration::from_secs(1), async {
                    loop {
                        let packet = tun.poll_outbound().await.unwrap();
                        assert!(packet.len() <= tun.mtu());
                        let packet = match replies.process(&packet, TokioInstant::now()) {
                            Reassembly::Pass => packet,
                            Reassembly::Complete(packet) => packet,
                            Reassembly::Pending => continue,
                            Reassembly::Dropped => panic!("invalid UDP fragment"),
                        };
                        if ipv4_udp_payload(&packet) == Some(udp_payload.as_slice()) {
                            break packet;
                        }
                    }
                })
                .await;
                if let Ok(reply) = reply {
                    break reply;
                }
            };
            assert_ipv4_udp_packet(&reply, ECHO, udp_port, client_ip, client_port, &udp_payload);
        }
        core.stop().await.unwrap();
    })
    .await
    .unwrap();
}
