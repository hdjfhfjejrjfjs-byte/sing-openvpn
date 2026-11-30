mod common;

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use common::{
    client_transport_options, make_ipv4_test_packet, parse_prefix, pki_fixture_material_path,
    reserve_listen_address, test_outbound_queue_factory, wait_for_client_ifconfig,
    wait_for_client_ready,
};
use rama_boring::asn1::Asn1Time;
use rama_boring::bn::{BigNum, MsbOption};
use rama_boring::hash::MessageDigest;
use rama_boring::pkey::PKey;
use rama_boring::rsa::Rsa;
use rama_boring::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use rama_boring::x509::{X509Builder, X509NameBuilder};
use sing_openvpn::context::Context;
use sing_openvpn::net_io::{TransportConn, TransportPacketConn, UdpTransportPacketConn};
use sing_openvpn::options::{
    ClientDataChannelOptions, ClientOptions, ClientPullOptions, ClientTLSOptions,
    ClientTimingOptions, ClientTransportOptions, ClientTunnelOptions, MODE_STATIC_KEY, MODE_TLS,
    Material, Remote, ServerAuthenticationOptions, ServerDataChannelOptions, ServerOptions,
    ServerResourceOptions, ServerTLSOptions, ServerTimingOptions, ServerTransportOptions,
    ServerTunnelOptions, TunnelConfiguration,
};
use sing_openvpn::{Client, Server};

/// Rebindable connected-UDP `TransportConn` for testing NAT rebinding (`udp_float_test.go`).
struct RebindableUdpTransportConn {
    remote: SocketAddr,
    state: Mutex<(UdpSocket, Option<Instant>, Vec<u8>)>,
    closed: AtomicBool,
    drop_outgoing: AtomicBool,
    drop_incoming: AtomicBool,
}

impl RebindableUdpTransportConn {
    fn new(remote: SocketAddr) -> Arc<Self> {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind initial udp");
        sock.set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        Arc::new(Self {
            remote,
            state: Mutex::new((sock, None, Vec::new())),
            closed: AtomicBool::new(false),
            drop_outgoing: AtomicBool::new(false),
            drop_incoming: AtomicBool::new(false),
        })
    }

    fn active_local_addr(&self) -> SocketAddr {
        self.state.lock().unwrap().0.local_addr().unwrap()
    }

    fn rebind(&self) -> SocketAddr {
        let new_sock = UdpSocket::bind("127.0.0.1:0").expect("bind rebound udp");
        new_sock
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let addr = new_sock.local_addr().unwrap();
        self.state.lock().unwrap().0 = new_sock;
        addr
    }

    fn rebind_to_socket(&self, new_sock: UdpSocket) {
        new_sock
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        self.state.lock().unwrap().0 = new_sock;
    }

    fn take_socket_clone(&self) -> UdpSocket {
        self.state.lock().unwrap().0.try_clone().unwrap()
    }

    fn latest_data_v2(&self) -> Vec<u8> {
        self.state.lock().unwrap().2.clone()
    }

    fn set_blackhole(&self, blackhole: bool) {
        self.drop_outgoing.store(blackhole, Ordering::SeqCst);
        self.drop_incoming.store(blackhole, Ordering::SeqCst);
    }
}

impl TransportConn for RebindableUdpTransportConn {
    fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "use of closed network connection",
                ));
            }
            let (sock, read_dl) = {
                let g = self.state.lock().unwrap();
                (g.0.try_clone()?, g.1)
            };
            if let Some(dl) = read_dl
                && Instant::now() >= dl
            {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout"));
            }
            match sock.recv_from(buf) {
                Ok((n, _from)) => {
                    if self.drop_incoming.load(Ordering::SeqCst) {
                        continue;
                    }
                    return Ok(n);
                }
                Err(err)
                    if err.kind() == io::ErrorKind::WouldBlock
                        || err.kind() == io::ErrorKind::TimedOut =>
                {
                    continue;
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn write(&self, buf: &[u8]) -> io::Result<usize> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "use of closed network connection",
            ));
        }
        if self.drop_outgoing.load(Ordering::SeqCst) {
            return Ok(buf.len());
        }
        let sock = {
            let mut g = self.state.lock().unwrap();
            if !buf.is_empty() && (buf[0] >> 3) == 9 {
                g.2 = buf.to_vec();
            }
            g.0.try_clone()?
        };
        sock.send_to(buf, self.remote)
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.state.lock().unwrap().0.local_addr().ok()
    }

    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.remote)
    }

    fn set_read_deadline(&self, deadline: Option<Instant>) -> io::Result<()> {
        self.state.lock().unwrap().1 = deadline;
        Ok(())
    }

    fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[test]
fn client_initiated_soft_reset_renegotiation_preserves_data_plane() {
    for protocol in ["udp", "tcp"] {
        let listen = reserve_listen_address(protocol);
        let server = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen.clone(),
                protocol: protocol.to_string(),
                ..ServerTransportOptions::default()
            },
            tls: ServerTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("server.crt"),
                key: pki_fixture_material_path("server.key"),
                ..ServerTLSOptions::default()
            },
            tunnel: ServerTunnelOptions {
                address_pools: vec![parse_prefix("10.8.0.0/24")],
                topology: "subnet".to_string(),
                ..ServerTunnelOptions::default()
            },
            ..ServerOptions::default()
        })
        .unwrap();
        server.start().unwrap();

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, protocol),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            timing: ClientTimingOptions {
                renegotiation_packets: 12,
                ..ClientTimingOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
        let cli_ip = cfg.local_ipv4[0].addr().to_string();

        for seq in 0..36u32 {
            let msg = format!("cli-soft-reset-{protocol}-{seq}");
            let pkt = make_ipv4_test_packet(&cli_ip, "10.8.0.1", msg.as_bytes());
            client.write_data_packet(&pkt).unwrap();
            let (s_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
            let srv_got = server.read_data_packet(&s_ctx).unwrap();
            server
                .write_data_packet(&srv_got.peer_address, &srv_got.payload)
                .unwrap();
            let (c_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
            let cli_got = client.read_data_packet(&c_ctx).unwrap();
            assert_eq!(cli_got, pkt);
            // Allow background renegotiation handshake to complete smoothly
            if seq == 13 || seq == 26 {
                thread::sleep(Duration::from_millis(120));
            }
        }

        let _ = client.close();
        let _ = server.close();
    }
}

#[test]
fn server_initiated_soft_reset_renegotiation_preserves_data_plane() {
    let listen = reserve_listen_address("tcp");
    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen.clone(),
            protocol: "tcp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_path("ca.crt"),
            certificate: pki_fixture_material_path("server.crt"),
            key: pki_fixture_material_path("server.key"),
            ..ServerTLSOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/24")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        timing: ServerTimingOptions {
            renegotiation_interval: Duration::from_secs(1),
            ..ServerTimingOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: client_transport_options(&listen, "tcp"),
        tls: ClientTLSOptions {
            certificate_authority: pki_fixture_material_path("ca.crt"),
            certificate: pki_fixture_material_path("client.crt"),
            key: pki_fixture_material_path("client.key"),
            ..ClientTLSOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            ..ClientPullOptions::default()
        },
        ..ClientOptions::default()
    })
    .unwrap();
    client.start().unwrap();
    let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    common::try_echo_client_through_server(
        &client,
        &server,
        b"before-srv-reneg",
        Duration::from_secs(5),
    )
    .unwrap();

    // Wait > 1s so server's 1s renegotiation timer triggers a server-initiated soft reset
    thread::sleep(Duration::from_millis(1400));

    let _ = cfg;
    common::try_echo_client_through_server(
        &client,
        &server,
        b"after-srv-reneg-1",
        Duration::from_secs(5),
    )
    .unwrap();
    common::try_echo_client_through_server(
        &client,
        &server,
        b"after-srv-reneg-2",
        Duration::from_secs(5),
    )
    .unwrap();

    let _ = client.close();
    let _ = server.close();
}

fn start_rebindable_client(
    server_addr: SocketAddr,
    ca: Material,
    cert: Material,
    key: Material,
) -> (Client, Arc<RebindableUdpTransportConn>, TunnelConfiguration) {
    let transport = RebindableUdpTransportConn::new(server_addr);
    let t_dial = Arc::clone(&transport);
    let client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: ClientTransportOptions {
            protocol: "udp".to_string(),
            remotes: vec![Remote {
                host: server_addr.ip().to_string(),
                port: server_addr.port(),
                protocol: "udp".to_string(),
            }],
            dial_context: Some(Arc::new(move |_, _, _| {
                Ok(Arc::clone(&t_dial) as Arc<dyn TransportConn>)
            })),
            ..ClientTransportOptions::default()
        },
        tls: ClientTLSOptions {
            certificate_authority: ca,
            certificate: cert,
            key,
            ..ClientTLSOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            ..ClientPullOptions::default()
        },
        ..ClientOptions::default()
    })
    .unwrap();
    client.start().unwrap();
    let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    (client, transport, cfg)
}

#[test]
fn udp_peer_id_float_hijack_resistance_and_cert_collision_refusal() {
    let raw_srv_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = raw_srv_udp.local_addr().unwrap();
    let srv_pkt_conn: Arc<dyn TransportPacketConn> =
        Arc::new(UdpTransportPacketConn::new(raw_srv_udp).unwrap());

    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            packet_conn: Some(srv_pkt_conn),
            protocol: "udp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_path("ca.crt"),
            certificate: pki_fixture_material_path("server.crt"),
            key: pki_fixture_material_path("server.key"),
            ..ServerTLSOptions::default()
        },
        authentication: ServerAuthenticationOptions {
            duplicate_cn: true,
            ..ServerAuthenticationOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.88.0.0/28")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let ca = pki_fixture_material_path("ca.crt");
    let cert = pki_fixture_material_path("client.crt");
    let key = pki_fixture_material_path("client.key");

    let (c1, t1, cfg1) =
        start_rebindable_client(server_addr, ca.clone(), cert.clone(), key.clone());
    let (c2, _t2, cfg2) = start_rebindable_client(server_addr, ca, cert, key);

    let pid1 = cfg1.peer_id.expect("c1 peer-id");
    let pid2 = cfg2.peer_id.expect("c2 peer-id");
    assert_ne!(pid1, pid2);

    let ip1 = cfg1.local_ipv4[0].addr().to_string();
    let ip2 = cfg2.local_ipv4[0].addr().to_string();

    let p1 = make_ipv4_test_packet(&ip1, "10.88.0.1", b"c1-init");
    c1.write_data_packet(&p1).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let s1 = server.read_data_packet(&ctx).unwrap();
    let peer1_handle = s1.peer_address.clone();

    let p2 = make_ipv4_test_packet(&ip2, "10.88.0.1", b"c2-init");
    c2.write_data_packet(&p2).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let s2 = server.read_data_packet(&ctx).unwrap();
    let peer2_handle = s2.peer_address.clone();
    assert_ne!(peer1_handle, peer2_handle);

    // Save original socket of c1, then rebind c1 to a brand-new UDP local port
    let original_c1_sock = t1.take_socket_clone();
    let old_addr = t1.active_local_addr();
    let new_addr = t1.rebind();
    assert_ne!(old_addr, new_addr);

    let p1_rebound = make_ipv4_test_packet(&ip1, "10.88.0.1", b"c1-rebound");
    c1.write_data_packet(&p1_rebound).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let s1_after = server.read_data_packet(&ctx).unwrap();
    assert_eq!(
        s1_after.peer_address, peer1_handle,
        "stable peer handle must survive NAT float"
    );

    // Server reply follows c1's floated UDP address (both by handle and by destination)
    let r1 = make_ipv4_test_packet("10.88.0.1", &ip1, b"reply-on-floated-port");
    server.write_data_packet_by_destination(&r1).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    assert_eq!(c1.read_data_packet(&ctx).unwrap(), r1);

    // Unauthenticated / forged P_DATA_V2 targeting c2's PeerID from attacker socket must NOT hijack c2's remote address
    let valid_v2 = t1.latest_data_v2();
    assert!(valid_v2.len() > 8);
    let mut forged = valid_v2;
    forged[1] = ((pid2 >> 16) & 0xff) as u8;
    forged[2] = ((pid2 >> 8) & 0xff) as u8;
    forged[3] = (pid2 & 0xff) as u8;
    let last_idx = forged.len() - 1;
    forged[last_idx] ^= 0x80;

    let attacker = UdpSocket::bind("127.0.0.1:0").unwrap();
    attacker.send_to(&forged, server_addr).unwrap();
    thread::sleep(Duration::from_millis(80));

    let r2 = make_ipv4_test_packet("10.88.0.1", &ip2, b"c2-unhijacked");
    server.write_data_packet(&peer2_handle, &r2).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    assert_eq!(c2.read_data_packet(&ctx).unwrap(), r2);

    // Floating c1 back to its original UDP socket works cleanly
    t1.rebind_to_socket(original_c1_sock);
    let p1_back = make_ipv4_test_packet(&ip1, "10.88.0.1", b"c1-back-home");
    c1.write_data_packet(&p1_back).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let _ = server.read_data_packet(&ctx).unwrap();
    let r1_back = make_ipv4_test_packet("10.88.0.1", &ip1, b"reply-back-home");
    server.write_data_packet(&peer1_handle, &r1_back).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    assert_eq!(c1.read_data_packet(&ctx).unwrap(), r1_back);

    let _ = c1.close();
    let _ = c2.close();
    let _ = server.close();

    // Certificate-collision float refusal (`udp_float_address_collision_interop_test.go`):
    // Build a dynamic CA + server cert + two distinct client certs (alice vs bob).
    let (
        ca_pem,
        srv_cert_pem,
        srv_key_pem,
        alice_cert_pem,
        alice_key_pem,
        bob_cert_pem,
        bob_key_pem,
    ) = generate_two_client_pki();
    let raw_srv_udp2 = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr2 = raw_srv_udp2.local_addr().unwrap();
    let server2 = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            packet_conn: Some(Arc::new(UdpTransportPacketConn::new(raw_srv_udp2).unwrap())),
            protocol: "udp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: Material::from_content(ca_pem.clone()),
            certificate: Material::from_content(srv_cert_pem),
            key: Material::from_content(srv_key_pem),
            ..ServerTLSOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.89.0.0/28")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server2.start().unwrap();

    let (alice, alice_t, alice_cfg) = start_rebindable_client(
        server_addr2,
        Material::from_content(ca_pem.clone()),
        Material::from_content(alice_cert_pem),
        Material::from_content(alice_key_pem),
    );
    let (bob, bob_t, bob_cfg) = start_rebindable_client(
        server_addr2,
        Material::from_content(ca_pem),
        Material::from_content(bob_cert_pem),
        Material::from_content(bob_key_pem),
    );
    let alice_ip = alice_cfg.local_ipv4[0].addr().to_string();
    let bob_ip = bob_cfg.local_ipv4[0].addr().to_string();

    // Bob attempts to float onto Alice's currently bound UDP socket (`locked_certificate_identity` differs -> refused!)
    let alice_sock_clone = alice_t.take_socket_clone();
    bob_t.rebind_to_socket(alice_sock_clone);
    let bob_collide_pkt = make_ipv4_test_packet(&bob_ip, "10.89.0.1", b"bob-colliding-onto-alice");
    bob.write_data_packet(&bob_collide_pkt).unwrap();

    // Alice's session must NOT be evicted — Alice sends a packet right after and server delivers Alice's packet, NOT Bob's!
    let alice_ok_pkt = make_ipv4_test_packet(&alice_ip, "10.89.0.1", b"alice-remains-owner");
    alice.write_data_packet(&alice_ok_pkt).unwrap();
    let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(3));
    let delivered = server2.read_data_packet(&ctx).unwrap();
    assert_eq!(
        delivered.payload, alice_ok_pkt,
        "colliding float from different client cert must be dropped without displacing Alice"
    );

    let _ = alice.close();
    let _ = bob.close();
    let _ = server2.close();
}

#[test]
fn duplicate_cn_false_replaces_old_session_and_preserves_sticky_tunnel_ip() {
    let listen = reserve_listen_address("tcp");
    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen.clone(),
            protocol: "tcp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_path("ca.crt"),
            certificate: pki_fixture_material_path("server.crt"),
            key: pki_fixture_material_path("server.key"),
            ..ServerTLSOptions::default()
        },
        authentication: ServerAuthenticationOptions {
            duplicate_cn: false,
            ..ServerAuthenticationOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/29")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let make_client = || {
        let c = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, "tcp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        c.start().unwrap();
        let cfg = wait_for_client_ifconfig(&c, Duration::from_secs(5));
        (c, cfg)
    };

    let (c1, cfg1) = make_client();
    common::try_echo_client_through_server(&c1, &server, b"c1-active", Duration::from_secs(5))
        .unwrap();

    // Second client with same CN connects -> replaces c1 and receives the SAME sticky IPv4 address!
    let (c2, cfg2) = make_client();
    assert_eq!(cfg1.local_ipv4, cfg2.local_ipv4);
    common::try_echo_client_through_server(&c2, &server, b"c2-replaced-c1", Duration::from_secs(5))
        .unwrap();

    let _ = c1.close();
    let _ = c2.close();
    let _ = server.close();
}

#[test]
fn server_udp_keepalive_reclaims_blackholed_max_clients_slot() {
    let raw_srv_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = raw_srv_udp.local_addr().unwrap();
    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            packet_conn: Some(Arc::new(UdpTransportPacketConn::new(raw_srv_udp).unwrap())),
            protocol: "udp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_path("ca.crt"),
            certificate: pki_fixture_material_path("server.crt"),
            key: pki_fixture_material_path("server.key"),
            ..ServerTLSOptions::default()
        },
        authentication: ServerAuthenticationOptions {
            duplicate_cn: true,
            ..ServerAuthenticationOptions::default()
        },
        resources: ServerResourceOptions {
            max_clients: 1,
            ..ServerResourceOptions::default()
        },
        timing: ServerTimingOptions {
            ping_interval: Duration::from_secs(1),
            ping_restart: Duration::from_secs(2),
            ..ServerTimingOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/29")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let ca = pki_fixture_material_path("ca.crt");
    let cert = pki_fixture_material_path("client.crt");
    let key = pki_fixture_material_path("client.key");

    let (c1, t1, _cfg1) =
        start_rebindable_client(server_addr, ca.clone(), cert.clone(), key.clone());
    common::try_echo_client_through_server(
        &c1,
        &server,
        b"c1-before-blackhole",
        Duration::from_secs(5),
    )
    .unwrap();

    // Blackhole c1's UDP link without sending EXIT -> server's 2s ping_restart must evict c1 and free max_clients=1 slot
    t1.set_blackhole(true);
    thread::sleep(Duration::from_millis(2400));

    let (c2, _t2, _cfg2) = start_rebindable_client(server_addr, ca, cert, key);
    common::try_echo_client_through_server(
        &c2,
        &server,
        b"c2-after-slot-reclaimed",
        Duration::from_secs(5),
    )
    .unwrap();

    let _ = c1.close();
    let _ = c2.close();
    let _ = server.close();
}

#[test]
fn static_key_udp_server_survives_peer_session_restart() {
    let raw_srv_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let server_addr = raw_srv_udp.local_addr().unwrap();
    let shared_client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let client_addr = shared_client_udp.local_addr().unwrap();

    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_STATIC_KEY.to_string(),
        transport: ServerTransportOptions {
            packet_conn: Some(Arc::new(UdpTransportPacketConn::new(raw_srv_udp).unwrap())),
            remote_address: client_addr.to_string(),
            protocol: "udp".to_string(),
            ..ServerTransportOptions::default()
        },
        static_key: pki_fixture_material_path("static.key"),
        key_direction: 0,
        data_channel: ServerDataChannelOptions {
            cipher: "AES-256-CBC".to_string(),
            auth: "SHA256".to_string(),
            ..ServerDataChannelOptions::default()
        },
        tunnel: ServerTunnelOptions {
            local_address: vec![parse_prefix("10.77.0.1/30")],
            vpn_gateway: Some("10.77.0.2".parse().unwrap()),
            ..ServerTunnelOptions::default()
        },
        timing: ServerTimingOptions {
            ping_interval: Duration::from_secs(1),
            ping_restart: Duration::from_secs(2),
            ..ServerTimingOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    for round in 1..=2 {
        let client_conn = RebindableUdpTransportConn::new(server_addr);
        client_conn.rebind_to_socket(shared_client_udp.try_clone().unwrap());
        let c_dial = Arc::clone(&client_conn);

        let client = Client::new(ClientOptions {
            mode: MODE_STATIC_KEY.to_string(),
            transport: ClientTransportOptions {
                protocol: "udp".to_string(),
                remotes: vec![Remote {
                    host: server_addr.ip().to_string(),
                    port: server_addr.port(),
                    protocol: "udp".to_string(),
                }],
                dial_context: Some(Arc::new(move |_, _, _| {
                    Ok(Arc::clone(&c_dial) as Arc<dyn TransportConn>)
                })),
                ..ClientTransportOptions::default()
            },
            static_key: pki_fixture_material_path("static.key"),
            key_direction: 1,
            data_channel: ClientDataChannelOptions {
                cipher: "AES-256-CBC".to_string(),
                auth: "SHA256".to_string(),
                ..ClientDataChannelOptions::default()
            },
            tunnel: ClientTunnelOptions {
                local_address: vec![parse_prefix("10.77.0.2/30")],
                ..ClientTunnelOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        wait_for_client_ready(&client, Duration::from_secs(5));

        let payload = format!("static-round-{round}");
        let pkt = make_ipv4_test_packet("10.77.0.2", "10.77.0.1", payload.as_bytes());
        client.write_data_packet(&pkt).unwrap();
        let (s_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let srv_got = server.read_data_packet(&s_ctx).unwrap();
        assert_eq!(srv_got.payload, pkt);
        server
            .write_data_packet(&srv_got.peer_address, &srv_got.payload)
            .unwrap();
        let (c_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let echoed = client.read_data_packet(&c_ctx).unwrap();
        assert_eq!(echoed, pkt);
        let _ = client.close();
        if round == 1 {
            // Let server's 2s PingRestart expire the first static-key session while preserving PacketConn
            thread::sleep(Duration::from_millis(2400));
        }
    }

    let _ = server.close();
}

#[allow(clippy::type_complexity)]
fn generate_two_client_pki() -> (
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let ca_rsa = Rsa::generate(2048).unwrap();
    let ca_key = PKey::from_rsa(ca_rsa).unwrap();
    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name.append_entry_by_text("CN", "FloatTestCA").unwrap();
    let ca_name = ca_name.build();

    let mut ca_builder = X509Builder::new().unwrap();
    ca_builder.set_version(2).unwrap();
    let mut serial = BigNum::new().unwrap();
    serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
    ca_builder
        .set_serial_number(&serial.to_asn1_integer().unwrap())
        .unwrap();
    ca_builder.set_subject_name(&ca_name).unwrap();
    ca_builder.set_issuer_name(&ca_name).unwrap();
    ca_builder.set_pubkey(&ca_key).unwrap();
    ca_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ca_builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    ca_builder
        .append_extension(&BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca_builder
        .append_extension(
            &KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    ca_builder.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let ca_cert = ca_builder.build();

    let issue_leaf = |cn: &str, is_server: bool| -> (Vec<u8>, Vec<u8>) {
        let leaf_rsa = Rsa::generate(2048).unwrap();
        let leaf_key = PKey::from_rsa(leaf_rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();

        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let mut s = BigNum::new().unwrap();
        s.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        b.set_serial_number(&s.to_asn1_integer().unwrap()).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(ca_cert.subject_name()).unwrap();
        b.set_pubkey(&leaf_key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        b.append_extension(&BasicConstraints::new().build().unwrap())
            .unwrap();
        if is_server {
            b.append_extension(
                &KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .key_encipherment()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap())
                .unwrap();
        } else {
            b.append_extension(
                &KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
            b.append_extension(&ExtendedKeyUsage::new().client_auth().build().unwrap())
                .unwrap();
        }
        b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        (
            b.build().to_pem().unwrap(),
            leaf_key.private_key_to_pem_pkcs8().unwrap(),
        )
    };

    let (srv_cert, srv_key) = issue_leaf("server", true);
    let (alice_cert, alice_key) = issue_leaf("alice", false);
    let (bob_cert, bob_key) = issue_leaf("bob", false);
    (
        ca_cert.to_pem().unwrap(),
        srv_cert,
        srv_key,
        alice_cert,
        alice_key,
        bob_cert,
        bob_key,
    )
}
