mod common;

use std::net::{IpAddr, UdpSocket};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use common::{
    build_tcp_syn_packet, client_transport_options, extract_tcp_syn_mss, internet_checksum,
    make_ipv4_test_packet, make_ipv6_test_packet, parse_prefix, pki_fixture_material_content,
    pki_fixture_material_path, reserve_listen_address, test_outbound_queue_factory,
    wait_for_client_ifconfig, wait_for_client_ready,
};
use sing_openvpn::{
    Client, ClientAuthenticationOptions, ClientDataChannelOptions, ClientOptions,
    ClientPullOptions, ClientTLSOptions, Context, Error, ErrorKind, MODE_TLS, MSS_FIX_MODE_FIXED,
    PullFilter, Server, ServerAuthenticationOptions, ServerDataChannelOptions, ServerOptions,
    ServerPushOptions, ServerTLSOptions, ServerTransportOptions, ServerTunnelOptions,
    TransportPacketConn, TunnelConfigurationEventReason, UdpTransportPacketConn,
};

#[test]
fn tls_loopback_data_plane_routes_by_destination_and_preserves_headroom() {
    let listen_address = reserve_listen_address("tcp");
    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        incoming_packet_headroom: Some(Arc::new(|| 32)),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen_address.clone(),
            protocol: "tcp".to_string(),
            ..ServerTransportOptions::default()
        },
        data_channel: ServerDataChannelOptions {
            mtu: 1400,
            ..ServerDataChannelOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("server.crt"),
            key: pki_fixture_material_content("server.key"),
            crypt_v2: pki_fixture_material_content("tls-crypt-v2-server.key"),
            ..ServerTLSOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/24")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        push: ServerPushOptions {
            routes: vec![parse_prefix("10.9.0.0/24")],
            dns: vec!["1.1.1.1".parse().unwrap()],
            ..ServerPushOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let (ev_tx, ev_rx) = mpsc::channel();
    let client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: client_transport_options(&listen_address, "tcp"),
        incoming_packet_headroom: Some(Arc::new(|| 32)),
        tls: ClientTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("client.crt"),
            key: pki_fixture_material_content("client.key"),
            crypt_v2: pki_fixture_material_content("tls-crypt-v2-client.key"),
            ..ClientTLSOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            filters: vec![PullFilter {
                action: "reject".to_string(),
                text: "dns ".to_string(),
            }],
            ..ClientPullOptions::default()
        },
        on_tunnel_configuration: Some(Arc::new(move |event| {
            let _ = ev_tx.send(event);
            Ok(())
        })),
        ..ClientOptions::default()
    })
    .unwrap();
    client.start().unwrap();

    wait_for_client_ready(&client, Duration::from_secs(5));
    let event = ev_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("initial tunnel event");
    assert_eq!(event.reason, TunnelConfigurationEventReason::Initial);
    assert_eq!(event.configuration.tun_mtu, 1400);
    assert_eq!(
        event.configuration.local_ipv4,
        vec![parse_prefix("10.8.0.2/24")]
    );
    assert_eq!(event.configuration.ipv4_routes.len(), 1);
    assert_eq!(
        event.configuration.ipv4_routes[0].prefix,
        parse_prefix("10.9.0.0/24")
    );
    assert_eq!(
        event.configuration.dns,
        vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
    );
    assert_eq!(
        event.configuration.dhcp_options,
        vec!["DNS 1.1.1.1".to_string()]
    );

    let c2s = make_ipv4_test_packet("10.8.0.2", "10.8.0.1", b"client-to-server");
    client.write_data_packet(&c2s).unwrap();
    let (r_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let mut srv_pkt = server.read_data_packet_buffer(&r_ctx).unwrap();
    assert_eq!(srv_pkt.buffer.start(), 32);
    assert_eq!(srv_pkt.buffer.bytes(), c2s.as_slice());
    assert_eq!(srv_pkt.buffer.extend_header(16).len(), 16);

    let s2c = make_ipv4_test_packet("10.8.0.1", "10.8.0.2", b"server-to-client");
    server.write_data_packet_by_destination(&s2c).unwrap();
    let (cr_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let mut cli_pkt = client.read_data_packet_buffer(&cr_ctx).unwrap();
    assert_eq!(cli_pkt.start(), 32);
    assert_eq!(cli_pkt.bytes(), s2c.as_slice());
    assert_eq!(cli_pkt.extend_header(16).len(), 16);

    let miss_pkt = make_ipv4_test_packet("10.8.0.1", "10.8.0.99", b"miss");
    let miss_err = server
        .write_data_packet_by_destination(&miss_pkt)
        .unwrap_err();
    assert!(miss_err.is(ErrorKind::RouteNotFound));
    let miss = miss_err.as_route_miss().expect("RouteMissError detail");
    assert_eq!(miss.destination, "10.8.0.99".parse::<IpAddr>().unwrap());
    assert_eq!(miss.packet, miss_pkt);

    let _ = client.close();
    let _ = server.close();
}

#[test]
fn tls_loopback_push_dns_emits_dhcp_options_and_udp_packet_conn_injection() {
    // 1. Dual-family DNS -> DHCP promotion
    let listen_addr = reserve_listen_address("tcp");
    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen_addr.clone(),
            protocol: "tcp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("server.crt"),
            key: pki_fixture_material_content("server.key"),
            crypt_v2: pki_fixture_material_content("tls-crypt-v2-server.key"),
            ..ServerTLSOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/24")],
            ..ServerTunnelOptions::default()
        },
        push: ServerPushOptions {
            dns: vec![
                "1.1.1.1".parse().unwrap(),
                "2001:4860:4860::8888".parse().unwrap(),
            ],
            ..ServerPushOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: client_transport_options(&listen_addr, "tcp"),
        tls: ClientTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("client.crt"),
            key: pki_fixture_material_content("client.key"),
            crypt_v2: pki_fixture_material_content("tls-crypt-v2-client.key"),
            ..ClientTLSOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            filters: vec![PullFilter {
                action: "reject".to_string(),
                text: "dns ".to_string(),
            }],
            ..ClientPullOptions::default()
        },
        ..ClientOptions::default()
    })
    .unwrap();
    client.start().unwrap();
    let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    assert_eq!(
        cfg.dns,
        vec![
            "1.1.1.1".parse::<IpAddr>().unwrap(),
            "2001:4860:4860::8888".parse::<IpAddr>().unwrap()
        ]
    );
    assert_eq!(
        cfg.dhcp_options,
        vec![
            "DNS 1.1.1.1".to_string(),
            "DNS6 2001:4860:4860::8888".to_string()
        ]
    );
    let _ = client.close();
    let _ = server.close();

    // 2. UDP PacketConn injection + Authenticator
    let udp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let injected_conn = Arc::new(UdpTransportPacketConn::new(udp_sock).unwrap());
    let bound_addr = injected_conn.local_addr().unwrap().to_string();
    let (auth_tx, auth_rx) = mpsc::channel();

    let udp_server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            packet_conn: Some(injected_conn),
            protocol: "udp".to_string(),
            ..ServerTransportOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("server.crt"),
            key: pki_fixture_material_content("server.key"),
            ..ServerTLSOptions::default()
        },
        authentication: ServerAuthenticationOptions {
            authenticator: Some(Arc::new(move |_ctx, user, pass| {
                let _ = auth_tx.send((user.to_string(), pass.to_string()));
                if user == "user-a" && pass == "pass-a" {
                    Ok(())
                } else {
                    Err(Error::sentinel(ErrorKind::AuthenticationFailed))
                }
            })),
            duplicate_cn: false,
        },
        ..ServerOptions::default()
    })
    .unwrap();
    udp_server.start().unwrap();

    let udp_client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: client_transport_options(&bound_addr, "udp"),
        tls: ClientTLSOptions {
            certificate_authority: pki_fixture_material_content("ca.crt"),
            certificate: pki_fixture_material_content("client.crt"),
            key: pki_fixture_material_content("client.key"),
            ..ClientTLSOptions::default()
        },
        authentication: ClientAuthenticationOptions {
            username: "user-a".to_string(),
            password: "pass-a".to_string(),
            ..ClientAuthenticationOptions::default()
        },
        ..ClientOptions::default()
    })
    .unwrap();
    udp_client.start().unwrap();
    wait_for_client_ready(&udp_client, Duration::from_secs(5));
    let creds = auth_rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(creds, ("user-a".to_string(), "pass-a".to_string()));
    let _ = udp_client.close();
    let _ = udp_server.close();
}

#[test]
fn loopback_matrix_control_wrappers_p2p_route_nopull_lzo_and_fragmentation() {
    // 1. tls-auth + route_nopull over UDP
    {
        let listen = reserve_listen_address("udp");
        let server = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen.clone(),
                protocol: "udp".to_string(),
                ..ServerTransportOptions::default()
            },
            tls: ServerTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("server.crt"),
                key: pki_fixture_material_path("server.key"),
                auth: pki_fixture_material_path("ta.key"),
                ..ServerTLSOptions::default()
            },
            key_direction: 0,
            tunnel: ServerTunnelOptions {
                address_pools: vec![parse_prefix("10.8.0.0/24")],
                topology: "subnet".to_string(),
                ..ServerTunnelOptions::default()
            },
            push: ServerPushOptions {
                routes: vec![parse_prefix("10.9.0.0/24")],
                dns: vec!["1.1.1.1".parse().unwrap()],
                redirect_gateway: true,
                ..ServerPushOptions::default()
            },
            ..ServerOptions::default()
        })
        .unwrap();
        server.start().unwrap();

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, "udp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                auth: pki_fixture_material_path("ta.key"),
                ..ClientTLSOptions::default()
            },
            key_direction: 1,
            pull: ClientPullOptions {
                enabled: true,
                route_no_pull: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
        assert_eq!(cfg.local_ipv4, vec![parse_prefix("10.8.0.2/24")]);
        assert!(cfg.ipv4_routes.is_empty());
        assert_eq!(cfg.route_gateway, Some("10.8.0.1".parse().unwrap()));
        assert!(!cfg.redirect_gateway);
        assert!(cfg.dns.is_empty());
        common::try_echo_client_through_server(
            &client,
            &server,
            b"tls-auth-echo",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = client.close();
        let _ = server.close();
    }

    // 2a. tls-crypt + server without address_pools (accepts client-configured tunnel source)
    {
        let listen = reserve_listen_address("udp");
        let server = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen.clone(),
                protocol: "udp".to_string(),
                ..ServerTransportOptions::default()
            },
            tls: ServerTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("server.crt"),
                key: pki_fixture_material_path("server.key"),
                crypt: pki_fixture_material_path("tls-crypt.key"),
                ..ServerTLSOptions::default()
            },
            ..ServerOptions::default()
        })
        .unwrap();
        server.start().unwrap();

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, "udp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                crypt: pki_fixture_material_path("tls-crypt.key"),
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            tunnel: sing_openvpn::options::ClientTunnelOptions {
                local_address: vec![parse_prefix("10.44.0.2/32")],
                ..sing_openvpn::options::ClientTunnelOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        wait_for_client_ready(&client, Duration::from_secs(5));
        common::try_echo_client_through_server(
            &client,
            &server,
            b"nopool-tls-crypt-echo",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = client.close();
        let _ = server.close();
    }

    // 2b. P2P non-pull mode (`Pull.enabled = false`) against an in-process P2P TLS peer
    //     advertising `IV_PROTO_NCP_P2P | IV_PROTO_DATA_V2 | IV_PROTO_TLS_KEY_EXPORT`,
    //     verifying `EXPORTER-OpenVPN-p2p-peerid` and `EXPORTER-OpenVPN-datakeys` end-to-end.
    {
        use sing_openvpn::control::{ControlChannelIo, ControlPeerRole, TlsControlChannel};
        use sing_openvpn::crypto::{
            TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_NCP_P2P, TLS_IV_PROTO_TLS_KEY_EXPORT,
            TLS_PRF_KEY_MATERIAL_LENGTH, TlsControlProtection, TlsKeyMethodMessage,
            build_tls_key_method_2_payload, generate_tls_key_method_key_source, new_tls_data_codec,
            parse_tls_key_method_2_payload,
        };
        use sing_openvpn::data::SharedTlsStream;
        use sing_openvpn::net_io::TcpTransportConn;
        use sing_openvpn::options::ClientTunnelOptions;
        use sing_openvpn::proto::{
            Opcode, Packet, PacketConnection, SessionManager, new_packet_connection,
        };
        use sing_openvpn::tls_pki::{
            OPENVPN_DATA_KEYS_EXPORTER_LABEL, OPENVPN_P2P_PEER_ID_EXPORTER_LABEL, accept_tls,
            build_tls_server_config,
        };
        use std::net::TcpListener;
        use std::sync::mpsc;

        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let p2p_addr = tcp_listener.local_addr().unwrap().to_string();
        let (rx_data_tx, rx_data_rx) = mpsc::channel::<Packet>();

        let p2p_peer_thread = thread::spawn(move || {
            let (tcp_stream, _) = tcp_listener.accept().unwrap();
            let pkt_conn: Arc<dyn PacketConnection> =
                new_packet_connection(Arc::new(TcpTransportConn::new(tcp_stream).unwrap()), "tcp")
                    .unwrap();
            let raw_reset = pkt_conn.read_packet().unwrap();
            let reset_pkt = Packet::parse(&raw_reset).unwrap();
            let session_mgr = Arc::new(SessionManager::new().unwrap());
            session_mgr.set_remote_session_id(reset_pkt.local_session_id);
            let srv_reset = session_mgr
                .new_hard_reset_server_v2_packet(&[reset_pkt.id])
                .unwrap();
            pkt_conn.write_packet(&srv_reset.bytes().unwrap()).unwrap();

            let tx_clone = rx_data_tx.clone();
            let channel = TlsControlChannel::new(
                Arc::clone(&pkt_conn),
                Arc::clone(&session_mgr),
                TlsControlProtection::none(),
                Some(Arc::new(move |pkts| {
                    for p in pkts {
                        let _ = tx_clone.send(p);
                    }
                })),
                None,
                Vec::new(),
            );
            channel.start_loops(true);

            let srv_tls_cfg = build_tls_server_config(&ServerOptions {
                mode: MODE_TLS.to_string(),
                tls: ServerTLSOptions {
                    certificate_authority: pki_fixture_material_path("ca.crt"),
                    certificate: pki_fixture_material_path("server.crt"),
                    key: pki_fixture_material_path("server.key"),
                    ..ServerTLSOptions::default()
                },
                ..ServerOptions::default()
            })
            .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let (ssl_stream, _) = accept_tls(
                &srv_tls_cfg.acceptor,
                ControlChannelIo::new(Arc::clone(&channel)),
            )
            .unwrap();
            let shared_tls = SharedTlsStream::new(
                ssl_stream,
                Arc::clone(&channel),
                ControlPeerRole::ExpectClientKeyMethod,
            );
            let cli_km_bytes = shared_tls.read_control_record(deadline).unwrap();
            let _cli_km = parse_tls_key_method_2_payload(&cli_km_bytes, false).unwrap();

            let iv_proto =
                TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT | TLS_IV_PROTO_NCP_P2P;
            let srv_km = build_tls_key_method_2_payload(
                true,
                &TlsKeyMethodMessage {
                    options_string: "V4,dev-type tun,link-mtu 1549,tun-mtu 1500,proto TCPv4_SERVER,cipher AES-256-GCM,auth [null-digest],keysize 256,key-method 2,tls-server".to_string(),
                    username: String::new(),
                    password: String::new(),
                    peer_info: format!("IV_VER=2.6\nIV_PROTO={iv_proto}\nIV_NCP=2\nIV_CIPHERS=AES-256-GCM\n"),
                    key_source: generate_tls_key_method_key_source(false).unwrap(),
                },
            )
            .unwrap();
            shared_tls.write_raw(&srv_km, Some(deadline)).unwrap();

            let expected_peer_id_bytes = shared_tls
                .export_keying_material(OPENVPN_P2P_PEER_ID_EXPORTER_LABEL, 3)
                .unwrap();
            let expected_peer_id: [u8; 3] = expected_peer_id_bytes.try_into().unwrap();
            let key_material = shared_tls
                .export_keying_material(
                    OPENVPN_DATA_KEYS_EXPORTER_LABEL,
                    TLS_PRF_KEY_MATERIAL_LENGTH,
                )
                .unwrap();
            let codec = new_tls_data_codec(
                &key_material,
                true,
                "AES-256-GCM",
                "SHA256",
                64,
                Duration::from_secs(15),
            )
            .unwrap();

            let incoming_data = rx_data_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(incoming_data.opcode, Opcode::DATA_V2);
            assert_eq!(incoming_data.peer_id, expected_peer_id);
            let aad = [
                (Opcode::DATA_V2.as_u8() << 3) | (incoming_data.key_id & 0x07),
                expected_peer_id[0],
                expected_peer_id[1],
                expected_peer_id[2],
            ];
            let (_pkt_id, decrypted) = codec.decode(&aad, &incoming_data.payload).unwrap();

            let encrypted_reply = codec.encode(1, &aad, &decrypted).unwrap();
            let mut raw_reply = Vec::with_capacity(4 + encrypted_reply.len());
            raw_reply.extend_from_slice(&aad);
            raw_reply.extend_from_slice(&encrypted_reply);
            pkt_conn.write_packet(&raw_reply).unwrap();
            thread::sleep(Duration::from_millis(50));
            let _ = shared_tls.close();
        });

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&p2p_addr, "tcp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: false,
                ..ClientPullOptions::default()
            },
            tunnel: ClientTunnelOptions {
                local_address: vec![parse_prefix("10.44.0.2/32")],
                ..ClientTunnelOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        wait_for_client_ready(&client, Duration::from_secs(5));
        let p2p_probe = make_ipv4_test_packet("10.44.0.2", "10.44.0.1", b"p2p-peerid-echo");
        client.write_data_packet(&p2p_probe).unwrap();
        let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let echoed = client.read_data_packet(&ctx).unwrap();
        assert_eq!(echoed, p2p_probe);
        let _ = client.close();
        p2p_peer_thread.join().unwrap();
    }

    // 3. tls-crypt-v2 with CryptV2ForceCookie over UDP (stateless cookie + WKC resend)
    {
        let listen = reserve_listen_address("udp");
        let server = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen.clone(),
                protocol: "udp".to_string(),
                ..ServerTransportOptions::default()
            },
            tls: ServerTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("server.crt"),
                key: pki_fixture_material_path("server.key"),
                crypt_v2: pki_fixture_material_path("tls-crypt-v2-server.key"),
                crypt_v2_force_cookie: true,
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
            transport: client_transport_options(&listen, "udp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                crypt_v2: pki_fixture_material_path("tls-crypt-v2-client.key"),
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
        let _cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
        common::try_echo_client_through_server(
            &client,
            &server,
            b"crypt-v2-cookie-wkc",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = client.close();
        let _ = server.close();
    }
}

#[test]
fn tls_server_rejects_unowned_tunnel_sources() {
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
            duplicate_cn: true,
            ..ServerAuthenticationOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/24"), parse_prefix("fd00::/64")],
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
        wait_for_client_ready(&c, Duration::from_secs(5));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            let cfg = c.tunnel_configuration();
            if !cfg.local_ipv4.is_empty() && !cfg.local_ipv6.is_empty() {
                return (c, cfg);
            }
            assert!(std::time::Instant::now() < deadline, "dual-stack timeout");
            thread::sleep(Duration::from_millis(10));
        }
    };

    let (first_client, first_cfg) = make_client();
    let (second_client, second_cfg) = make_client();
    let first_v4 = first_cfg.local_ipv4[0].addr();
    let second_v4 = second_cfg.local_ipv4[0].addr();
    let first_v6 = first_cfg.local_ipv6[0].addr();
    let second_v6 = second_cfg.local_ipv6[0].addr();
    assert_ne!(first_v4, second_v4);
    assert_ne!(first_v6, second_v6);

    // Owned IPv4 and IPv6 packets are delivered
    for valid_pkt in [
        make_ipv4_test_packet(&first_v4.to_string(), "10.8.0.1", b"owned-v4"),
        make_ipv6_test_packet(&first_v6.to_string(), "fd00::1", b"owned-v6"),
    ] {
        first_client.write_data_packet(&valid_pkt).unwrap();
        let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(2));
        let got = server.read_data_packet_buffer(&ctx).unwrap();
        assert_eq!(got.buffer.bytes(), valid_pkt.as_slice());
    }

    // Unowned / malformed / link-local packets are dropped
    let bad_packets = vec![
        make_ipv4_test_packet(&second_v4.to_string(), "10.8.0.1", b"spoofed-v4"),
        make_ipv4_test_packet("10.8.0.99", "10.8.0.1", b"unassigned-v4"),
        make_ipv6_test_packet(&second_v6.to_string(), "fd00::1", b"spoofed-v6"),
        make_ipv6_test_packet("fd00::99", "fd00::1", b"unassigned-v6"),
        vec![0x45, 0, 0, 20],
        make_ipv6_test_packet("fe80::2", "fd00::1", b"link-local-v6"),
    ];
    for bad in bad_packets {
        first_client.write_data_packet(&bad).unwrap();
        let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_millis(120));
        let err = server.read_data_packet_buffer(&ctx).unwrap_err();
        assert!(
            err.is(ErrorKind::DeadlineExceeded),
            "expected timeout on dropped spoofed packet, got: {}",
            err
        );
    }

    let _ = first_client.close();
    let _ = second_client.close();
    let _ = server.close();
}

#[test]
fn mss_fix_client_server_data_path_integration() {
    struct Case {
        protocol: &'static str,
        cipher: &'static str,
        mss_fix: u32,
        mss_fix_mode: &'static str,
        inner_ipv6: bool,
        server_to_client: bool,
        boundary_cases: bool,
        expected_mss: u16,
    }

    let cases = [
        Case {
            protocol: "udp4",
            cipher: "AES-256-GCM",
            mss_fix: 0,
            mss_fix_mode: "",
            inner_ipv6: false,
            server_to_client: true,
            boundary_cases: true,
            expected_mss: 1400,
        },
        Case {
            protocol: "udp6",
            cipher: "AES-256-CBC",
            mss_fix: 0,
            mss_fix_mode: "",
            inner_ipv6: true,
            server_to_client: true,
            boundary_cases: true,
            expected_mss: 1327,
        },
        Case {
            protocol: "tcp4",
            cipher: "AES-256-CBC",
            mss_fix: 0,
            mss_fix_mode: "",
            inner_ipv6: true,
            server_to_client: false,
            boundary_cases: false,
            expected_mss: 1327,
        },
        Case {
            protocol: "tcp6",
            cipher: "AES-256-GCM",
            mss_fix: 0,
            mss_fix_mode: "",
            inner_ipv6: false,
            server_to_client: true,
            boundary_cases: false,
            expected_mss: 1366,
        },
        Case {
            protocol: "udp4",
            cipher: "AES-256-GCM",
            mss_fix: 1200,
            mss_fix_mode: "",
            inner_ipv6: true,
            server_to_client: true,
            boundary_cases: false,
            expected_mss: 1116,
        },
        Case {
            protocol: "tcp6",
            cipher: "AES-256-CBC",
            mss_fix: 1200,
            mss_fix_mode: "",
            inner_ipv6: false,
            server_to_client: false,
            boundary_cases: false,
            expected_mss: 1091,
        },
        Case {
            protocol: "udp6",
            cipher: "AES-256-CBC",
            mss_fix: 1200,
            mss_fix_mode: MSS_FIX_MODE_FIXED,
            inner_ipv6: false,
            server_to_client: false,
            boundary_cases: false,
            expected_mss: 1160,
        },
        Case {
            protocol: "tcp4",
            cipher: "AES-256-GCM",
            mss_fix: 1200,
            mss_fix_mode: MSS_FIX_MODE_FIXED,
            inner_ipv6: true,
            server_to_client: true,
            boundary_cases: false,
            expected_mss: 1140,
        },
    ];

    for case in cases {
        let listen = reserve_listen_address(case.protocol);
        let mut srv_dc = ServerDataChannelOptions {
            ciphers: vec![case.cipher.to_string()],
            auth: "SHA256".to_string(),
            ..ServerDataChannelOptions::default()
        };
        let mut cli_dc = ClientDataChannelOptions {
            ciphers: vec![case.cipher.to_string()],
            auth: "SHA256".to_string(),
            ..ClientDataChannelOptions::default()
        };
        if case.server_to_client {
            srv_dc.mss_fix = case.mss_fix;
            srv_dc.mss_fix_mode = case.mss_fix_mode.to_string();
            cli_dc.mss_fix_disabled = true;
        } else {
            cli_dc.mss_fix = case.mss_fix;
            cli_dc.mss_fix_mode = case.mss_fix_mode.to_string();
            srv_dc.mss_fix_disabled = true;
        }

        let server = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen.clone(),
                protocol: case.protocol.to_string(),
                ..ServerTransportOptions::default()
            },
            data_channel: srv_dc,
            tls: ServerTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("server.crt"),
                key: pki_fixture_material_path("server.key"),
                ..ServerTLSOptions::default()
            },
            tunnel: ServerTunnelOptions {
                address_pools: vec![parse_prefix("10.93.0.0/24"), parse_prefix("fd93::/64")],
                topology: "subnet".to_string(),
                ..ServerTunnelOptions::default()
            },
            ..ServerOptions::default()
        })
        .unwrap();
        server.start().unwrap();

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, case.protocol),
            data_channel: cli_dc,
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
        wait_for_client_ready(&client, Duration::from_secs(5));
        let cfg = {
            let dl = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                let c = client.tunnel_configuration();
                if !c.local_ipv4.is_empty() && !c.local_ipv6.is_empty() {
                    break c;
                }
                assert!(std::time::Instant::now() < dl);
                thread::sleep(Duration::from_millis(10));
            }
        };

        let (src, dst): (IpAddr, IpAddr) = if case.inner_ipv6 {
            if case.server_to_client {
                ("fd93::1".parse().unwrap(), cfg.local_ipv6[0].addr())
            } else {
                (cfg.local_ipv6[0].addr(), "fd93::1".parse().unwrap())
            }
        } else if case.server_to_client {
            ("10.93.0.1".parse().unwrap(), cfg.local_ipv4[0].addr())
        } else {
            (cfg.local_ipv4[0].addr(), "10.93.0.1".parse().unwrap())
        };

        let exchange = |pkt: &[u8]| -> Vec<u8> {
            let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
            if case.server_to_client {
                server.write_data_packet_by_destination(pkt).unwrap();
                client.read_data_packet(&ctx).unwrap()
            } else {
                client.write_data_packet(pkt).unwrap();
                server.read_data_packet(&ctx).unwrap().payload
            }
        };

        let syn = build_tcp_syn_packet(src, dst, 65000);
        let rx = exchange(&syn);
        assert_eq!(extract_tcp_syn_mss(&rx), case.expected_mss);

        if case.boundary_cases {
            if case.inner_ipv6 {
                let mut incomplete = syn.clone();
                incomplete.push(0);
                let rx_inc = exchange(&incomplete);
                assert_eq!(extract_tcp_syn_mss(&rx_inc), 65000);
            } else {
                let mut frag = syn.clone();
                frag[6..8].copy_from_slice(&1u16.to_be_bytes());
                frag[10..12].copy_from_slice(&[0, 0]);
                let csum = internet_checksum(&frag[..20]);
                frag[10..12].copy_from_slice(&csum.to_be_bytes());
                assert_eq!(extract_tcp_syn_mss(&exchange(&frag)), 65000);

                let mut first_frag = syn.clone();
                first_frag[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
                first_frag[10..12].copy_from_slice(&[0, 0]);
                let csum2 = internet_checksum(&first_frag[..20]);
                first_frag[10..12].copy_from_slice(&csum2.to_be_bytes());
                assert_eq!(extract_tcp_syn_mss(&exchange(&first_frag)), 65000);

                let mut incomplete = syn.clone();
                incomplete.push(0);
                assert_eq!(extract_tcp_syn_mss(&exchange(&incomplete)), 65000);
            }
        }

        let _ = client.close();
        let _ = server.close();
    }
}
