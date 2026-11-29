mod common;

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::{
    GeneratedPki, client_transport_options, generate_dynamic_pki, make_ipv4_test_packet,
    parse_prefix, pki_fixture_material_path, reserve_listen_address, test_outbound_queue_factory,
    wait_for_client_ready,
};
use sing_openvpn::server::route_registry::source_from_ip_packet;
use sing_openvpn::{
    Client, ClientAuthenticationOptions, ClientDataChannelOptions, ClientOptions,
    ClientPullOptions, ClientTLSOptions, ClientTunnelOptions, Context, Error, ErrorKind,
    MODE_STATIC_KEY, MODE_TLS, Material, PeerIdentity, Server, ServerAuthenticationOptions,
    ServerDataChannelOptions, ServerOptions, ServerTLSOptions, ServerTransportOptions,
    ServerTunnelOptions, TunnelConfiguration,
};

#[derive(Clone, Default)]
struct TestUser {
    username: String,
    password: String,
    with_certificate: bool,
}

fn start_identity_server(
    pki: &GeneratedPki,
    protocol: &str,
    users: Option<HashMap<String, String>>,
    verify_client_certificate: &str,
) -> (Server, String) {
    let listen_address = reserve_listen_address(protocol);
    let mut options = ServerOptions {
        context: Some(Context::background()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen_address.clone(),
            protocol: protocol.to_string(),
            ..ServerTransportOptions::default()
        },
        tunnel: ServerTunnelOptions {
            address_pools: vec![parse_prefix("10.8.0.0/24"), parse_prefix("fd00:8::/64")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        tls: ServerTLSOptions {
            certificate_authority: Material::from_content(pki.ca_pem.clone()),
            certificate: Material::from_content(pki.server_crt.clone()),
            key: Material::from_content(pki.server_key.clone()),
            verify_client_certificate: verify_client_certificate.to_string(),
            ..ServerTLSOptions::default()
        },
        new_outbound_queue: Some(test_outbound_queue_factory()),
        ..ServerOptions::default()
    };
    if let Some(users_map) = users {
        options.authentication = ServerAuthenticationOptions {
            authenticator: Some(Arc::new(move |_ctx, username, password| {
                if users_map.get(username).is_some_and(|exp| exp == password) {
                    Ok(())
                } else {
                    Err(Error::sentinel(ErrorKind::AuthenticationFailed))
                }
            })),
            duplicate_cn: false,
        };
    }
    let server = Server::new(options).expect("create identity server");
    server.start().expect("start identity server");
    (server, listen_address)
}

fn start_identity_client(
    pki: &GeneratedPki,
    protocol: &str,
    listen_address: &str,
    user: &TestUser,
) -> (Client, TunnelConfiguration) {
    let mut options = ClientOptions {
        context: Some(Context::background()),
        mode: MODE_TLS.to_string(),
        transport: client_transport_options(listen_address, protocol),
        tls: ClientTLSOptions {
            certificate_authority: Material::from_content(pki.ca_pem.clone()),
            ..ClientTLSOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            ..ClientPullOptions::default()
        },
        ..ClientOptions::default()
    };
    if user.with_certificate {
        options.tls.certificate = Material::from_content(pki.client_crt.clone());
        options.tls.key = Material::from_content(pki.client_key.clone());
    }
    if !user.username.is_empty() {
        options.authentication = ClientAuthenticationOptions {
            username: user.username.clone(),
            password: user.password.clone(),
            ..ClientAuthenticationOptions::default()
        };
    }
    let client = Client::new(options).expect("create identity client");
    client.start().expect("start identity client");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let cfg = client.tunnel_configuration();
        if client.ready() && !cfg.local_ipv4.is_empty() && !cfg.local_ipv6.is_empty() {
            return (client, cfg);
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for client dual-stack tunnel addresses");
}

fn assert_packet_owner(
    server: &Server,
    client: &Client,
    cfg: &TunnelConfiguration,
    expected: &PeerIdentity,
) {
    let source = cfg.local_ipv4[0].addr();
    let pkt = make_ipv4_test_packet(&source.to_string(), "10.8.0.1", b"payload");
    client.write_data_packet(&pkt).expect("client write packet");
    let (read_ctx, _cancel) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let server_pkt = server
        .read_data_packet(&read_ctx)
        .expect("server read packet");
    let packet_source = source_from_ip_packet(&server_pkt.payload).expect("parse packet source");
    assert_eq!(packet_source, source);
    let mut identity = server
        .lookup_peer(packet_source)
        .expect("lookup_peer for packet source");
    assert!(!identity.peer_address.is_empty());
    identity.peer_address.clear();
    assert_eq!(&identity, expected);
}

#[test]
fn lookup_peer_identity_modes_and_ipv4_mapped_addresses() {
    let cases = [
        (
            "udp",
            Some(HashMap::from([("alice".to_string(), "secret".to_string())])),
            "",
            TestUser {
                username: "alice".to_string(),
                password: "secret".to_string(),
                with_certificate: true,
            },
            PeerIdentity {
                username: "alice".to_string(),
                common_name: "client-cert".to_string(),
                peer_address: String::new(),
            },
            "alice",
        ),
        (
            "tcp",
            None,
            "",
            TestUser {
                with_certificate: true,
                ..TestUser::default()
            },
            PeerIdentity {
                username: String::new(),
                common_name: "client-cert".to_string(),
                peer_address: String::new(),
            },
            "client-cert",
        ),
        (
            "udp",
            Some(HashMap::from([("bob".to_string(), "secret".to_string())])),
            "none",
            TestUser {
                username: "bob".to_string(),
                password: "secret".to_string(),
                with_certificate: false,
            },
            PeerIdentity {
                username: "bob".to_string(),
                common_name: String::new(),
                peer_address: String::new(),
            },
            "bob",
        ),
    ];

    for (protocol, users, verify_client, user, want, want_name) in cases {
        let pki = generate_dynamic_pki("client-cert");
        let (server, listen_addr) = start_identity_server(&pki, protocol, users, verify_client);
        let (client, cfg) = start_identity_client(&pki, protocol, &listen_addr, &user);

        for addr in [cfg.local_ipv4[0].addr(), cfg.local_ipv6[0].addr()] {
            let mut identity = server.lookup_peer(addr).expect("peer must own address");
            assert!(!identity.peer_address.is_empty());
            assert_eq!(identity.name(), want_name);
            identity.peer_address.clear();
            assert_eq!(identity, want);
        }

        let IpAddr::V4(v4) = cfg.local_ipv4[0].addr() else {
            unreachable!();
        };
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        let mapped_id = server
            .lookup_peer(mapped)
            .expect("IPv4-mapped lookup must resolve");
        assert_eq!(mapped_id.name(), want.name());

        assert_packet_owner(&server, &client, &cfg, &want);
        let _ = client.close();
        let _ = server.close();
    }
}

#[test]
fn lookup_peer_separates_concurrent_users() {
    let pki = generate_dynamic_pki("client-cert");
    let users = HashMap::from([
        ("alice".to_string(), "a".to_string()),
        ("bob".to_string(), "b".to_string()),
        ("carol".to_string(), "c".to_string()),
    ]);
    let (server, listen_addr) = start_identity_server(&pki, "udp", Some(users.clone()), "none");

    thread::scope(|s| {
        let mut handles = Vec::new();
        for (username, password) in &users {
            let srv = server.clone();
            let addr = listen_addr.clone();
            let pki_ref = &pki;
            handles.push(s.spawn(move || {
                let (client, cfg) = start_identity_client(
                    pki_ref,
                    "udp",
                    &addr,
                    &TestUser {
                        username: username.clone(),
                        password: password.clone(),
                        with_certificate: false,
                    },
                );
                let identity = srv
                    .lookup_peer(cfg.local_ipv4[0].addr())
                    .expect("concurrent user peer lookup");
                assert_eq!(&identity.username, username);
                client
            }));
        }
        let clients: Vec<Client> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for c in clients {
            let _ = c.close();
        }
    });
    let _ = server.close();
}

#[test]
fn lookup_peer_released_after_disconnect_and_unassigned() {
    let pki = generate_dynamic_pki("client-cert");
    let users = HashMap::from([("alice".to_string(), "secret".to_string())]);
    let (server, listen_addr) = start_identity_server(&pki, "tcp", Some(users), "none");
    let (client, cfg) = start_identity_client(
        &pki,
        "tcp",
        &listen_addr,
        &TestUser {
            username: "alice".to_string(),
            password: "secret".to_string(),
            with_certificate: false,
        },
    );
    let assigned = cfg.local_ipv4[0].addr();
    assert!(server.lookup_peer(assigned).is_some());
    assert!(
        server
            .lookup_peer(IpAddr::V4(Ipv4Addr::new(10, 8, 0, 200)))
            .is_none()
    );

    client.close().expect("close client");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut released = false;
    while Instant::now() < deadline {
        if server.lookup_peer(assigned).is_none() {
            released = true;
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        released,
        "{} still had a peer after client closed",
        assigned
    );
    let _ = server.close();
}

#[test]
fn lookup_peer_static_key_mode_has_no_peer_identity() {
    let listen_addr = reserve_listen_address("tcp");
    let server = Server::new(ServerOptions {
        mode: MODE_STATIC_KEY.to_string(),
        transport: ServerTransportOptions {
            listen_address: listen_addr.clone(),
            protocol: "tcp".to_string(),
            ..ServerTransportOptions::default()
        },
        data_channel: ServerDataChannelOptions {
            cipher: "AES-256-CBC".to_string(),
            auth: "SHA256".to_string(),
            ..ServerDataChannelOptions::default()
        },
        tunnel: ServerTunnelOptions {
            local_address: vec![parse_prefix("10.55.0.1/32")],
            vpn_gateway: Some("10.55.0.2".parse().unwrap()),
            ..ServerTunnelOptions::default()
        },
        static_key: pki_fixture_material_path("static.key"),
        key_direction: 0,
        new_outbound_queue: Some(test_outbound_queue_factory()),
        ..ServerOptions::default()
    })
    .expect("create static_key server");
    server.start().expect("start static_key server");

    let client = Client::new(ClientOptions {
        mode: MODE_STATIC_KEY.to_string(),
        transport: client_transport_options(&listen_addr, "tcp"),
        data_channel: ClientDataChannelOptions {
            cipher: "AES-256-CBC".to_string(),
            auth: "SHA256".to_string(),
            ..ClientDataChannelOptions::default()
        },
        tunnel: ClientTunnelOptions {
            local_address: vec![parse_prefix("10.55.0.2/32")],
            vpn_gateway: Some("10.55.0.1".parse().unwrap()),
            ..ClientTunnelOptions::default()
        },
        static_key: pki_fixture_material_path("static.key"),
        key_direction: 1,
        ..ClientOptions::default()
    })
    .expect("create static_key client");
    client.start().expect("start static_key client");
    wait_for_client_ready(&client, Duration::from_secs(5));

    let pkt = make_ipv4_test_packet("10.55.0.2", "10.55.0.1", b"static-ping");
    client.write_data_packet(&pkt).unwrap();
    let (ctx, _cancel) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
    let received = server.read_data_packet(&ctx).unwrap();
    assert_eq!(received.payload, pkt);

    // Static key mode has no authenticated peer identity
    assert!(server.lookup_peer("10.55.0.2".parse().unwrap()).is_none());
    assert!(
        server
            .route_outbound(&make_ipv4_test_packet("10.55.0.1", "10.55.0.2", b"reply"))
            .is_some()
    );

    let _ = client.close();
    let _ = server.close();
}
