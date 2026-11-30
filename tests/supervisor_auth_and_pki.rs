mod common;

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use common::{
    client_transport_options, parse_prefix, pki_fixture_material_path, reserve_listen_address,
    test_outbound_queue_factory, try_echo_client_through_server, wait_for_client_ifconfig,
    wait_for_client_ready,
};
use rama_boring::asn1::Asn1Time;
use rama_boring::bn::{BigNum, MsbOption};
use rama_boring::hash::MessageDigest;
use rama_boring::pkey::PKey;
use rama_boring::rsa::Rsa;
use rama_boring::x509::extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use rama_boring::x509::{X509, X509Builder, X509NameBuilder};
use sing_openvpn::auth::parse_scrv1_password;
use sing_openvpn::context::Context;
use sing_openvpn::control::{
    ControlChannelIo, ControlPeerRole, TlsControlChannel, tls_control_string_payload,
};
use sing_openvpn::crypto::{
    TLS_IV_PROTO_AUTH_FAIL_TEMP, TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_TLS_KEY_EXPORT,
    TlsControlProtection, TlsKeyMethodMessage, build_tls_key_method_2_payload,
    generate_tls_key_method_key_source, parse_tls_key_method_2_payload,
};
use sing_openvpn::data::SharedTlsStream;
use sing_openvpn::error::{Error, ErrorKind};
use sing_openvpn::net_io::{TcpTransportConn, TransportConn, TransportListener};
use sing_openvpn::options::{
    ChallengeKind, ChallengeResponse, ClientAuthenticationOptions, ClientOptions,
    ClientPullOptions, ClientTLSOptions, ClientTransportOptions, MODE_TLS, Material, Remote,
    ServerAuthenticationOptions, ServerOptions, ServerTLSOptions, ServerTransportOptions,
    ServerTunnelOptions,
};
use sing_openvpn::proto::{Packet, SessionManager, new_packet_connection};
use sing_openvpn::tls_pki::{accept_tls, build_tls_server_config};
use sing_openvpn::{Client, Server};

#[test]
fn client_supervisor_advances_address_index_and_handles_remote_exhausted() {
    let listen = reserve_listen_address("tcp");
    let srv_sock_addr: SocketAddr = listen.parse().unwrap();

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
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let seen_calls: Arc<Mutex<Vec<(String, usize)>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_calls);

    let client = Client::new(ClientOptions {
        mode: MODE_TLS.to_string(),
        transport: ClientTransportOptions {
            protocol: "tcp".to_string(),
            remotes: vec![
                Remote {
                    host: "first.example".to_string(),
                    port: srv_sock_addr.port(),
                    protocol: "tcp".to_string(),
                },
                Remote {
                    host: "second.example".to_string(),
                    port: srv_sock_addr.port(),
                    protocol: "tcp".to_string(),
                },
            ],
            dial_context_with_address_index: Some(Arc::new(move |_ctx, _net, addr, idx| {
                seen_clone.lock().unwrap().push((addr.to_string(), idx));
                if addr.starts_with("first.example:") {
                    if idx == 0 {
                        return Err(Error::from(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "first addr 0 refused",
                        )));
                    }
                    // Exhaust remaining addresses of first remote -> supervisor advances to second.example idx 0!
                    return Err(Error::sentinel(ErrorKind::RemoteAddressExhausted));
                }
                if addr.starts_with("second.example:") && idx == 0 {
                    return Err(Error::from(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "second addr 0 refused",
                    )));
                }
                // second.example idx == 1 succeeds!
                let conn =
                    TcpTransportConn::connect_timeout(srv_sock_addr, Duration::from_secs(3))?;
                Ok(Arc::new(conn) as Arc<dyn TransportConn>)
            })),
            ..ClientTransportOptions::default()
        },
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
    let _cfg = wait_for_client_ifconfig(&client, Duration::from_secs(8));
    try_echo_client_through_server(&client, &server, b"cursor-advanced", Duration::from_secs(5))
        .unwrap();

    let recorded = seen_calls.lock().unwrap().clone();
    assert!(
        recorded.len() >= 4,
        "expected >=4 dial calls, got {recorded:?}"
    );
    assert_eq!(recorded[0].1, 0);
    assert!(recorded[0].0.starts_with("first.example:"));
    assert_eq!(recorded[1].1, 1);
    assert!(recorded[1].0.starts_with("first.example:"));
    assert_eq!(recorded[2].1, 0);
    assert!(recorded[2].0.starts_with("second.example:"));
    assert_eq!(recorded[3].1, 1);
    assert!(recorded[3].0.starts_with("second.example:"));

    let _ = client.close();
    let _ = server.close();
}

struct DroppableTcpListener {
    inner: TcpListener,
    accepted_conns: Arc<Mutex<Vec<Arc<TcpTransportConn>>>>,
    closed: AtomicBool,
}

impl TransportListener for DroppableTcpListener {
    fn accept(&self) -> io::Result<(Arc<dyn TransportConn>, SocketAddr)> {
        loop {
            if self.closed.load(Ordering::SeqCst) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "listener closed"));
            }
            match self.inner.accept() {
                Ok((stream, peer)) => {
                    let wrapped = Arc::new(TcpTransportConn::new(stream)?);
                    self.accepted_conns
                        .lock()
                        .unwrap()
                        .push(Arc::clone(&wrapped));
                    return Ok((wrapped, peer));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn close(&self) -> io::Result<()> {
        self.closed.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

#[test]
fn client_supervisor_reconnects_after_server_drop_and_preserves_blocking_read() {
    let raw_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    raw_listener.set_nonblocking(true).unwrap();
    let listen_addr = raw_listener.local_addr().unwrap().to_string();
    let accepted_conns: Arc<Mutex<Vec<Arc<TcpTransportConn>>>> = Arc::new(Mutex::new(Vec::new()));
    let custom_listener = Arc::new(DroppableTcpListener {
        inner: raw_listener,
        accepted_conns: Arc::clone(&accepted_conns),
        closed: AtomicBool::new(false),
    });

    let server = Server::new(ServerOptions {
        new_outbound_queue: Some(test_outbound_queue_factory()),
        mode: MODE_TLS.to_string(),
        transport: ServerTransportOptions {
            listener: Some(custom_listener),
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
            address_pools: vec![parse_prefix("10.8.0.0/24")],
            topology: "subnet".to_string(),
            ..ServerTunnelOptions::default()
        },
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    let client = Arc::new(
        Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen_addr, "tcp"),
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
        .unwrap(),
    );
    client.start().unwrap();
    let _cfg1 = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    try_echo_client_through_server(&client, &server, b"before-tcp-drop", Duration::from_secs(5))
        .unwrap();

    // Start a blocking `read_data_packet` on client BEFORE dropping TCP connection
    let client_reader = Arc::clone(&client);
    let reader_handle = thread::spawn(move || {
        let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(8));
        client_reader.read_data_packet(&ctx)
    });
    thread::sleep(Duration::from_millis(50));

    // Forcibly close server's accepted TCP socket -> client supervisor must reconnect automatically!
    for conn in accepted_conns.lock().unwrap().drain(..) {
        let _ = conn.close();
    }

    // Wait until a second TCP connection is accepted and client becomes ready again
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if !accepted_conns.lock().unwrap().is_empty() && client.ready() {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "client did not reconnect"
        );
        thread::sleep(Duration::from_millis(25));
    }
    let cfg2 = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    let cli_ip2 = cfg2.local_ipv4[0].addr().to_string();

    // Send a packet from server to client's reconnected tunnel address -> wakes the pre-existing reader!
    let pushed_pkt = common::make_ipv4_test_packet("10.8.0.1", &cli_ip2, b"across-reconnect");
    server
        .write_data_packet_by_destination(&pushed_pkt)
        .unwrap();
    let got_across = reader_handle.join().unwrap().unwrap();
    assert_eq!(got_across, pushed_pkt);

    let _ = client.close();
    let _ = server.close();
}

#[test]
fn terminal_auth_failure_context_cancel_and_callback_close_contracts() {
    // 1. Terminal auth failure (`auth_retry: "none"`) unblocks `read_data_packet_buffer`
    {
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
                authenticator: Some(Arc::new(|_, _, _| {
                    Err(Error::sentinel(ErrorKind::AuthenticationFailed))
                })),
                ..ServerAuthenticationOptions::default()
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
            transport: client_transport_options(&listen, "tcp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            authentication: ClientAuthenticationOptions {
                username: "bad".to_string(),
                password: "wrong".to_string(),
                auth_retry: "none".to_string(),
                ..ClientAuthenticationOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();
        let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let err = client.read_data_packet_buffer(&ctx).unwrap_err();
        assert!(
            err.is(ErrorKind::AuthenticationFailed),
            "expected terminal auth failure, got {err:?}"
        );
        let _ = client.close();
        let _ = server.close();
    }

    // 2. Calling `client.close()` inside `on_tunnel_configuration` callback does NOT deadlock
    {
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
            ..ServerOptions::default()
        })
        .unwrap();
        server.start().unwrap();

        let client_slot: Arc<Mutex<Option<Arc<Client>>>> = Arc::new(Mutex::new(None));
        let slot_cb = Arc::clone(&client_slot);
        let closed_signal = Arc::new((Mutex::new(false), Condvar::new()));
        let sig_cb = Arc::clone(&closed_signal);

        let client = Arc::new(
            Client::new(ClientOptions {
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
                on_tunnel_configuration: Some(Arc::new(move |_ev| {
                    if let Some(c) = slot_cb.lock().unwrap().clone() {
                        let _ = c.close();
                        let (l, cv) = &*sig_cb;
                        *l.lock().unwrap() = true;
                        cv.notify_all();
                    }
                    Ok(())
                })),
                ..ClientOptions::default()
            })
            .unwrap(),
        );
        *client_slot.lock().unwrap() = Some(Arc::clone(&client));
        client.start().unwrap();

        let (l, cv) = &*closed_signal;
        let (g, _) = cv
            .wait_timeout_while(l.lock().unwrap(), Duration::from_secs(5), |done| !*done)
            .unwrap();
        assert!(
            *g,
            "on_tunnel_configuration close() deadlocked or never ran"
        );
        let _ = server.close();
    }

    // 3. Construction `Context` cancellation unblocks `client.read_data_packet_buffer` with `ClientClosed`,
    //    and `server.close()` cancels blocking `Authenticator` and unblocks `server.read_data_packet_buffer` with `ServerClosed`.
    {
        let listen = reserve_listen_address("tcp");
        let auth_entered = Arc::new((Mutex::new(false), Condvar::new()));
        let auth_canceled = Arc::new(AtomicBool::new(false));
        let enter_cb = Arc::clone(&auth_entered);
        let cancel_cb = Arc::clone(&auth_canceled);

        let server = Arc::new(
            Server::new(ServerOptions {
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
                    authenticator: Some(Arc::new(move |ctx, _, _| {
                        let (l, cv) = &*enter_cb;
                        *l.lock().unwrap() = true;
                        cv.notify_all();
                        let _ = ctx.sleep(Duration::from_secs(30));
                        if ctx.is_done() {
                            cancel_cb.store(true, Ordering::SeqCst);
                        }
                        Err(Error::sentinel(ErrorKind::AuthenticationFailed))
                    })),
                    ..ServerAuthenticationOptions::default()
                },
                tunnel: ServerTunnelOptions {
                    address_pools: vec![parse_prefix("10.8.0.0/24")],
                    topology: "subnet".to_string(),
                    ..ServerTunnelOptions::default()
                },
                ..ServerOptions::default()
            })
            .unwrap(),
        );
        server.start().unwrap();

        let (cli_base_ctx, cli_base_cancel) = Context::background().with_cancel();
        let client = Arc::new(
            Client::new(ClientOptions {
                context: Some(cli_base_ctx),
                mode: MODE_TLS.to_string(),
                transport: client_transport_options(&listen, "tcp"),
                tls: ClientTLSOptions {
                    certificate_authority: pki_fixture_material_path("ca.crt"),
                    certificate: pki_fixture_material_path("client.crt"),
                    key: pki_fixture_material_path("client.key"),
                    ..ClientTLSOptions::default()
                },
                authentication: ClientAuthenticationOptions {
                    username: "u".to_string(),
                    password: "p".to_string(),
                    ..ClientAuthenticationOptions::default()
                },
                pull: ClientPullOptions {
                    enabled: true,
                    ..ClientPullOptions::default()
                },
                ..ClientOptions::default()
            })
            .unwrap(),
        );
        client.start().unwrap();

        let srv_reader = Arc::clone(&server);
        let srv_read_handle = thread::spawn(move || {
            let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
            srv_reader.read_data_packet_buffer(&ctx)
        });

        let cli_reader = Arc::clone(&client);
        let cli_read_handle = thread::spawn(move || {
            let (ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
            cli_reader.read_data_packet_buffer(&ctx)
        });

        let (l, cv) = &*auth_entered;
        let (g, _) = cv
            .wait_timeout_while(l.lock().unwrap(), Duration::from_secs(5), |entered| {
                !*entered
            })
            .unwrap();
        assert!(*g, "authenticator was not entered");

        cli_base_cancel.cancel();
        let cli_err = cli_read_handle.join().unwrap().unwrap_err();
        assert!(
            cli_err.is(ErrorKind::ClientClosed) || cli_err.is(ErrorKind::Canceled),
            "unexpected client read error: {cli_err:?}"
        );

        let _ = server.close();
        let srv_err = srv_read_handle.join().unwrap().unwrap_err();
        assert!(
            srv_err.is(ErrorKind::ServerClosed),
            "expected ServerClosed, got {srv_err:?}"
        );
        assert!(
            auth_canceled.load(Ordering::SeqCst),
            "server.close() must cancel in-flight Authenticator context"
        );
        let _ = client.close();
    }
}

#[test]
fn client_lifecycle_suspend_resume_and_restart_session() {
    let listen = reserve_listen_address("udp");
    let handshake_count = Arc::new(AtomicUsize::new(0));
    let hs_cb = Arc::clone(&handshake_count);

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
            ..ServerTLSOptions::default()
        },
        authentication: ServerAuthenticationOptions {
            authenticator: Some(Arc::new(move |_, _, _| {
                hs_cb.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })),
            duplicate_cn: true,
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
            ..ClientTLSOptions::default()
        },
        authentication: ClientAuthenticationOptions {
            username: "lifecycle-user".to_string(),
            password: "ok".to_string(),
            ..ClientAuthenticationOptions::default()
        },
        pull: ClientPullOptions {
            enabled: true,
            ..ClientPullOptions::default()
        },
        ..ClientOptions::default()
    })
    .unwrap();
    client.start().unwrap();
    let _ = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    assert_eq!(handshake_count.load(Ordering::SeqCst), 1);

    // Suspend -> session terminates and stays offline while suspended
    client.suspend();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while client.ready() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(!client.ready());
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        handshake_count.load(Ordering::SeqCst),
        1,
        "must not reconnect while suspended"
    );

    // Resume -> reconnects cleanly!
    client.resume();
    wait_for_client_ready(&client, Duration::from_secs(5));
    let _ = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    assert_eq!(handshake_count.load(Ordering::SeqCst), 2);
    try_echo_client_through_server(&client, &server, b"after-resume", Duration::from_secs(5))
        .unwrap();

    // RestartSession -> drops active session and reconnects cleanly!
    client.restart_session();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while handshake_count.load(Ordering::SeqCst) < 3 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    wait_for_client_ready(&client, Duration::from_secs(5));
    let _ = wait_for_client_ifconfig(&client, Duration::from_secs(5));
    assert_eq!(handshake_count.load(Ordering::SeqCst), 3);
    try_echo_client_through_server(
        &client,
        &server,
        b"after-restart-session",
        Duration::from_secs(5),
    )
    .unwrap();

    let _ = client.close();
    let _ = server.close();
}

#[test]
fn interactive_static_scrv1_and_dynamic_crv1_challenge_end_to_end() {
    // 1. Static challenge (`static_challenge` -> client prompts Secret challenge BEFORE connecting,
    //    then packs `SCRV1:<base64(pass)>:<base64(otp)>` in Key-Method 2 password!)
    {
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
                authenticator: Some(Arc::new(|_, user, packed_pass| {
                    let Some((pass, otp)) = parse_scrv1_password(packed_pass) else {
                        return Err(Error::sentinel(ErrorKind::AuthenticationFailed));
                    };
                    if user == "alice" && pass == "hunter2" && otp == "654321" {
                        Ok(())
                    } else {
                        Err(Error::sentinel(ErrorKind::AuthenticationFailed))
                    }
                })),
                ..ServerAuthenticationOptions::default()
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
            transport: client_transport_options(&listen, "tcp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            authentication: ClientAuthenticationOptions {
                username: "alice".to_string(),
                password: "hunter2".to_string(),
                auth_retry: "interact".to_string(),
                static_challenge: "Enter TOTP code:".to_string(),
                static_challenge_echo: true,
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();

        // Wait for pending static challenge
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let ch = loop {
            if let Some(c) = client.pending_challenge() {
                break c;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for static challenge"
            );
            thread::sleep(Duration::from_millis(15));
        };
        assert_eq!(ch.kind, ChallengeKind::Secret);
        assert_eq!(ch.message, "Enter TOTP code:");
        assert!(ch.echo);

        client
            .complete_challenge(
                &ch.id,
                ChallengeResponse {
                    secret: "654321".to_string(),
                    ..ChallengeResponse::default()
                },
            )
            .unwrap();

        let _ = wait_for_client_ifconfig(&client, Duration::from_secs(5));
        try_echo_client_through_server(&client, &server, b"scrv1-ok", Duration::from_secs(5))
            .unwrap();
        let _ = client.close();
        let _ = server.close();
    }

    // 2. Dynamic CRV1 challenge (`AUTH_FAILED,CRV1:R,E:state-42:<b64(bob)>:Enter SMS code`)
    //    Client pauses on `pending_challenge()`, caller calls `complete_challenge()`, client
    //    reconnects with username="bob" and password="CRV1::state-42::999888"!
    {
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp_listener.local_addr().unwrap().to_string();

        let server_thread = thread::spawn(move || {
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

            // Connection 1: send Key-Method 2, read PUSH_REQUEST, reply AUTH_FAILED,CRV1:...
            {
                let (s1, _) = tcp_listener.accept().unwrap();
                let pc1 =
                    new_packet_connection(Arc::new(TcpTransportConn::new(s1).unwrap()), "tcp")
                        .unwrap();
                let raw_r = pc1.read_packet().unwrap();
                let r_pkt = Packet::parse(&raw_r).unwrap();
                let sm = Arc::new(SessionManager::new().unwrap());
                sm.set_remote_session_id(r_pkt.local_session_id);
                let sr = sm.new_hard_reset_server_v2_packet(&[r_pkt.id]).unwrap();
                pc1.write_packet(&sr.bytes().unwrap()).unwrap();

                let ch1 = TlsControlChannel::new(
                    Arc::clone(&pc1),
                    Arc::clone(&sm),
                    TlsControlProtection::none(),
                    None,
                    None,
                    Vec::new(),
                );
                ch1.start_loops(true);
                let dl = std::time::Instant::now() + Duration::from_secs(5);
                let (ssl1, _) = accept_tls(
                    &srv_tls_cfg.acceptor,
                    ControlChannelIo::new(Arc::clone(&ch1)),
                )
                .unwrap();
                let st1 = SharedTlsStream::new(
                    ssl1,
                    Arc::clone(&ch1),
                    ControlPeerRole::ExpectClientKeyMethod,
                );
                let ckm =
                    parse_tls_key_method_2_payload(&st1.read_control_record(dl).unwrap(), false)
                        .unwrap();
                assert_eq!(ckm.username, "bob");
                assert_eq!(ckm.password, "initial-pass");

                let iv_proto = TLS_IV_PROTO_DATA_V2
                    | TLS_IV_PROTO_TLS_KEY_EXPORT
                    | TLS_IV_PROTO_AUTH_FAIL_TEMP;
                let skm = build_tls_key_method_2_payload(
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
                st1.write_raw(&skm, Some(dl)).unwrap();
                let _push_req = st1.read_control_record(dl).unwrap();
                let b64_bob = BASE64_STANDARD.encode(b"bob");
                let crv1_msg = format!("AUTH_FAILED,CRV1:R,E:state-42:{b64_bob}:Enter SMS code");
                st1.write_raw(&tls_control_string_payload(crv1_msg.as_bytes()), Some(dl))
                    .unwrap();
                ch1.wait_for_reliable_delivery(Duration::from_millis(200));
                let _ = st1.close();
            }

            // Connection 2: verify CRV1 response password == "CRV1::state-42::999888" and push reply!
            {
                let (s2, _) = tcp_listener.accept().unwrap();
                let pc2 =
                    new_packet_connection(Arc::new(TcpTransportConn::new(s2).unwrap()), "tcp")
                        .unwrap();
                let raw_r = pc2.read_packet().unwrap();
                let r_pkt = Packet::parse(&raw_r).unwrap();
                let sm = Arc::new(SessionManager::new().unwrap());
                sm.set_remote_session_id(r_pkt.local_session_id);
                let sr = sm.new_hard_reset_server_v2_packet(&[r_pkt.id]).unwrap();
                pc2.write_packet(&sr.bytes().unwrap()).unwrap();

                let ch2 = TlsControlChannel::new(
                    Arc::clone(&pc2),
                    Arc::clone(&sm),
                    TlsControlProtection::none(),
                    None,
                    None,
                    Vec::new(),
                );
                ch2.start_loops(true);
                let dl = std::time::Instant::now() + Duration::from_secs(5);
                let (ssl2, _) = accept_tls(
                    &srv_tls_cfg.acceptor,
                    ControlChannelIo::new(Arc::clone(&ch2)),
                )
                .unwrap();
                let st2 = SharedTlsStream::new(
                    ssl2,
                    Arc::clone(&ch2),
                    ControlPeerRole::ExpectClientKeyMethod,
                );
                let ckm2 =
                    parse_tls_key_method_2_payload(&st2.read_control_record(dl).unwrap(), false)
                        .unwrap();
                assert_eq!(ckm2.username, "bob");
                assert_eq!(ckm2.password, "CRV1::state-42::999888");

                let iv_proto = TLS_IV_PROTO_DATA_V2 | TLS_IV_PROTO_TLS_KEY_EXPORT;
                let skm2 = build_tls_key_method_2_payload(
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
                st2.write_raw(&skm2, Some(dl)).unwrap();
                let _push_req2 = st2.read_control_record(dl).unwrap();
                let push_reply = "PUSH_REPLY,topology subnet,route-gateway 10.8.0.1,ifconfig 10.8.0.2 255.255.255.0,peer-id 0,cipher AES-256-GCM,protocol-flags cc-exit tls-ekm";
                st2.write_raw(&tls_control_string_payload(push_reply.as_bytes()), Some(dl))
                    .unwrap();
                thread::sleep(Duration::from_millis(150));
                let _ = st2.close();
            }
        });

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&addr, "tcp"),
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                ..ClientTLSOptions::default()
            },
            authentication: ClientAuthenticationOptions {
                username: "bob".to_string(),
                password: "initial-pass".to_string(),
                auth_retry: "interact".to_string(),
                ..ClientAuthenticationOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client.start().unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let crv1_ch = loop {
            if let Some(c) = client.pending_challenge() {
                break c;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for CRV1 challenge"
            );
            thread::sleep(Duration::from_millis(15));
        };
        assert_eq!(crv1_ch.kind, ChallengeKind::Secret);
        assert_eq!(crv1_ch.username, "bob");
        assert_eq!(crv1_ch.message, "Enter SMS code");
        assert!(crv1_ch.echo);

        client
            .complete_challenge(
                &crv1_ch.id,
                ChallengeResponse {
                    secret: "999888".to_string(),
                    ..ChallengeResponse::default()
                },
            )
            .unwrap();

        let cfg = wait_for_client_ifconfig(&client, Duration::from_secs(5));
        assert_eq!(cfg.local_ipv4, vec![parse_prefix("10.8.0.2/24")]);
        let _ = client.close();
        server_thread.join().unwrap();
    }
}

#[test]
fn end_to_end_pki_rejects_verify_x509_name_mismatch_and_peer_fingerprint_mismatch() {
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
        ..ServerOptions::default()
    })
    .unwrap();
    server.start().unwrap();

    // 1. verify_x509_name mismatch rejects server certificate during handshake
    {
        let dial_attempts = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&dial_attempts);
        let srv_sa: SocketAddr = listen.parse().unwrap();

        let client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: ClientTransportOptions {
                protocol: "tcp".to_string(),
                remotes: vec![Remote {
                    host: srv_sa.ip().to_string(),
                    port: srv_sa.port(),
                    protocol: "tcp".to_string(),
                }],
                dial_context: Some(Arc::new(move |_, _, _| {
                    dc.fetch_add(1, Ordering::SeqCst);
                    let s = TcpStream::connect_timeout(&srv_sa, Duration::from_secs(2))?;
                    Ok(Arc::new(TcpTransportConn::new(s)?) as Arc<dyn TransportConn>)
                })),
                ..ClientTransportOptions::default()
            },
            tls: ClientTLSOptions {
                certificate_authority: pki_fixture_material_path("ca.crt"),
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                verify_x509_name: "wrong-server-cn.example".to_string(),
                verify_x509_type: "name".to_string(),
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
        let (wait_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let name_err = client.wait_ready(&wait_ctx).unwrap_err();
        assert!(
            name_err.is(ErrorKind::PeerCertificateVerification),
            "expected terminal PeerCertificateVerification, got {name_err:?}"
        );
        assert_eq!(dial_attempts.load(Ordering::SeqCst), 1);
        assert!(
            !client.ready(),
            "verify_x509_name mismatch must never reach ready"
        );
        let _ = client.close();
    }

    // 2. peer_fingerprint mismatch rejects server certificate terminally, while matching SHA-256 fingerprint succeeds!
    {
        let dial_attempts = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&dial_attempts);
        let srv_sa: SocketAddr = listen.parse().unwrap();
        let wrong_fp = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

        let client_bad = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: ClientTransportOptions {
                protocol: "tcp".to_string(),
                remotes: vec![Remote {
                    host: srv_sa.ip().to_string(),
                    port: srv_sa.port(),
                    protocol: "tcp".to_string(),
                }],
                dial_context: Some(Arc::new(move |_, _, _| {
                    dc.fetch_add(1, Ordering::SeqCst);
                    let s = TcpStream::connect_timeout(&srv_sa, Duration::from_secs(2))?;
                    Ok(Arc::new(TcpTransportConn::new(s)?) as Arc<dyn TransportConn>)
                })),
                ..ClientTransportOptions::default()
            },
            tls: ClientTLSOptions {
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                peer_fingerprint: vec![wrong_fp.to_string()],
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client_bad.start().unwrap();
        let (wait_ctx, _) = Context::with_timeout(&Context::background(), Duration::from_secs(5));
        let fp_err = client_bad.wait_ready(&wait_ctx).unwrap_err();
        assert!(
            fp_err.is(ErrorKind::PeerCertificateVerification),
            "expected terminal PeerCertificateVerification, got {fp_err:?}"
        );
        assert_eq!(dial_attempts.load(Ordering::SeqCst), 1);
        assert!(
            !client_bad.ready(),
            "wrong peer_fingerprint must reject server"
        );
        let _ = client_bad.close();

        // Matching peer_fingerprint WITHOUT CA succeeds!
        let srv_pem = std::fs::read(pki_fixture_material_path("server.crt").path).unwrap();
        let srv_x509 = X509::from_pem(&srv_pem).unwrap();
        let fp_bytes = srv_x509.digest(MessageDigest::sha256()).unwrap();
        let good_fp: String = fp_bytes.iter().map(|b| format!("{b:02x}")).collect();

        let client_good = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: client_transport_options(&listen, "tcp"),
            tls: ClientTLSOptions {
                certificate: pki_fixture_material_path("client.crt"),
                key: pki_fixture_material_path("client.key"),
                peer_fingerprint: vec![good_fp],
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        client_good.start().unwrap();
        let _ = wait_for_client_ifconfig(&client_good, Duration::from_secs(5));
        try_echo_client_through_server(
            &client_good,
            &server,
            b"fp-pinned-ok",
            Duration::from_secs(5),
        )
        .unwrap();
        let _ = client_good.close();
    }

    // 3. Client certificate lacking clientAuth EKU rejected by server when `remote_certificate_tls: "client"`
    {
        let listen2 = reserve_listen_address("tcp");
        let (ca_pem, srv_cert, srv_key, bad_cli_cert, bad_cli_key) =
            generate_server_only_client_pki();
        let server2 = Server::new(ServerOptions {
            new_outbound_queue: Some(test_outbound_queue_factory()),
            mode: MODE_TLS.to_string(),
            transport: ServerTransportOptions {
                listen_address: listen2.clone(),
                protocol: "tcp".to_string(),
                ..ServerTransportOptions::default()
            },
            tls: ServerTLSOptions {
                certificate_authority: Material::from_content(ca_pem.clone()),
                certificate: Material::from_content(srv_cert),
                key: Material::from_content(srv_key),
                remote_certificate_tls: "client".to_string(),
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
        server2.start().unwrap();

        let dial_attempts = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&dial_attempts);
        let srv_sa: SocketAddr = listen2.parse().unwrap();
        let bad_client = Client::new(ClientOptions {
            mode: MODE_TLS.to_string(),
            transport: ClientTransportOptions {
                protocol: "tcp".to_string(),
                remotes: vec![Remote {
                    host: srv_sa.ip().to_string(),
                    port: srv_sa.port(),
                    protocol: "tcp".to_string(),
                }],
                dial_context: Some(Arc::new(move |_, _, _| {
                    dc.fetch_add(1, Ordering::SeqCst);
                    let s = TcpStream::connect_timeout(&srv_sa, Duration::from_secs(2))?;
                    Ok(Arc::new(TcpTransportConn::new(s)?) as Arc<dyn TransportConn>)
                })),
                ..ClientTransportOptions::default()
            },
            tls: ClientTLSOptions {
                certificate_authority: Material::from_content(ca_pem),
                certificate: Material::from_content(bad_cli_cert),
                key: Material::from_content(bad_cli_key),
                ..ClientTLSOptions::default()
            },
            pull: ClientPullOptions {
                enabled: true,
                ..ClientPullOptions::default()
            },
            ..ClientOptions::default()
        })
        .unwrap();
        bad_client.start().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while dial_attempts.load(Ordering::SeqCst) < 2 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            !bad_client.ready(),
            "serverAuth-only client cert must be rejected by remote-cert-tls client"
        );
        let _ = bad_client.close();
        let _ = server2.close();
    }

    let _ = server.close();
}

#[allow(clippy::type_complexity)]
fn generate_server_only_client_pki() -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_rsa = Rsa::generate(2048).unwrap();
    let ca_key = PKey::from_rsa(ca_rsa).unwrap();
    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name.append_entry_by_text("CN", "PurposeTestCA").unwrap();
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

    let issue_server_eku = |cn: &str| -> (Vec<u8>, Vec<u8>) {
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
        b.append_extension(
            &KeyUsage::new()
                .critical()
                .digital_signature()
                .key_encipherment()
                .build()
                .unwrap(),
        )
        .unwrap();
        // Both certs get ONLY serverAuth EKU -> bad for a client when remote_certificate_tls="client"!
        b.append_extension(&ExtendedKeyUsage::new().server_auth().build().unwrap())
            .unwrap();
        b.sign(&ca_key, MessageDigest::sha256()).unwrap();
        (
            b.build().to_pem().unwrap(),
            leaf_key.private_key_to_pem_pkcs8().unwrap(),
        )
    };

    let (srv_c, srv_k) = issue_server_eku("server");
    let (bad_cli_c, bad_cli_k) = issue_server_eku("wrong-eku-client");
    (
        ca_cert.to_pem().unwrap(),
        srv_c,
        srv_k,
        bad_cli_c,
        bad_cli_k,
    )
}
