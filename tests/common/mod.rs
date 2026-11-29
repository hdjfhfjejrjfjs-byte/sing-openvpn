#![allow(dead_code)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use sing_openvpn::{
    Client, ClientTransportOptions, Context, Error, IpPrefix, Material, NewOutboundQueueFn,
    OutboundQueue, OutboundQueueWriteFn, PacketBuffer, Remote, Result, Server, TunnelConfiguration,
};

pub struct DirectOutboundQueue {
    write: OutboundQueueWriteFn,
}

impl OutboundQueue for DirectOutboundQueue {
    fn write_buffers(&self, buffers: Vec<PacketBuffer>) {
        (self.write)(buffers);
    }

    fn close(&self) -> Result<()> {
        Ok(())
    }
}

pub fn test_outbound_queue_factory() -> NewOutboundQueueFn {
    Arc::new(|write| Arc::new(DirectOutboundQueue { write }))
}

pub fn pki_fixture_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("testdata")
        .join("openvpn")
        .join("pki")
        .join(name)
}

pub fn pki_fixture_material_path(name: &str) -> Material {
    Material::from_path(pki_fixture_path(name).to_string_lossy().into_owned())
}

pub fn pki_fixture_material_content(name: &str) -> Material {
    let bytes = fs::read(pki_fixture_path(name)).expect("read testdata pki fixture");
    Material::from_content(bytes)
}

pub fn reserve_listen_address(protocol: &str) -> String {
    let is_v6 = protocol.ends_with('6');
    let bind_host = if is_v6 { "[::1]:0" } else { "127.0.0.1:0" };
    if protocol.starts_with("tcp") {
        let listener = TcpListener::bind(bind_host).expect("bind ephemeral tcp");
        listener.local_addr().unwrap().to_string()
    } else {
        let sock = UdpSocket::bind(bind_host).expect("bind ephemeral udp");
        sock.local_addr().unwrap().to_string()
    }
}

pub fn client_transport_options(listen_address: &str, protocol: &str) -> ClientTransportOptions {
    let sa: SocketAddr = listen_address.parse().expect("parse listen socket addr");
    ClientTransportOptions {
        remotes: vec![Remote {
            host: sa.ip().to_string(),
            port: sa.port(),
            protocol: protocol.to_string(),
        }],
        protocol: protocol.to_string(),
        ..ClientTransportOptions::default()
    }
}

pub fn wait_for_client_ready(client: &Client, timeout: Duration) {
    let (ctx, _cancel) = Context::with_timeout(&Context::background(), timeout);
    client.wait_ready(&ctx).expect("client wait_ready failed");
}

pub fn wait_for_client_ifconfig(client: &Client, timeout: Duration) -> TunnelConfiguration {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let cfg = client.tunnel_configuration();
        if client.ready() && (!cfg.local_ipv4.is_empty() || !cfg.local_ipv6.is_empty()) {
            return cfg;
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for client tunnel configuration");
}

pub fn make_ipv4_test_packet(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let src_v4: Ipv4Addr = src.parse().expect("parse ipv4 src");
    let dst_v4: Ipv4Addr = dst.parse().expect("parse ipv4 dst");
    let total_len = 20 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2] = (total_len >> 8) as u8;
    pkt[3] = total_len as u8;
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src_v4.octets());
    pkt[16..20].copy_from_slice(&dst_v4.octets());
    pkt[20..].copy_from_slice(payload);
    pkt
}

pub fn make_ipv6_test_packet(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let src_v6: Ipv6Addr = src.parse().expect("parse ipv6 src");
    let dst_v6: Ipv6Addr = dst.parse().expect("parse ipv6 dst");
    let total_len = 40 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4] = (payload.len() >> 8) as u8;
    pkt[5] = payload.len() as u8;
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_v6.octets());
    pkt[24..40].copy_from_slice(&dst_v6.octets());
    pkt[40..].copy_from_slice(payload);
    pkt
}

pub fn try_echo_client_through_server(
    client: &Client,
    server: &Server,
    payload: &[u8],
    timeout: Duration,
) -> Result<()> {
    let cfg = client.tunnel_configuration();
    let src_ip = cfg
        .local_ipv4
        .first()
        .map(|p| p.addr().to_string())
        .unwrap_or_else(|| "10.8.0.2".to_string());
    let wire_pkt = make_ipv4_test_packet(&src_ip, "10.8.0.1", payload);
    client.write_data_packet(&wire_pkt)?;

    let (srv_ctx, _srv_cancel) = Context::with_timeout(&Context::background(), timeout);
    let srv_pkt = server.read_data_packet(&srv_ctx)?;
    server.write_data_packet(&srv_pkt.peer_address, &srv_pkt.payload)?;

    let (cli_ctx, _cli_cancel) = Context::with_timeout(&Context::background(), timeout);
    let reply = client.read_data_packet(&cli_ctx)?;
    if reply != wire_pkt {
        return Err(Error::msg("unexpected echoed payload"));
    }
    Ok(())
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn build_tcp_syn_packet(src: IpAddr, dst: IpAddr, mss: u16) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let ip_len = 20usize;
            let tcp_len = 24usize;
            let total_len = ip_len + tcp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&src_v4.octets());
            pkt[16..20].copy_from_slice(&dst_v4.octets());
            let ip_csum = internet_checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let tcp = &mut pkt[ip_len..];
            tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
            tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
            tcp[12] = 6 << 4;
            tcp[13] = 0x02;
            tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
            tcp[20] = 2;
            tcp[21] = 4;
            tcp[22..24].copy_from_slice(&mss.to_be_bytes());

            let mut pseudo = Vec::with_capacity(12 + tcp_len);
            pseudo.extend_from_slice(&src_v4.octets());
            pseudo.extend_from_slice(&dst_v4.octets());
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(tcp);
            let tcp_csum = internet_checksum(&pseudo);
            pkt[ip_len + 16..ip_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            pkt
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let ip_len = 40usize;
            let tcp_len = 24usize;
            let mut pkt = vec![0u8; ip_len + tcp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&src_v6.octets());
            pkt[24..40].copy_from_slice(&dst_v6.octets());

            let tcp = &mut pkt[ip_len..];
            tcp[0..2].copy_from_slice(&40000u16.to_be_bytes());
            tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
            tcp[4..8].copy_from_slice(&1u32.to_be_bytes());
            tcp[12] = 6 << 4;
            tcp[13] = 0x02;
            tcp[14..16].copy_from_slice(&65535u16.to_be_bytes());
            tcp[20] = 2;
            tcp[21] = 4;
            tcp[22..24].copy_from_slice(&mss.to_be_bytes());

            let mut pseudo = vec![0u8; 40 + tcp_len];
            pseudo[0..16].copy_from_slice(&src_v6.octets());
            pseudo[16..32].copy_from_slice(&dst_v6.octets());
            pseudo[32..36].copy_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo[39] = 6;
            pseudo[40..].copy_from_slice(tcp);
            let tcp_csum = internet_checksum(&pseudo);
            pkt[ip_len + 16..ip_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());
            pkt
        }
        _ => panic!("mismatched IP families"),
    }
}

pub fn extract_tcp_syn_mss(packet: &[u8]) -> u16 {
    assert!(packet.len() >= 44, "short TCP SYN packet");
    let ip_hdr_len = if (packet[0] >> 4) == 4 {
        ((packet[0] & 0x0f) as usize) * 4
    } else {
        40
    };
    assert_eq!(packet[ip_hdr_len + 20], 2);
    assert_eq!(packet[ip_hdr_len + 21], 4);
    u16::from_be_bytes([packet[ip_hdr_len + 22], packet[ip_hdr_len + 23]])
}

pub struct GeneratedPki {
    pub ca_pem: Vec<u8>,
    pub ca_cert: Certificate,
    pub ca_kp: KeyPair,
    pub server_crt: Vec<u8>,
    pub server_key: Vec<u8>,
    pub client_crt: Vec<u8>,
    pub client_key: Vec<u8>,
}

pub fn generate_dynamic_pki(client_common_name: &str) -> GeneratedPki {
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "test-ca");
    ca_params.serial_number = Some(SerialNumber::from(1u64));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_kp).unwrap();

    let issue = |serial: u64, cn: &str, eku: ExtendedKeyUsagePurpose| -> (Vec<u8>, Vec<u8>) {
        let kp = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        if !cn.is_empty() {
            params.distinguished_name.push(DnType::CommonName, cn);
        }
        params.serial_number = Some(SerialNumber::from(serial));
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyAgreement,
        ];
        params.extended_key_usages = vec![eku];
        let cert = params.signed_by(&kp, &ca_cert, &ca_kp).unwrap();
        (cert.pem().into_bytes(), kp.serialize_pem().into_bytes())
    };

    let (server_crt, server_key) = issue(2, "server", ExtendedKeyUsagePurpose::ServerAuth);
    let (client_crt, client_key) =
        issue(3, client_common_name, ExtendedKeyUsagePurpose::ClientAuth);

    GeneratedPki {
        ca_pem: ca_cert.pem().into_bytes(),
        ca_cert,
        ca_kp,
        server_crt,
        server_key,
        client_crt,
        client_key,
    }
}

pub fn parse_prefix(s: &str) -> IpPrefix {
    s.parse().expect("parse IpPrefix")
}
