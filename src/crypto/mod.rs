pub mod block_hmac;
pub mod control_wrap;
pub mod data_codec;
pub mod key_method;
pub mod prf;
pub mod replay;
pub mod seed_cipher;
pub mod sid_hmac;

pub use block_hmac::{
    HmacAlgorithm, RawBlockCipher, StaticKeySlot, StreamCipherMode, aes_ctr_xor_key_stream,
    cbc_decrypt, cbc_encrypt, cfb_decrypt, cfb_encrypt, load_static_key_material_from_source,
    new_aes256_block, new_static_cipher_block, ofb_xor_key_stream, pkcs7_pad, pkcs7_unpad,
    resolve_static_key_direction, split_static_key_material, static_cipher_key_size,
    static_hmac_factory, tls_data_key_slots, tls_stream_cipher_spec,
};
pub use control_wrap::{
    ControlAuthCodec, ControlCryptCodec, TLS_CONTROL_HEADER_LENGTH, TLS_CONTROL_PACKET_ID_LENGTH,
    TLS_CRYPT_BLOCK_LENGTH, TLS_CRYPT_KEY_DIRECTION_INVERSE, TLS_CRYPT_KEY_DIRECTION_NORMAL,
    TLS_CRYPT_TAG_LENGTH, TLS_CRYPT_V2_CLIENT_KEY_DATA_LENGTH, TLS_CRYPT_V2_CLIENT_PEM_TYPE,
    TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC, TLS_CRYPT_V2_EARLY_NEGOTIATION_START,
    TLS_CRYPT_V2_SERVER_KEY_LENGTH, TLS_CRYPT_V2_SERVER_PEM_TYPE,
    TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS, TlsControlProtection, TlsPacketIdState,
    append_tls_crypt_v2_wrapped_client_key, encode_named_pem_bytes,
    is_possible_udp_pre_decrypt_packet, load_named_pem_bytes, load_tls_crypt_v2_client_key,
    load_tls_crypt_v2_server_key, new_tls_client_protection, new_tls_server_protection,
    parse_tls_crypt_v2_early_negotiation_flags, seed_udp_protection_after_challenge,
    tls_crypt_v2_reset_announces_early_negotiation,
    tls_crypt_v2_server_requests_wrapped_client_key_resend, unwrap_tls_crypt_v2_client_key,
    wrap_tls_crypt_v2_client_key,
};
pub use data_codec::{
    DataCodec, StaticKeyDataCodec, TlsAeadDataCodec, TlsCbcDataCodec, TlsStreamDataCodec,
    data_replay_window_parameters, new_static_key_data_codec, new_tls_data_codec,
};
pub use key_method::{
    TLS_ADVERTISED_VERSION, TLS_IV_PROTO_AUTH_FAIL_TEMP, TLS_IV_PROTO_AUTH_PENDING_KW,
    TLS_IV_PROTO_CC_EXIT_NOTIFY, TLS_IV_PROTO_DATA_V2, TLS_IV_PROTO_DNS_OPTION_V2,
    TLS_IV_PROTO_NCP_P2P, TLS_IV_PROTO_REQUEST_PUSH, TLS_IV_PROTO_TLS_KEY_EXPORT, TLS_KEY_METHOD_2,
    TlsKeyMethodKeySource, TlsKeyMethodMessage, build_tls_key_method_2_payload,
    build_tls_options_string_with_mtu, build_tls_peer_info, build_tls_server_peer_info,
    extract_remote_cipher_name, generate_tls_key_method_key_source, normalize_tls_control_message,
    parse_peer_info_cipher_list, parse_tls_key_method_2_payload, peer_info_iv_cipher_list,
    peer_info_iv_proto, peer_info_mtu, peer_info_ncp_version, peer_supports_iv_proto_flag,
    select_p2p_cipher, select_pulled_cipher, tls_advertised_data_ciphers, tls_advertised_platform,
    tls_cipher_key_bits, tls_proto_name, tls_server_cipher, tls_supports_ncp_v2,
    tls_validate_server_pushed_cipher,
};
pub use prf::{
    TLS_EKM_LABEL, TLS_PRF_KEY_EXPANSION_LABEL, TLS_PRF_KEY_MATERIAL_LENGTH,
    TLS_PRF_MASTER_SECRET_LABEL, TLS_PRF_MASTER_SECRET_LENGTH,
    derive_tls_key_material_from_sources, derive_tls_key_material_prf, openvpn_prf,
    openvpn_tls1_prf,
};
pub use replay::{
    DEFAULT_REPLAY_WINDOW_SIZE, DEFAULT_REPLAY_WINDOW_TIME, MAX_REPLAY_WINDOW_SIZE,
    MAX_REPLAY_WINDOW_TIME, ReplayWindow,
};
pub use seed_cipher::{SEED_BLOCK_SIZE, SEED_KEY_SIZE, Seed128};
pub use sid_hmac::{
    DEFAULT_HANDSHAKE_WINDOW_SECONDS, SESSION_ID_HMAC_FUTURE_BUCKETS, SESSION_ID_HMAC_PAST_BUCKETS,
    SessionIDHMACSigner, SessionIdHmacSigner, session_id_hmac_custom_address,
    session_id_hmac_udp_address, session_id_hmac_udp_address_with_zone,
};

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::{Duration, Instant};

    use crate::buffer::PacketBuffer;
    use crate::options::{ClientOptions, Material, ServerOptions};
    use crate::proto::{Opcode, Packet};

    use super::*;

    fn sample_key_material() -> [u8; 256] {
        let mut mat = [0u8; 256];
        for (i, b) in mat.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        mat
    }

    #[test]
    fn seed128_rfc4269_known_answer_vectors() {
        let vectors: [(&str, &str, &str); 4] = [
            (
                "00000000000000000000000000000000",
                "000102030405060708090a0b0c0d0e0f",
                "5ebac6e0054e166819aff1cc6d346cdb",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "00000000000000000000000000000000",
                "c11f22f20140505084483597e4370f43",
            ),
            (
                "4706480851e61be85d74bfb3fd956185",
                "83a2f8a288641fb9a4e9a5cc2f131c7d",
                "ee54d13ebcae706d226bc3142cd40d4a",
            ),
            (
                "28dbc3bc49ffd87dcfa509b11d422be7",
                "b41e6be2eba84a148e2eed84593c5ec7",
                "9b9b7bfcd1813cb95d0b3618f40f5122",
            ),
        ];

        for (key_hex, plain_hex, cipher_hex) in vectors {
            let key = hex::decode(key_hex).unwrap();
            let plain = hex::decode(plain_hex).unwrap();
            let expected = hex::decode(cipher_hex).unwrap();

            let seed = Seed128::new_from_slice(&key).unwrap();
            let mut block = plain.clone();
            seed.encrypt_block(&mut block);
            assert_eq!(block, expected);
            seed.decrypt_block(&mut block);
            assert_eq!(block, plain);
        }
    }

    #[test]
    fn prf_and_key_method_2_roundtrip() {
        let out_odd = openvpn_tls1_prf(b"oddsecret", b"openvpn-seed", 96);
        assert_eq!(out_odd.len(), 96);
        assert_eq!(out_odd, openvpn_tls1_prf(b"oddsecret", b"openvpn-seed", 96));
        assert_ne!(out_odd, openvpn_tls1_prf(b"oddsecreU", b"openvpn-seed", 96));

        let client_ks = generate_tls_key_method_key_source(true).unwrap();
        let server_ks = generate_tls_key_method_key_source(false).unwrap();
        let client_sid = [1, 2, 3, 4, 5, 6, 7, 8];
        let server_sid = [8, 7, 6, 5, 4, 3, 2, 1];

        let client_km = derive_tls_key_material_from_sources(
            &client_ks, &server_ks, client_sid, server_sid, false,
        )
        .unwrap();
        let server_km = derive_tls_key_material_from_sources(
            &client_ks, &server_ks, server_sid, client_sid, true,
        )
        .unwrap();
        assert_eq!(client_km.len(), 256);
        assert_eq!(client_km, server_km);

        let mut c_opts = ClientOptions::default();
        c_opts.pull.enabled = true;
        let peer_info = build_tls_peer_info(&c_opts, true);
        assert!(peer_supports_iv_proto_flag(
            &peer_info,
            TLS_IV_PROTO_DATA_V2
        ));
        assert!(peer_supports_iv_proto_flag(
            &peer_info,
            TLS_IV_PROTO_REQUEST_PUSH
        ));
        assert_eq!(peer_info_mtu(&peer_info), Some(1500));

        let msg = TlsKeyMethodMessage {
            options_string: build_tls_options_string_with_mtu(
                "udp",
                true,
                true,
                Default::default(),
                "AES-256-GCM",
                "SHA256",
                1500,
            ),
            username: "alice".to_string(),
            password: "secret".to_string(),
            peer_info,
            key_source: client_ks,
        };
        let encoded = build_tls_key_method_2_payload(false, &msg).unwrap();
        let decoded = parse_tls_key_method_2_payload(&encoded, false).unwrap();
        assert_eq!(decoded, msg);

        // Server message and openvpn3 truncated server message (missing trailing strings)
        let s_opts = ServerOptions::default();
        let srv_msg = TlsKeyMethodMessage {
            options_string: "V4,dev-type tun,tls-server".to_string(),
            username: String::new(),
            password: String::new(),
            peer_info: build_tls_server_peer_info(&s_opts),
            key_source: server_ks,
        };
        let srv_encoded = build_tls_key_method_2_payload(true, &srv_msg).unwrap();
        let srv_decoded = parse_tls_key_method_2_payload(&srv_encoded, true).unwrap();
        assert_eq!(srv_decoded, srv_msg);
    }

    #[test]
    fn replay_window_short_long_and_strict_zero() {
        let t0 = Instant::now();
        let rw = ReplayWindow::new(128, Duration::from_secs(15));
        assert!(!rw.accept_at(0, t0));
        assert!(rw.accept_at(10, t0));
        assert!(!rw.accept_at(10, t0));
        assert!(rw.accept_at(5, t0));
        assert!(rw.accept_at(130, t0));
        assert!(!rw.accept_at(2, t0)); // 130 - 2 = 128 >= window_size
        assert!(rw.accept_at(3, t0)); // 130 - 3 = 127 < window_size
        assert!(!rw.accept_at(3, t0));

        // Time-based reaping
        let t_late = t0 + Duration::from_secs(16);
        assert!(rw.accept_at(131, t_late));
        assert!(!rw.accept_at(129, t_late));

        // Strict monotonic window=0
        let strict = ReplayWindow::new(0, Duration::ZERO);
        assert!(strict.accept(1));
        assert!(!strict.accept(1));
        assert!(!strict.accept(3));
        assert!(strict.accept(2));

        // Long-form timestamp handling
        let lf = ReplayWindow::new(64, Duration::from_secs(15));
        assert!(lf.accept_long_form(5, 1000));
        assert!(!lf.accept_long_form(1, 999)); // older timestamp
        assert!(lf.accept_long_form(4, 1000));
        assert!(!lf.accept_long_form(4, 1000));
        assert!(lf.accept_long_form(1, 1001)); // newer timestamp resets window
        assert!(lf.accept_long_form(4, 1001));

        let lf_zero = ReplayWindow::new(0, Duration::ZERO);
        assert!(!lf_zero.accept_long_form(2, 500));
        assert!(lf_zero.accept_long_form(1, 500));
        assert!(!lf_zero.accept_long_form(2, 501));
        assert!(lf_zero.accept_long_form(1, 501));
    }

    #[test]
    fn session_id_hmac_cookie_validation() {
        let signer = SessionIdHmacSigner::from_key([0x42; 32], 60);
        let client_sid = [9, 8, 7, 6, 5, 4, 3, 2];
        let peer_v4: SocketAddr = "203.0.113.7:1194".parse().unwrap();
        let peer_v4_mapped: SocketAddr = "[::ffff:203.0.113.7]:1194".parse().unwrap();
        let now = 1_700_000_000i64;

        let cookie = signer.derive_session_id_at(client_sid, Some(peer_v4), now, 0);
        assert!(signer.validate_at(client_sid, Some(peer_v4), cookie, now));
        assert!(signer.validate_at(client_sid, Some(peer_v4_mapped), cookie, now + 55));
        assert!(!signer.validate_at(client_sid, Some(peer_v4), cookie, now + 120));
        let other_peer: SocketAddr = "203.0.113.8:1194".parse().unwrap();
        assert!(!signer.validate_at(client_sid, Some(other_peer), cookie, now));
    }

    #[test]
    fn tls_auth_tls_crypt_and_tls_crypt_v2_wkc_unwrap() {
        let raw_key = sample_key_material();
        let mat = Material::from_content(raw_key.to_vec());

        // 1. tls-auth across multiple HMAC digests
        for auth in ["SHA1", "SHA256", "SHA512", "RIPEMD160", "MD5"] {
            let client_auth = ControlAuthCodec::new_with_auth(&mat, 0, auth).unwrap();
            let server_auth = ControlAuthCodec::new_with_auth(&mat, 1, auth).unwrap();
            let client_prot = TlsControlProtection::from_auth(client_auth);
            let server_prot = TlsControlProtection::from_auth(server_auth);

            let mut pkt = Packet::new(Opcode::CONTROL_HARD_RESET_CLIENT_V2, 0, b"hello");
            pkt.local_session_id = [1; 8];
            pkt.id = 1;
            let wire = pkt.bytes().unwrap();

            let wrapped = client_prot.encode_outgoing_control_packet(&wire);
            let unwrapped = server_prot
                .decode_incoming_control_packet(&wrapped)
                .unwrap();
            assert_eq!(unwrapped, wire);
            // Replay must fail
            assert!(
                server_prot
                    .decode_incoming_control_packet(&wrapped)
                    .is_err()
            );
        }

        // 2. tls-crypt
        let client_crypt = ControlCryptCodec::new(&mat, TLS_CRYPT_KEY_DIRECTION_INVERSE).unwrap();
        let server_crypt = ControlCryptCodec::new(&mat, TLS_CRYPT_KEY_DIRECTION_NORMAL).unwrap();
        let client_prot = TlsControlProtection::from_crypt(client_crypt);
        let server_prot = TlsControlProtection::from_crypt(server_crypt);
        assert_eq!(client_prot.control_packet_overhead(), 56);

        let mut pkt = Packet::new(Opcode::CONTROL_V1, 0, b"secret-tls-record");
        pkt.local_session_id = [2; 8];
        pkt.id = 1;
        let wire = pkt.bytes().unwrap();
        let wrapped = client_prot.encode_outgoing_control_packet(&wire);
        let unwrapped = server_prot
            .decode_incoming_control_packet(&wrapped)
            .unwrap();
        assert_eq!(unwrapped, wire);
        assert!(
            server_prot
                .decode_incoming_control_packet(&wrapped)
                .is_err()
        );

        // 3. tls-crypt-v2 WKC wrap/unwrap + PEM + early negotiation
        let server_v2_raw = vec![0x5Au8; TLS_CRYPT_V2_SERVER_KEY_LENGTH];
        let server_pem = encode_named_pem_bytes(TLS_CRYPT_V2_SERVER_PEM_TYPE, &server_v2_raw);
        let wkc = wrap_tls_crypt_v2_client_key(&raw_key, b"\x00metadata", &server_v2_raw).unwrap();
        let mut client_v2_raw = raw_key.to_vec();
        client_v2_raw.extend_from_slice(&wkc);
        let client_pem = encode_named_pem_bytes(TLS_CRYPT_V2_CLIENT_PEM_TYPE, &client_v2_raw);

        let mut c_opts = ClientOptions::default();
        c_opts.tls.crypt_v2 = Material::from_content(client_pem);
        let (c_prot, loaded_wkc) = new_tls_client_protection(&c_opts).unwrap();
        assert_eq!(loaded_wkc, wkc);

        let mut s_opts = ServerOptions::default();
        s_opts.tls.crypt_v2 = Material::from_content(server_pem);
        let s_static_prot = new_tls_server_protection(&s_opts).unwrap();
        let s_session_prot = s_static_prot.new_session_protection();

        // Plain V2 reset without WKC must be rejected by tls-crypt-v2 server
        let mut bad_pkt = Packet::new(Opcode::CONTROL_HARD_RESET_CLIENT_V2, 0, &[]);
        bad_pkt.local_session_id = [3; 8];
        assert!(
            s_session_prot
                .decode_incoming_control_packet(&bad_pkt.bytes().unwrap())
                .is_err()
        );

        // V3 reset with appended WKC announces early negotiation and installs per-client codec
        let mut v3_pkt = Packet::new(Opcode::CONTROL_HARD_RESET_CLIENT_V3, 0, &[]);
        v3_pkt.local_session_id = [4; 8];
        v3_pkt.id = 1;
        let v3_wire = v3_pkt.bytes().unwrap();
        let v3_encrypted = c_prot.encode_outgoing_control_packet(&v3_wire);
        let v3_with_wkc = append_tls_crypt_v2_wrapped_client_key(
            &v3_encrypted,
            &loaded_wkc,
            Opcode::CONTROL_HARD_RESET_CLIENT_V3,
        );
        assert!(is_possible_udp_pre_decrypt_packet(&v3_with_wkc));
        assert!(tls_crypt_v2_reset_announces_early_negotiation(&v3_with_wkc));

        let decoded_v3 = s_session_prot
            .decode_incoming_control_packet(&v3_with_wkc)
            .unwrap();
        assert_eq!(decoded_v3, v3_wire);
        assert!(s_session_prot.has_crypt());

        // Early negotiation TLV flag check
        let challenge_tlv = [
            0x00,
            TLS_CRYPT_V2_TLV_TYPE_EARLY_NEGOTIATION_FLAGS as u8,
            0x00,
            0x02,
            0x00,
            TLS_CRYPT_V2_EARLY_NEGOTIATION_FLAG_RESEND_WKC as u8,
        ];
        assert!(tls_crypt_v2_server_requests_wrapped_client_key_resend(&challenge_tlv).unwrap());
    }

    #[test]
    fn all_aead_cbc_cfb_ofb_and_static_data_codecs() {
        let km = sample_key_material();
        let aad = [0x48, 0x00, 0x00, 0x07];
        let payload = b"OpenVPN pure-Rust data-plane test payload (non-aligned 53B)!";

        // 1. AEAD codecs + buffer APIs + peek_authenticate
        for (cipher, expected_bs) in [
            ("AES-128-GCM", Some(16)),
            ("AES-192-GCM", Some(16)),
            ("AES-256-GCM", Some(16)),
            ("CHACHA20-POLY1305", None),
        ] {
            let client =
                new_tls_data_codec(&km, false, cipher, "", 64, Duration::from_secs(15)).unwrap();
            let server =
                new_tls_data_codec(&km, true, cipher, "", 64, Duration::from_secs(15)).unwrap();
            assert_eq!(client.aead_cipher_block_size(), expected_bs);

            let enc = client.encode(1, &aad, payload).unwrap();
            assert_eq!(enc.len(), client.encoded_length(payload.len()));

            // peek_authenticate must verify without advancing replay window
            assert!(server.peek_authenticate(&aad, &enc));
            assert!(!server.peek_authenticate(&[0, 0, 0, 0], &enc));

            let (pid, dec) = server.decode(&aad, &enc).unwrap();
            assert_eq!(pid, 1);
            assert_eq!(dec, payload);
            // Replay rejected after decode
            assert!(server.decode(&aad, &enc).is_err());

            // Buffer round-trip with in-place headroom
            let in_buf = PacketBuffer::with_front_and_rear(32, payload, 16);
            let enc_buf = server.encode_buffer(2, &aad, in_buf).unwrap();
            let (pid2, dec_buf) = client.decode_buffer(&aad, enc_buf.bytes(), 24).unwrap();
            assert_eq!(pid2, 2);
            assert_eq!(dec_buf.start(), 24);
            assert_eq!(dec_buf.bytes(), payload);
        }

        // 2. TLS CBC across all 16 cipher names and all 8 auth names
        let cbc_ciphers = [
            "AES-128-CBC",
            "AES-192-CBC",
            "AES-256-CBC",
            "ARIA-128-CBC",
            "ARIA-192-CBC",
            "ARIA-256-CBC",
            "CAMELLIA-128-CBC",
            "CAMELLIA-192-CBC",
            "CAMELLIA-256-CBC",
            "SEED-CBC",
            "SM4-CBC",
            "BF-CBC",
            "CAST5-CBC",
            "DES-CBC",
            "DES-EDE-CBC",
            "DES-EDE3-CBC",
            "NONE",
        ];
        let auths = [
            "SHA1",
            "SHA224",
            "SHA256",
            "SHA384",
            "SHA512",
            "RIPEMD160",
            "MD5",
            "NONE",
        ];
        for (idx, cipher) in cbc_ciphers.iter().enumerate() {
            let auth = auths[idx % auths.len()];
            let client =
                new_tls_data_codec(&km, false, cipher, auth, 64, Duration::from_secs(15)).unwrap();
            let server =
                new_tls_data_codec(&km, true, cipher, auth, 64, Duration::from_secs(15)).unwrap();
            let enc = client.encode(7, &[], payload).unwrap();
            assert_eq!(enc.len(), client.encoded_length(payload.len()));
            assert!(server.peek_authenticate(&[], &enc));
            let (pid, dec) = server.decode(&[], &enc).unwrap();
            assert_eq!(pid, 7);
            assert_eq!(dec, payload);
        }

        // 3. TLS Stream (CFB and OFB) across all block cipher families
        let stream_prefixes = [
            "AES-128",
            "AES-192",
            "AES-256",
            "ARIA-128",
            "ARIA-192",
            "ARIA-256",
            "CAMELLIA-128",
            "CAMELLIA-192",
            "CAMELLIA-256",
            "SEED",
            "SM4",
            "BF",
            "CAST5",
            "DES",
            "DES-EDE",
            "DES-EDE3",
        ];
        for prefix in stream_prefixes {
            for suffix in ["CFB", "OFB"] {
                let cipher = format!("{}-{}", prefix, suffix);
                let client = new_tls_data_codec(
                    &km,
                    false,
                    &cipher,
                    "RIPEMD160",
                    64,
                    Duration::from_secs(15),
                )
                .unwrap();
                let server = new_tls_data_codec(
                    &km,
                    true,
                    &cipher,
                    "RIPEMD160",
                    64,
                    Duration::from_secs(15),
                )
                .unwrap();
                let enc = client.encode(3, &[], payload).unwrap();
                assert_eq!(enc.len(), client.encoded_length(payload.len()));
                assert!(server.peek_authenticate(&[], &enc));
                let (pid, dec) = server.decode(&[], &enc).unwrap();
                assert_eq!(pid, 3);
                assert_eq!(dec, payload);
            }
        }

        // 4. Static-key V1 hex file format + key directions
        let mut pem_static =
            String::from("# 2048 bit OpenVPN static key\n-----BEGIN OpenVPN Static key V1-----\n");
        for chunk in km.chunks(16) {
            pem_static.push_str(&hex::encode(chunk));
            pem_static.push('\n');
        }
        pem_static.push_str("-----END OpenVPN Static key V1-----\n");
        let static_mat = Material::from_content(pem_static.into_bytes());

        let sk_a = new_static_key_data_codec(
            &static_mat,
            0,
            "SEED-CBC",
            "SHA256",
            64,
            Duration::from_secs(15),
        )
        .unwrap();
        let sk_b = new_static_key_data_codec(
            &static_mat,
            1,
            "SEED-CBC",
            "SHA256",
            64,
            Duration::from_secs(15),
        )
        .unwrap();
        let enc = sk_a.encode(1, &[], payload).unwrap();
        assert_eq!(enc.len(), sk_a.encoded_length(payload.len()));
        assert!(sk_b.peek_authenticate(&[], &enc));
        let (pid, dec) = sk_b.decode(&[], &enc).unwrap();
        assert_eq!(pid, 1);
        assert_eq!(dec, payload);
        assert!(sk_b.decode(&[], &enc).is_err());
    }
}
