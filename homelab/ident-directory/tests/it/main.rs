//! End-to-end tests for `ident-directory`: EAP-TLS (TLS 1.2 & TLS 1.3),
//! MS-MPPE key derivation, RFC 3580 dynamic VLANs, MAB allowlists, LDAPS,
//! and native HTTPS roster syncing with offline cache survival.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey as EdSigningKey;
use ident_base::{SecretBytes, UnixTime};
use ident_directory::auth::{
    DirectoryAuthenticator, DirectoryUser, HmacPasswordVerifier, UserProfile,
};
use ident_directory::eap_tls::{
    EAP_CODE_FAILURE, EAP_CODE_REQUEST, EAP_CODE_RESPONSE, EAP_CODE_SUCCESS, EAP_TLS_FLAG_LEN,
    EAP_TLS_FLAG_MORE, EAP_TLS_FLAG_START, EAP_TYPE_IDENTITY, EAP_TYPE_TLS, EapTlsConfig,
    EapTlsHandler, encode_eap_tls_packet, extract_cert_identities, parse_eap_header,
    parse_eap_tls_data,
};
use ident_directory::ldap::{
    BindAuth, BindRequest, LdapMessage, LdapOp, ResultCode, read_message, write_message,
};
use ident_directory::radius::{
    ATTR_CALLING_STATION_ID, ATTR_SERVICE_TYPE, ATTR_STATE, ATTR_TUNNEL_MEDIUM_TYPE,
    ATTR_TUNNEL_PRIVATE_GROUP_ID, ATTR_TUNNEL_TYPE, ATTR_USER_NAME, ATTR_VENDOR_SPECIFIC,
    MS_MPPE_RECV_KEY, MS_MPPE_SEND_KEY, PacketCode, RadiusAttribute, SERVICE_TYPE_CALL_CHECK,
    TUNNEL_MEDIUM_TYPE_IEEE802, TUNNEL_TYPE_VLAN, decode_ms_mppe_key_vsa, decode_packet,
    encode_access_request, encode_eap_message_attrs, encode_ms_mppe_keys, encode_vlan_attrs,
    normalize_mac, verify_message_authenticator, verify_response_authenticator,
};
use ident_directory::server::{LdapConfig, handle_ldaps_connection, process_eap_or_mab_packet};
use ident_directory::sync::{Roster, RosterUser, SyncConfig, load_cache, sync_once};
use ident_factor::{Digits, OtpAlg, OtpKey, Period, Skew, Totp};
use ident_tls::rustls::{ClientConnection, RootCertStore, SupportedProtocolVersion};
use ident_tls::rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use ident_tls::{
    accept_tls, client_config, client_config_mtls, connect_tls, export_eap_tls_msk, server_config,
    server_config_mtls,
};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(u8::try_from(body.len()).unwrap_or(0));
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(u8::try_from(body.len()).unwrap_or(0));
    } else {
        out.push(0x82);
        let len_u16 = u16::try_from(body.len()).unwrap_or(0);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x31, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0);
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn der_cn(name: &str) -> Vec<u8> {
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        tlv(0x0c, name.as_bytes()),
    ])])])
}

fn alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])])
}

fn spki_p256(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    der_seq(&[alg, der_bit_string(&key.verifying_key().to_sec1_bytes())])
}

fn ext_bc(is_ca: bool) -> Vec<u8> {
    let v = if is_ca {
        der_seq(&[tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    der_seq(&[
        der_oid(&[0x55, 0x1d, 0x13]),
        tlv(0x01, &[0xff]),
        tlv(0x04, &v),
    ])
}

fn ext_san(dns: Option<&str>, email: Option<&str>) -> Vec<u8> {
    let mut names = Vec::new();
    if let Some(d) = dns {
        names.push(tlv(0x82, d.as_bytes()));
    }
    if let Some(e) = email {
        names.push(tlv(0x81, e.as_bytes()));
    }
    der_seq(&[der_oid(&[0x55, 0x1d, 0x11]), tlv(0x04, &der_seq(&names))])
}

fn sign_cert(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_key: &p256::ecdsa::SigningKey,
    issuer_key: &p256::ecdsa::SigningKey,
    exts: Vec<Vec<u8>>,
) -> CertificateDer<'static> {
    use p256::ecdsa::signature::Signer as _;
    let tbs = der_seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[serial]),
        alg_ecdsa_sha256(),
        der_cn(issuer_cn),
        der_seq(&[tlv(0x17, b"200101000000Z"), tlv(0x17, b"350101000000Z")]),
        der_cn(subject_cn),
        spki_p256(subject_key),
        tlv(0xa3, &der_seq(&exts)),
    ]);
    let sig: p256::ecdsa::DerSignature = issuer_key.sign(&tbs);
    CertificateDer::from(der_seq(&[
        tbs,
        alg_ecdsa_sha256(),
        der_bit_string(sig.as_bytes()),
    ]))
}

fn p256_pkcs8(key: &p256::ecdsa::SigningKey) -> Result<PrivateKeyDer<'static>, String> {
    use p256::pkcs8::EncodePrivateKey as _;
    let doc = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    Ok(PrivateKeyDer::Pkcs8(doc.as_bytes().to_vec().into()))
}

struct TestPki {
    ca: CertificateDer<'static>,
    server_cert: CertificateDer<'static>,
    server_key: PrivateKeyDer<'static>,
    client_cert: CertificateDer<'static>,
    client_key: PrivateKeyDer<'static>,
}

fn make_pki(seed: u8, client_cn: &str, client_email: &str) -> Result<TestPki, String> {
    let ca_k = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).map_err(|e| e.to_string())?;
    let srv_k = p256::ecdsa::SigningKey::from_slice(&[seed + 1; 32]).map_err(|e| e.to_string())?;
    let cli_k = p256::ecdsa::SigningKey::from_slice(&[seed + 2; 32]).map_err(|e| e.to_string())?;
    Ok(TestPki {
        ca: sign_cert(1, "LAN CA", "LAN CA", &ca_k, &ca_k, vec![ext_bc(true)]),
        server_cert: sign_cert(
            2,
            "LAN CA",
            "localhost",
            &srv_k,
            &ca_k,
            vec![ext_bc(false), ext_san(Some("localhost"), None)],
        ),
        server_key: p256_pkcs8(&srv_k)?,
        client_cert: sign_cert(
            3,
            "LAN CA",
            client_cn,
            &cli_k,
            &ca_k,
            vec![ext_bc(false), ext_san(None, Some(client_email))],
        ),
        client_key: p256_pkcs8(&cli_k)?,
    })
}

fn sample_roster() -> Roster {
    Roster {
        users: vec![
            RosterUser {
                username: "alice".to_owned(),
                name: "Alice".to_owned(),
                email: "alice@example.org".to_owned(),
                active: true,
                groups: vec!["staff".to_owned()],
            },
            RosterUser {
                username: "bob".to_owned(),
                name: "Bob".to_owned(),
                email: "bob@example.org".to_owned(),
                active: false,
                groups: vec!["staff".to_owned()],
            },
            RosterUser {
                username: "carol".to_owned(),
                name: "Carol".to_owned(),
                email: "carol@example.org".to_owned(),
                active: true,
                groups: vec!["other".to_owned()],
            },
        ],
    }
}

type EapOutcome = (PacketCode, Vec<u8>, Option<[u8; 64]>);

#[expect(
    clippy::disallowed_methods,
    reason = "integration test reads monotonic clock for EAP-TLS session TTL"
)]
fn test_now() -> Instant {
    Instant::now()
}

fn run_eap_tls_exchange(
    handler: &mut EapTlsHandler,
    roster: &Roster,
    secret: &SecretBytes,
    cli_cfg: Arc<ident_tls::rustls::ClientConfig>,
    identity: &str,
) -> Result<EapOutcome, String> {
    let mut cli = ClientConnection::new(
        cli_cfg,
        ServerName::try_from("localhost")
            .map_err(|e| e.to_string())?
            .to_owned(),
    )
    .map_err(|e| e.to_string())?;
    let mut rng = ident_testkit::seeded(90);
    let now = test_now();
    let mab = BTreeMap::new();

    // Step 1: EAP-Response/Identity
    let mut eap_id = 1u8;
    let mut id_eap = vec![EAP_CODE_RESPONSE, eap_id, 0, 0, EAP_TYPE_IDENTITY];
    id_eap.extend_from_slice(identity.as_bytes());
    let len_u16 = u16::try_from(id_eap.len()).map_err(|e| e.to_string())?;
    if let Some(dst) = id_eap.get_mut(2..4) {
        dst.copy_from_slice(&len_u16.to_be_bytes());
    }

    let mut next_eap = id_eap;
    let mut state: Option<Vec<u8>> = None;
    let mut cli_rx = Vec::new();
    let mut cli_tx = Vec::new();
    let mut cli_tx_off = 0usize;
    let mut radius_id = 1u8;

    for _ in 0..64 {
        let req_auth = [radius_id; 16];
        let mut attrs = vec![RadiusAttribute {
            kind: ATTR_USER_NAME,
            value: identity.as_bytes().to_vec(),
        }];
        attrs.extend(encode_eap_message_attrs(&next_eap));
        if let Some(ref s) = state {
            attrs.push(RadiusAttribute {
                kind: ATTR_STATE,
                value: s.clone(),
            });
        }
        let raw_req = encode_access_request(radius_id, req_auth, &attrs, Some(secret))
            .map_err(|e| e.to_string())?;
        let (code, raw_resp) =
            process_eap_or_mab_packet(&raw_req, handler, roster, &mab, now, &mut rng)
                .ok_or("packet silently dropped")?;
        assert_eq!(
            verify_response_authenticator(&raw_resp, &req_auth, secret),
            Ok(true)
        );
        assert_eq!(
            verify_message_authenticator(&raw_resp, &req_auth, secret),
            Ok(true)
        );
        let resp = decode_packet(&raw_resp).map_err(|e| e.to_string())?;

        if matches!(code, PacketCode::AccessAccept | PacketCode::AccessReject) {
            let eap = resp.eap_message().ok_or("missing EAP in final response")?;
            let (ec, _, _) = parse_eap_header(&eap).map_err(|e| e.to_string())?;
            if code == PacketCode::AccessAccept {
                assert_eq!(ec, EAP_CODE_SUCCESS);
                let mut msk_recv = None;
                let mut msk_send = None;
                for attr in &resp.attributes {
                    if attr.kind == ATTR_VENDOR_SPECIFIC {
                        let (vtype, key) = decode_ms_mppe_key_vsa(&attr.value, secret, &req_auth)
                            .map_err(|e| e.to_string())?;
                        if vtype == MS_MPPE_RECV_KEY {
                            msk_recv = Some(key);
                        } else if vtype == MS_MPPE_SEND_KEY {
                            msk_send = Some(key);
                        }
                    }
                }
                let mut server_msk = [0u8; 64];
                server_msk[..32].copy_from_slice(msk_recv.ok_or("missing recv key")?.as_slice());
                server_msk[32..].copy_from_slice(msk_send.ok_or("missing send key")?.as_slice());
                let client_msk = export_eap_tls_msk(&cli).map_err(|e| e.to_string())?;
                assert_eq!(server_msk, *client_msk);
                return Ok((code, raw_resp, Some(server_msk)));
            }
            assert_eq!(ec, EAP_CODE_FAILURE);
            return Ok((code, raw_resp, None));
        }

        assert_eq!(code, PacketCode::AccessChallenge);
        state = resp.state().map(<[u8]>::to_vec);
        let eap = resp.eap_message().ok_or("missing EAP in challenge")?;
        let (ec, srv_eap_id, body) = parse_eap_header(&eap).map_err(|e| e.to_string())?;
        assert_eq!(ec, EAP_CODE_REQUEST);
        assert_eq!(body.first().copied(), Some(EAP_TYPE_TLS));
        eap_id = srv_eap_id;
        let (flags, _total_len, frag) =
            parse_eap_tls_data(body.get(1..).ok_or("short EAP-TLS")?).map_err(|e| e.to_string())?;

        if (flags & EAP_TLS_FLAG_START) != 0 {
            while cli.wants_write() {
                let _ = cli.write_tls(&mut cli_tx);
            }
        } else if !frag.is_empty() {
            cli_rx.extend_from_slice(frag);
            if (flags & EAP_TLS_FLAG_MORE) != 0 {
                // ACK fragment so server sends next chunk
                next_eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, 0x00, None, &[])
                    .map_err(|e| e.to_string())?;
                radius_id = radius_id.wrapping_add(1);
                continue;
            }
            let incoming = core::mem::take(&mut cli_rx);
            let mut r = incoming.as_slice();
            while !r.is_empty() {
                let _ = cli.read_tls(&mut r);
                match cli.process_new_packets() {
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            while cli.wants_write() {
                let _ = cli.write_tls(&mut cli_tx);
            }
        }

        // Send next client TLS fragment (using small 600-byte chunks to exercise reassembly).
        if cli_tx_off < cli_tx.len() {
            let rem = cli_tx.len() - cli_tx_off;
            let take = rem.min(600);
            let chunk = cli_tx
                .get(cli_tx_off..cli_tx_off + take)
                .ok_or("slice out of bounds")?
                .to_vec();
            let more = cli_tx_off + take < cli_tx.len();
            let first = cli_tx_off == 0;
            cli_tx_off += take;
            let (out_flags, out_len) = if first && more {
                (
                    EAP_TLS_FLAG_LEN | EAP_TLS_FLAG_MORE,
                    Some(u32::try_from(cli_tx.len()).unwrap_or(0)),
                )
            } else if more {
                (EAP_TLS_FLAG_MORE, None)
            } else {
                (0x00, None)
            };
            if !more {
                cli_tx.clear();
                cli_tx_off = 0;
            }
            next_eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, out_flags, out_len, &chunk)
                .map_err(|e| e.to_string())?;
        } else {
            next_eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, 0x00, None, &[])
                .map_err(|e| e.to_string())?;
        }
        radius_id = radius_id.wrapping_add(1);
    }
    Err("EAP-TLS exchange exceeded iteration limit".to_owned())
}

#[test]
fn mppe_vlan_and_mac_helpers_round_trip() -> Result<(), String> {
    let secret = SecretBytes::new(b"testing123".to_vec());
    let req_auth = [0x33u8; 16];
    let mut msk = [0u8; 64];
    for (i, b) in msk.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap_or(0);
    }
    let attrs = encode_ms_mppe_keys(&secret, &req_auth, [0x01, 0x02], [0x01, 0x02], &msk)
        .map_err(|e| e.to_string())?;
    assert_eq!(attrs.len(), 2);
    // Salts must have MSB set and differ.
    assert_eq!(attrs[0].value[6] & 0x80, 0x80);
    assert_eq!(attrs[1].value[6] & 0x80, 0x80);
    assert_ne!(&attrs[0].value[6..8], &attrs[1].value[6..8]);

    let (t0, k0) =
        decode_ms_mppe_key_vsa(&attrs[0].value, &secret, &req_auth).map_err(|e| e.to_string())?;
    let (t1, k1) =
        decode_ms_mppe_key_vsa(&attrs[1].value, &secret, &req_auth).map_err(|e| e.to_string())?;
    assert_eq!(t0, MS_MPPE_RECV_KEY);
    assert_eq!(k0.as_slice(), &msk[..32]);
    assert_eq!(t1, MS_MPPE_SEND_KEY);
    assert_eq!(k1.as_slice(), &msk[32..]);

    let vlan = encode_vlan_attrs(42);
    assert_eq!(vlan[0].kind, ATTR_TUNNEL_TYPE);
    assert_eq!(vlan[0].value, TUNNEL_TYPE_VLAN.to_be_bytes());
    assert_eq!(vlan[1].kind, ATTR_TUNNEL_MEDIUM_TYPE);
    assert_eq!(vlan[1].value, TUNNEL_MEDIUM_TYPE_IEEE802.to_be_bytes());
    assert_eq!(vlan[2].kind, ATTR_TUNNEL_PRIVATE_GROUP_ID);
    assert_eq!(vlan[2].value, b"42");

    assert_eq!(
        normalize_mac("AA-BB-CC-DD-EE-FF").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(
        normalize_mac("aabbccddeeff").as_deref(),
        Some("aa:bb:cc:dd:ee:ff")
    );
    assert_eq!(normalize_mac("invalid"), None);
    Ok(())
}

#[test]
fn eap_tls_end_to_end_tls13_and_tls12_assign_vlan_and_enforce_roster() -> Result<(), String> {
    let pki = make_pki(0x10, "alice", "alice@example.org")?;
    let bob_pki = make_pki(0x10, "bob", "bob@example.org")?;
    let carol_pki = make_pki(0x10, "carol", "carol@example.org")?;
    let rogue_pki = make_pki(0x40, "alice", "alice@example.org")?;
    let roster = sample_roster();
    let secret = SecretBytes::new(b"radius-secret".to_vec());

    let ids = extract_cert_identities(pki.client_cert.as_ref()).map_err(|e| e.to_string())?;
    assert_eq!(ids.common_name.as_deref(), Some("alice"));
    assert_eq!(ids.emails, vec!["alice@example.org".to_owned()]);

    let mut roots = RootCertStore::empty();
    roots.add(pki.ca.clone()).map_err(|e| e.to_string())?;
    let ca_arc = Arc::new(roots.clone());

    let versions_list: [&[&'static SupportedProtocolVersion]; 2] = [
        &[&ident_tls::rustls::version::TLS13],
        &[&ident_tls::rustls::version::TLS12],
    ];
    for versions in versions_list {
        let srv_cfg = server_config_mtls(
            vec![pki.server_cert.clone()],
            pki.server_key.clone_key(),
            Arc::clone(&ca_arc),
            versions,
        )
        .map_err(|e| e.to_string())?;
        let mut eap_cfg = EapTlsConfig::new(srv_cfg, SecretBytes::new(b"radius-secret".to_vec()));
        eap_cfg.group_vlans = vec![("staff".to_owned(), 10)];
        eap_cfg.require_group_match = true;
        eap_cfg.max_fragment_len = 512; // force fragmentation!
        let mut handler = EapTlsHandler::new(eap_cfg);

        // 1. Active user in group "staff" -> Accept + matching MSK + VLAN 10.
        let cli_ok = client_config_mtls(
            roots.clone(),
            vec![pki.client_cert.clone()],
            pki.client_key.clone_key(),
            versions,
        )
        .map_err(|e| e.to_string())?;
        let (code, raw, msk) =
            run_eap_tls_exchange(&mut handler, &roster, &secret, cli_ok, "alice")?;
        assert_eq!(code, PacketCode::AccessAccept);
        assert!(msk.is_some());
        let pkt = decode_packet(&raw).map_err(|e| e.to_string())?;
        assert_eq!(
            pkt.find_attr(ATTR_TUNNEL_PRIVATE_GROUP_ID),
            Some(b"10".as_slice())
        );
        assert_eq!(handler.active_sessions(), 0);

        // 2. Disabled user -> Reject.
        let cli_bob = client_config_mtls(
            roots.clone(),
            vec![bob_pki.client_cert.clone()],
            bob_pki.client_key.clone_key(),
            versions,
        )
        .map_err(|e| e.to_string())?;
        let (code, _, _) = run_eap_tls_exchange(&mut handler, &roster, &secret, cli_bob, "bob")?;
        assert_eq!(code, PacketCode::AccessReject);

        // 3. Active user with no matching group -> Reject.
        let cli_carol = client_config_mtls(
            roots.clone(),
            vec![carol_pki.client_cert.clone()],
            carol_pki.client_key.clone_key(),
            versions,
        )
        .map_err(|e| e.to_string())?;
        let (code, _, _) =
            run_eap_tls_exchange(&mut handler, &roster, &secret, cli_carol, "carol")?;
        assert_eq!(code, PacketCode::AccessReject);

        // 4. Untrusted CA cert -> Reject.
        let cli_rogue = client_config_mtls(
            roots.clone(),
            vec![rogue_pki.client_cert.clone()],
            rogue_pki.client_key.clone_key(),
            versions,
        )
        .map_err(|e| e.to_string())?;
        let (code, _, _) =
            run_eap_tls_exchange(&mut handler, &roster, &secret, cli_rogue, "alice")?;
        assert_eq!(code, PacketCode::AccessReject);
    }
    Ok(())
}

#[test]
fn mab_allowlist_accepts_known_mac_with_vlan_and_rejects_unknown() -> Result<(), String> {
    let pki = make_pki(0x20, "alice", "alice@example.org")?;
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca).map_err(|e| e.to_string())?;
    let srv_cfg = server_config_mtls(
        vec![pki.server_cert],
        pki.server_key,
        Arc::new(roots),
        &[&ident_tls::rustls::version::TLS13],
    )
    .map_err(|e| e.to_string())?;
    let secret = SecretBytes::new(b"mab-secret".to_vec());
    let mut handler = EapTlsHandler::new(EapTlsConfig::new(
        srv_cfg,
        SecretBytes::new(b"mab-secret".to_vec()),
    ));
    let mut mab = BTreeMap::new();
    mab.insert("aa:bb:cc:dd:ee:ff".to_owned(), Some(30));
    let roster = Roster::default();
    let mut rng = ident_testkit::seeded(91);

    let req_ok = encode_access_request(
        1,
        [0x01; 16],
        &[
            RadiusAttribute {
                kind: ATTR_SERVICE_TYPE,
                value: SERVICE_TYPE_CALL_CHECK.to_be_bytes().to_vec(),
            },
            RadiusAttribute {
                kind: ATTR_CALLING_STATION_ID,
                value: b"AA-BB-CC-DD-EE-FF".to_vec(),
            },
        ],
        Some(&secret),
    )
    .map_err(|e| e.to_string())?;
    let (code, raw) =
        process_eap_or_mab_packet(&req_ok, &mut handler, &roster, &mab, test_now(), &mut rng)
            .ok_or("dropped")?;
    assert_eq!(code, PacketCode::AccessAccept);
    let pkt = decode_packet(&raw).map_err(|e| e.to_string())?;
    assert_eq!(
        pkt.find_attr(ATTR_TUNNEL_PRIVATE_GROUP_ID),
        Some(b"30".as_slice())
    );

    let req_bad = encode_access_request(
        2,
        [0x02; 16],
        &[
            RadiusAttribute {
                kind: ATTR_SERVICE_TYPE,
                value: SERVICE_TYPE_CALL_CHECK.to_be_bytes().to_vec(),
            },
            RadiusAttribute {
                kind: ATTR_CALLING_STATION_ID,
                value: b"11:22:33:44:55:66".to_vec(),
            },
        ],
        Some(&secret),
    )
    .map_err(|e| e.to_string())?;
    let (code, _) =
        process_eap_or_mab_packet(&req_bad, &mut handler, &roster, &mab, test_now(), &mut rng)
            .ok_or("dropped")?;
    assert_eq!(code, PacketCode::AccessReject);

    // Missing Message-Authenticator is silently dropped.
    let req_no_mac = encode_access_request(
        3,
        [0x03; 16],
        &[
            RadiusAttribute {
                kind: ATTR_SERVICE_TYPE,
                value: SERVICE_TYPE_CALL_CHECK.to_be_bytes().to_vec(),
            },
            RadiusAttribute {
                kind: ATTR_CALLING_STATION_ID,
                value: b"aa:bb:cc:dd:ee:ff".to_vec(),
            },
        ],
        None,
    )
    .map_err(|e| e.to_string())?;
    assert_eq!(
        process_eap_or_mab_packet(
            &req_no_mac,
            &mut handler,
            &roster,
            &mab,
            test_now(),
            &mut rng
        ),
        None
    );
    Ok(())
}

#[expect(clippy::disallowed_methods, reason = "loopback test TCP listener")]
fn bind_loopback() -> Result<TcpListener, String> {
    TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())
}

#[expect(clippy::disallowed_methods, reason = "loopback test TCP client")]
fn connect_loopback(addr: std::net::SocketAddr) -> Result<TcpStream, String> {
    TcpStream::connect(addr).map_err(|e| e.to_string())
}

#[test]
fn ldaps_loopback_enforces_mfa_over_tls() -> Result<(), String> {
    let pki = make_pki(0x30, "alice", "alice@example.org")?;
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca).map_err(|e| e.to_string())?;
    let scfg = server_config(vec![pki.server_cert], pki.server_key).map_err(|e| e.to_string())?;
    let ccfg = client_config(roots).map_err(|e| e.to_string())?;

    let listener = bind_loopback()?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let srv = thread::spawn(move || -> Result<(), String> {
        let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut auth = DirectoryAuthenticator::new(Digits::Six).map_err(|e| e.to_string())?;
        let verifier = Box::new(
            HmacPasswordVerifier::from_password(
                [0x11; 32],
                &SecretBytes::new(b"pw-secret".to_vec()),
            )
            .map_err(|e| e.to_string())?,
        );
        let key =
            OtpKey::import(b"12345678901234567890".to_vec()).map_err(|_| "otp key".to_owned())?;
        let period = Period::new(30).map_err(|_| "period".to_owned())?;
        auth.insert_user(DirectoryUser::new(
            UserProfile {
                username: "alice".to_owned(),
                display_name: "Alice".to_owned(),
                email: "alice@example.org".to_owned(),
                groups: vec!["staff".to_owned()],
            },
            verifier,
            Totp::new(key, OtpAlg::Sha1, Digits::Six, period, Skew::Exact),
        ));
        let mut rng = ident_testkit::seeded(92);
        handle_ldaps_connection(
            tcp,
            scfg,
            &mut auth,
            &LdapConfig::default(),
            UnixTime::new(59),
            &mut rng,
        )
        .map_err(|e| e.to_string())
    });

    let tcp = connect_loopback(addr)?;
    let mut tls = connect_tls(
        tcp,
        ccfg,
        ServerName::try_from("localhost")
            .map_err(|e| e.to_string())?
            .to_owned(),
    )
    .map_err(|e| e.to_string())?;
    write_message(
        &mut tls,
        &LdapMessage {
            message_id: 1,
            op: LdapOp::BindRequest(BindRequest {
                version: 3,
                name: "uid=alice,dc=example,dc=org".to_owned(),
                auth: BindAuth::Simple(SecretBytes::new(b"pw-secret287082".to_vec())),
            }),
        },
    )
    .map_err(|e| e.to_string())?;
    let Some(LdapMessage {
        op: LdapOp::BindResponse(res),
        ..
    }) = read_message(&mut tls).map_err(|e| e.to_string())?
    else {
        return Err("expected BindResponse".to_owned());
    };
    assert_eq!(res.code, ResultCode::Success);
    write_message(
        &mut tls,
        &LdapMessage {
            message_id: 2,
            op: LdapOp::UnbindRequest,
        },
    )
    .map_err(|e| e.to_string())?;
    srv.join().map_err(|_| "thread panicked".to_owned())??;
    Ok(())
}

#[test]
fn sync_fetches_roster_over_https_and_cache_survives_offline() -> Result<(), String> {
    let pki = make_pki(0x60, "sync", "sync@example.org")?;
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca).map_err(|e| e.to_string())?;
    let scfg = server_config(vec![pki.server_cert], pki.server_key).map_err(|e| e.to_string())?;

    let listener = bind_loopback()?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let expected_roster = serde_json::to_string(&sample_roster()).map_err(|e| e.to_string())?;

    let srv = thread::spawn(move || -> Result<(), String> {
        for expected_path in ["/token", "/api/v1/directory/roster"] {
            let (tcp, _) = listener.accept().map_err(|e| e.to_string())?;
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let mut tls = accept_tls(tcp, Arc::clone(&scfg)).map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4_096];
            let n = tls.read(&mut buf).map_err(|e| e.to_string())?;
            let req = std::str::from_utf8(&buf[..n]).map_err(|e| e.to_string())?;
            assert!(
                req.contains(expected_path),
                "expected {expected_path}, got {req}"
            );
            if expected_path == "/token" {
                assert!(req.contains("grant_type=client_credentials"));
                assert!(req.contains("client_assertion="));
                let body = r#"{"access_token":"tok123","token_type":"Bearer","expires_in":300}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                tls.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
            } else {
                assert!(req.contains("Authorization: Bearer tok123"));
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{expected_roster}",
                    expected_roster.len()
                );
                tls.write_all(resp.as_bytes()).map_err(|e| e.to_string())?;
            }
            tls.flush().map_err(|e| e.to_string())?;
        }
        Ok(())
    });

    let tmp_dir = std::env::temp_dir().join(format!("ident-dir-sync-test-{}", std::process::id()));
    let cache_path = tmp_dir.join("roster.json");
    let cfg = SyncConfig {
        issuer: format!("https://localhost:{}", addr.port()),
        client_id: "lan-directory".to_owned(),
        kid: "k1".to_owned(),
        signing_key: EdSigningKey::from_bytes(&[0x55; 32]),
        ca_roots: roots.clone(),
        cache_path: cache_path.clone(),
        connect_addr: Some(addr),
        server_name: Some("localhost".to_owned()),
    };
    let mut rng = ident_testkit::seeded(93);
    let roster = sync_once(&cfg, UnixTime::new(1_000), &mut rng).map_err(|e| e.to_string())?;
    assert_eq!(roster, sample_roster());
    srv.join().map_err(|_| "thread panicked".to_owned())??;

    // Cache file exists with 0600 permissions and survives unreachable server.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let meta = std::fs::metadata(&cache_path).map_err(|e| e.to_string())?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }
    let loaded = load_cache(&cache_path).map_err(|e| e.to_string())?;
    assert_eq!(loaded, sample_roster());

    // Attempting to sync against a closed port fails, leaving the cached roster intact.
    let dead_cfg = SyncConfig {
        issuer: "https://localhost:1".to_owned(),
        client_id: "lan-directory".to_owned(),
        kid: "k1".to_owned(),
        signing_key: EdSigningKey::from_bytes(&[0x55; 32]),
        ca_roots: roots,
        cache_path: cache_path.clone(),
        connect_addr: Some(addr), // listener already closed
        server_name: Some("localhost".to_owned()),
    };
    assert_eq!(
        sync_once(&dead_cfg, UnixTime::new(1_100), &mut rng)
            .err()
            .map(|e| e.kind()),
        Some(ident_directory::ErrorKind::Io)
    );
    assert_eq!(
        load_cache(&cache_path).map_err(|e| e.to_string())?,
        sample_roster()
    );
    remove_tmp(&tmp_dir);
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test cleans up its temp directory"
)]
fn remove_tmp(path: &std::path::Path) {
    let _ = std::fs::remove_dir_all(path);
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test writes temporary config files"
)]
fn write_tmp_file(path: &std::path::Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, content).map_err(|e| e.to_string())
}

fn start_eap_session(
    handler: &mut EapTlsHandler,
    roster: &Roster,
    secret: &SecretBytes,
) -> Result<(Vec<u8>, u8), String> {
    let mut rng = ident_testkit::seeded(95);
    let mab = BTreeMap::new();
    let id_eap = [
        EAP_CODE_RESPONSE,
        1,
        0,
        10,
        EAP_TYPE_IDENTITY,
        b'a',
        b'l',
        b'i',
        b'c',
        b'e',
    ];
    let attrs = vec![RadiusAttribute {
        kind: 79,
        value: id_eap.to_vec(),
    }];
    let raw =
        encode_access_request(1, [0x11; 16], &attrs, Some(secret)).map_err(|e| e.to_string())?;
    let (code, resp_raw) =
        process_eap_or_mab_packet(&raw, handler, roster, &mab, test_now(), &mut rng)
            .ok_or("dropped start")?;
    assert_eq!(code, PacketCode::AccessChallenge);
    let pkt = decode_packet(&resp_raw).map_err(|e| e.to_string())?;
    let state = pkt.state().ok_or("missing state")?.to_vec();
    let eap = pkt.eap_message().ok_or("missing eap")?;
    let (_, srv_eap_id, _) = parse_eap_header(&eap).map_err(|e| e.to_string())?;
    Ok((state, srv_eap_id))
}

#[test]
fn eap_tls_rejects_invalid_flags_length_mismatch_and_trailing_alert() -> Result<(), String> {
    let pki = make_pki(0x70, "alice", "alice@example.org")?;
    let mut roots = RootCertStore::empty();
    roots.add(pki.ca).map_err(|e| e.to_string())?;
    let srv_cfg = server_config_mtls(
        vec![pki.server_cert],
        pki.server_key,
        Arc::new(roots),
        &[&ident_tls::rustls::version::TLS13],
    )
    .map_err(|e| e.to_string())?;
    let secret = SecretBytes::new(b"eap-err-secret".to_vec());
    let mut handler = EapTlsHandler::new(EapTlsConfig::new(
        srv_cfg,
        SecretBytes::new(b"eap-err-secret".to_vec()),
    ));
    let roster = sample_roster();
    let mab = BTreeMap::new();
    let mut rng = ident_testkit::seeded(96);

    // 1. Peer setting Start flag is rejected.
    let (state, eap_id) = start_eap_session(&mut handler, &roster, &secret)?;
    let bad_eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, EAP_TLS_FLAG_START, None, &[])
        .map_err(|e| e.to_string())?;
    let req = encode_access_request(
        2,
        [0x12; 16],
        &[
            RadiusAttribute {
                kind: 79,
                value: bad_eap,
            },
            RadiusAttribute {
                kind: ATTR_STATE,
                value: state,
            },
        ],
        Some(&secret),
    )
    .map_err(|e| e.to_string())?;
    let (code, _) =
        process_eap_or_mab_packet(&req, &mut handler, &roster, &mab, test_now(), &mut rng)
            .ok_or("dropped")?;
    assert_eq!(code, PacketCode::AccessReject);

    // 2. Declared length mismatch on final fragment is rejected.
    let (state, eap_id) = start_eap_session(&mut handler, &roster, &secret)?;
    let bad_eap = encode_eap_tls_packet(
        EAP_CODE_RESPONSE,
        eap_id,
        EAP_TLS_FLAG_LEN,
        Some(100),
        &[0x16; 10],
    )
    .map_err(|e| e.to_string())?;
    let req = encode_access_request(
        3,
        [0x13; 16],
        &[
            RadiusAttribute {
                kind: 79,
                value: bad_eap,
            },
            RadiusAttribute {
                kind: ATTR_STATE,
                value: state,
            },
        ],
        Some(&secret),
    )
    .map_err(|e| e.to_string())?;
    let (code, _) =
        process_eap_or_mab_packet(&req, &mut handler, &roster, &mab, test_now(), &mut rng)
            .ok_or("dropped")?;
    assert_eq!(code, PacketCode::AccessReject);

    // 3. Incomplete TLS record with M=0 is rejected instead of issuing an orphan challenge.
    let (state, eap_id) = start_eap_session(&mut handler, &roster, &secret)?;
    let partial = [0x16, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00];
    let bad_eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, 0x00, None, &partial)
        .map_err(|e| e.to_string())?;
    let req = encode_access_request(
        4,
        [0x14; 16],
        &[
            RadiusAttribute {
                kind: 79,
                value: bad_eap,
            },
            RadiusAttribute {
                kind: ATTR_STATE,
                value: state,
            },
        ],
        Some(&secret),
    )
    .map_err(|e| e.to_string())?;
    let (code, _) =
        process_eap_or_mab_packet(&req, &mut handler, &roster, &mab, test_now(), &mut rng)
            .ok_or("dropped")?;
    assert_eq!(code, PacketCode::AccessReject);

    // 4. Plaintext close_notify alert followed by >4 KiB trailing bytes returns Reject cleanly.
    let (state, mut eap_id) = start_eap_session(&mut handler, &roster, &secret)?;
    // TLS alert record: content_type=21, version=3.3, len=2, warning(1), close_notify(0).
    let mut payload = vec![0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00];
    payload.extend(core::iter::repeat_n(0xaa, 5_000));
    let mut offset = 0usize;
    let mut rid = 5u8;
    let mut final_code = None;
    while offset < payload.len() {
        let take = (payload.len() - offset).min(600);
        let chunk = payload.get(offset..offset + take).ok_or("slice error")?;
        let more = offset + take < payload.len();
        let flags = if more { EAP_TLS_FLAG_MORE } else { 0x00 };
        offset += take;
        let eap = encode_eap_tls_packet(EAP_CODE_RESPONSE, eap_id, flags, None, chunk)
            .map_err(|e| e.to_string())?;
        let mut attrs = encode_eap_message_attrs(&eap);
        attrs.push(RadiusAttribute {
            kind: ATTR_STATE,
            value: state.clone(),
        });
        let req = encode_access_request(rid, [rid; 16], &attrs, Some(&secret))
            .map_err(|e| e.to_string())?;
        let (code, resp_raw) =
            process_eap_or_mab_packet(&req, &mut handler, &roster, &mab, test_now(), &mut rng)
                .ok_or("dropped")?;
        if more {
            assert_eq!(code, PacketCode::AccessChallenge);
            let pkt = decode_packet(&resp_raw).map_err(|e| e.to_string())?;
            let resp_eap = pkt.eap_message().ok_or("missing eap")?;
            let (_, next_id, _) = parse_eap_header(&resp_eap).map_err(|e| e.to_string())?;
            eap_id = next_id;
        } else {
            final_code = Some(code);
        }
        rid = rid.wrapping_add(1);
    }
    assert_eq!(final_code, Some(PacketCode::AccessReject));
    Ok(())
}

#[test]
fn cli_rejects_empty_partial_and_ldaps_configs() -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("ident-dir-cli-test-{}", std::process::id()));
    let cfg_path = tmp.join("config.json");
    for json in [
        "{}",
        r#"{"radius_bind":"127.0.0.1:0"}"#,
        r#"{"ldaps_bind":"127.0.0.1:0"}"#,
    ] {
        write_tmp_file(&cfg_path, json.as_bytes())?;
        let exit = ident_directory::cli::run([
            "--config".to_owned(),
            cfg_path.to_string_lossy().into_owned(),
        ]);
        assert_eq!(exit, std::process::ExitCode::FAILURE, "config: {json}");
    }
    remove_tmp(&tmp);
    Ok(())
}
