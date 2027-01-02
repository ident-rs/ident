//! Synchronous TCP (LDAPv3) and UDP (RADIUS) sidecar handlers.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ident_base::{Entropy, SecretBytes, UnixTime};
use ident_tls::rustls::ServerConfig;
use zeroize::Zeroizing;

use crate::auth::{AuthenticatedIdentity, DirectoryAuthenticator, UserProfile};
use crate::eap_tls::EapTlsHandler;
use crate::ldap::{
    BindAuth, LdapMessage, LdapOp, LdapResult, ResultCode, SearchFilter, SearchResultEntry,
    parse_bind_identity, read_message, write_message,
};
use crate::radius::{
    ATTR_REPLY_MESSAGE, MAX_RADIUS_PACKET_LEN, PacketCode, RadiusAttribute, decode_packet,
    encode_response, encode_vlan_attrs, is_mab_request, normalize_mac, unhide_password,
    verify_message_authenticator,
};
use crate::sync::Roster;
use crate::{Error, ErrorKind};

const MAX_SEARCH_ENTRIES: usize = 100;

/// Configuration for the LDAPv3 connection handler.
#[derive(Clone, Debug, Default)]
pub struct LdapConfig {
    /// Optional username prefix identifying app-token binds (e.g. `"app:"`).
    pub app_identity_prefix: Option<String>,
}

/// Configuration for the RADIUS UDP handler.
pub struct RadiusConfig {
    pub shared_secret: SecretBytes,
    /// When true (recommended, mitigates BlastRADIUS), reject `Access-Request`
    /// packets without a valid RFC 2869 `Message-Authenticator`.
    pub require_message_authenticator: bool,
    pub app_identity_prefix: Option<String>,
}

impl core::fmt::Debug for RadiusConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RadiusConfig")
            .field("shared_secret", &"(redacted)")
            .field(
                "require_message_authenticator",
                &self.require_message_authenticator,
            )
            .field("app_identity_prefix", &self.app_identity_prefix)
            .finish()
    }
}

/// Handles a single LDAPv3 TCP client connection until unbind, EOF, or protocol error.
pub fn handle_ldap_connection(
    stream: &mut TcpStream,
    auth: &mut DirectoryAuthenticator,
    config: &LdapConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<(), Error> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    handle_ldap_io(stream, auth, config, now, entropy)
}

/// Handles a single native LDAPS (LDAPv3 over TLS) client connection via `ident-tls`.
pub fn handle_ldaps_connection(
    stream: TcpStream,
    tls_config: Arc<ServerConfig>,
    auth: &mut DirectoryAuthenticator,
    config: &LdapConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<(), Error> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut tls =
        ident_tls::accept_tls(stream, tls_config).map_err(|_| Error::new(ErrorKind::Io))?;
    handle_ldap_io(&mut tls, auth, config, now, entropy)
}

fn handle_ldap_io<S: Read + Write>(
    stream: &mut S,
    auth: &mut DirectoryAuthenticator,
    config: &LdapConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<(), Error> {
    let mut session: Option<AuthenticatedIdentity> = None;

    while let Some(msg) = read_message(stream)? {
        match msg.op {
            LdapOp::UnbindRequest => break,
            LdapOp::BindRequest(req) => {
                // Always drop any prior session before processing a new bind so a
                // failed re-bind can never retain the previous identity.
                session = None;
                let res = handle_bind(
                    req.version,
                    &req.name,
                    &req.auth,
                    auth,
                    config,
                    now,
                    entropy,
                );
                let reply = match res {
                    Ok(identity) => {
                        session = Some(identity);
                        LdapResult::success()
                    }
                    Err((code, message)) => LdapResult::error(code, message),
                };
                write_message(
                    stream,
                    &LdapMessage {
                        message_id: msg.message_id,
                        op: LdapOp::BindResponse(reply),
                    },
                )?;
            }
            LdapOp::SearchRequest(req) => {
                if session.is_none() {
                    write_message(
                        stream,
                        &LdapMessage {
                            message_id: msg.message_id,
                            op: LdapOp::SearchResultDone(LdapResult::error(
                                ResultCode::InsufficientAccessRights,
                                "authentication required",
                            )),
                        },
                    )?;
                    continue;
                }
                let limit = if req.size_limit > 0 {
                    usize::try_from(req.size_limit)
                        .unwrap_or(MAX_SEARCH_ENTRIES)
                        .min(MAX_SEARCH_ENTRIES)
                } else {
                    MAX_SEARCH_ENTRIES
                };
                let mut sent = 0usize;
                let mut truncated = false;
                for profile in auth.profiles() {
                    if !matches_filter(&req.filter, profile) {
                        continue;
                    }
                    if sent >= limit {
                        truncated = true;
                        break;
                    }
                    let entry = project_entry(profile, &req.attributes, req.types_only);
                    write_message(
                        stream,
                        &LdapMessage {
                            message_id: msg.message_id,
                            op: LdapOp::SearchResultEntry(entry),
                        },
                    )?;
                    sent = sent.saturating_add(1);
                }
                let done = if truncated {
                    LdapResult::error(ResultCode::SizeLimitExceeded, "size limit exceeded")
                } else {
                    LdapResult::success()
                };
                write_message(
                    stream,
                    &LdapMessage {
                        message_id: msg.message_id,
                        op: LdapOp::SearchResultDone(done),
                    },
                )?;
            }
            _ => {
                write_message(
                    stream,
                    &LdapMessage {
                        message_id: msg.message_id,
                        op: LdapOp::BindResponse(LdapResult::error(
                            ResultCode::UnwillingToPerform,
                            "unsupported operation",
                        )),
                    },
                )?;
            }
        }
    }
    Ok(())
}

fn handle_bind(
    version: i32,
    name: &str,
    auth_choice: &BindAuth,
    auth: &mut DirectoryAuthenticator,
    config: &LdapConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<AuthenticatedIdentity, (ResultCode, &'static str)> {
    if version != 3 {
        return Err((ResultCode::ProtocolError, "LDAPv3 required"));
    }
    let BindAuth::Simple(raw_secret) = auth_choice else {
        return Err((
            ResultCode::AuthMethodNotSupported,
            "unsupported bind method",
        ));
    };
    let identity = parse_bind_identity(name)
        .map_err(|_| (ResultCode::InvalidCredentials, "invalid credentials"))?;
    let (effective_identity, credential) = auth
        .parse_raw_credential(&identity, raw_secret, config.app_identity_prefix.as_deref())
        .map_err(|_| (ResultCode::InvalidCredentials, "invalid credentials"))?;
    auth.authenticate(&effective_identity, &credential, now, entropy)
        .map_err(|e| match e.kind() {
            ErrorKind::Throttled => (ResultCode::UnwillingToPerform, "temporarily throttled"),
            _ => (ResultCode::InvalidCredentials, "invalid credentials"),
        })
}

fn matches_filter(filter: &SearchFilter, profile: &UserProfile) -> bool {
    match filter {
        SearchFilter::And(items) => items.iter().all(|f| matches_filter(f, profile)),
        SearchFilter::Or(items) => items.iter().any(|f| matches_filter(f, profile)),
        SearchFilter::Not(inner) => !matches_filter(inner, profile),
        SearchFilter::Present(attr) => attr_values(profile, attr).is_some(),
        SearchFilter::Equality { attr, value } => attr_values(profile, attr)
            .is_some_and(|vals| vals.iter().any(|v| v.eq_ignore_ascii_case(value))),
    }
}

fn attr_values(profile: &UserProfile, attr: &str) -> Option<Vec<String>> {
    match attr.to_ascii_lowercase().as_str() {
        "objectclass" => Some(vec!["inetOrgPerson".to_owned(), "person".to_owned()]),
        "uid" => Some(vec![profile.username.clone()]),
        "cn" | "displayname" => Some(vec![profile.display_name.clone()]),
        "mail" => Some(vec![profile.email.clone()]),
        "memberof" => Some(profile.groups.clone()),
        _ => None,
    }
}

fn project_entry(
    profile: &UserProfile,
    requested: &[String],
    types_only: bool,
) -> SearchResultEntry {
    let default_attrs = ["uid", "cn", "mail", "memberOf"];
    let names: Vec<&str> = if requested.is_empty() {
        default_attrs.to_vec()
    } else {
        requested.iter().map(String::as_str).collect()
    };
    let mut attributes = Vec::new();
    for name in names {
        if let Some(vals) = attr_values(profile, name) {
            attributes.push((name.to_owned(), if types_only { Vec::new() } else { vals }));
        }
    }
    SearchResultEntry {
        object_name: format!("uid={}", profile.username),
        attributes,
    }
}

/// Receives and handles a single RADIUS `Access-Request` datagram on `socket`.
///
/// Returns the peer address and response code sent, or `None` if a malformed
/// packet was silently dropped per RFC 2865 section 3.
pub fn handle_radius_once(
    socket: &UdpSocket,
    auth: &mut DirectoryAuthenticator,
    config: &RadiusConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<Option<(SocketAddr, PacketCode)>, Error> {
    let mut buf = Zeroizing::new(vec![0u8; MAX_RADIUS_PACKET_LEN]);
    let (len, peer) = socket
        .recv_from(&mut buf)
        .map_err(|_| Error::new(ErrorKind::Io))?;
    let packet_bytes = buf
        .get(..len)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let response = process_radius_packet(packet_bytes, auth, config, now, entropy);

    let Some((code, raw_reply)) = response else {
        return Ok(None);
    };
    socket
        .send_to(&raw_reply, peer)
        .map_err(|_| Error::new(ErrorKind::Io))?;
    Ok(Some((peer, code)))
}

/// Processes an IEEE 802.1X EAP-TLS or MAC Auth Bypass (`Service-Type=Call-Check`)
/// RADIUS `Access-Request`. Returns `None` when a packet should be silently dropped.
pub fn process_eap_or_mab_packet(
    raw_packet: &[u8],
    handler: &mut EapTlsHandler,
    roster: &Roster,
    mab_allowlist: &BTreeMap<String, Option<u16>>,
    now: Instant,
    entropy: &mut impl Entropy,
) -> Option<(PacketCode, Vec<u8>)> {
    let packet = decode_packet(raw_packet).ok()?;
    if packet.code != PacketCode::AccessRequest {
        return None;
    }

    let cfg = handler.config();
    match packet.message_authenticator() {
        Some(_) => {
            let valid =
                verify_message_authenticator(raw_packet, &packet.authenticator, &cfg.shared_secret)
                    .ok()?;
            if !valid {
                return None;
            }
        }
        None if cfg.require_message_authenticator => return None,
        None => {}
    }

    if is_mab_request(&packet) {
        let mac = packet
            .calling_station_id()
            .and_then(normalize_mac)
            .or_else(|| packet.user_name().ok().and_then(normalize_mac));
        if let Some(mac) = mac
            && let Some(vlan_opt) = mab_allowlist.get(&mac)
        {
            let mut attrs = Vec::new();
            if let Some(vlan_id) = vlan_opt {
                attrs.extend(encode_vlan_attrs(*vlan_id));
            }
            let raw = encode_response(
                PacketCode::AccessAccept,
                packet.identifier,
                &packet.authenticator,
                &attrs,
                &cfg.shared_secret,
            )
            .ok()?;
            return Some((PacketCode::AccessAccept, raw));
        }
        let raw = encode_response(
            PacketCode::AccessReject,
            packet.identifier,
            &packet.authenticator,
            &[RadiusAttribute {
                kind: ATTR_REPLY_MESSAGE,
                value: b"device not allowed".to_vec(),
            }],
            &cfg.shared_secret,
        )
        .ok()?;
        return Some((PacketCode::AccessReject, raw));
    }

    handler.handle_packet(&packet, roster, now, entropy)
}

/// Pure RADIUS request processor: returns `(code, wire_response)` or `None` to
/// silently drop invalid/unauthenticated-framing packets per RFC 2865/2869.
pub fn process_radius_packet(
    raw_packet: &[u8],
    auth: &mut DirectoryAuthenticator,
    config: &RadiusConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Option<(PacketCode, Vec<u8>)> {
    let packet = decode_packet(raw_packet).ok()?;
    if packet.code != PacketCode::AccessRequest {
        return None;
    }

    // Verify RFC 2869 Message-Authenticator when present, and refuse packets
    // lacking it when `require_message_authenticator` is enabled.
    match packet.message_authenticator() {
        Some(_) => {
            let valid = verify_message_authenticator(
                raw_packet,
                &packet.authenticator,
                &config.shared_secret,
            )
            .ok()?;
            if !valid {
                return None;
            }
        }
        None if config.require_message_authenticator => return None,
        None => {}
    }

    let reject = |msg: &str| -> Option<(PacketCode, Vec<u8>)> {
        let reply = encode_response(
            PacketCode::AccessReject,
            packet.identifier,
            &packet.authenticator,
            &[RadiusAttribute {
                kind: ATTR_REPLY_MESSAGE,
                value: msg.as_bytes().to_vec(),
            }],
            &config.shared_secret,
        )
        .ok()?;
        Some((PacketCode::AccessReject, reply))
    };

    let Ok(identity) = packet.user_name() else {
        return reject("invalid credentials");
    };
    let Some(encrypted_pw) = packet.encrypted_user_password() else {
        return reject("invalid credentials");
    };
    let Ok(raw_secret) =
        unhide_password(&config.shared_secret, &packet.authenticator, encrypted_pw)
    else {
        return reject("invalid credentials");
    };
    let Ok((effective_identity, credential)) =
        auth.parse_raw_credential(identity, &raw_secret, config.app_identity_prefix.as_deref())
    else {
        return reject("invalid credentials");
    };

    match auth.authenticate(&effective_identity, &credential, now, entropy) {
        Ok(_) => {
            let reply = encode_response(
                PacketCode::AccessAccept,
                packet.identifier,
                &packet.authenticator,
                &[RadiusAttribute {
                    kind: ATTR_REPLY_MESSAGE,
                    value: b"authenticated".to_vec(),
                }],
                &config.shared_secret,
            )
            .ok()?;
            Some((PacketCode::AccessAccept, reply))
        }
        Err(e) if e.kind() == ErrorKind::Throttled => reject("temporarily throttled"),
        Err(_) => reject("invalid credentials"),
    }
}

#[cfg(test)]
mod tests {
    use super::{LdapConfig, RadiusConfig, handle_ldap_connection, handle_radius_once};
    use crate::ErrorKind;
    use crate::auth::{DirectoryAuthenticator, DirectoryUser, HmacPasswordVerifier, UserProfile};
    use crate::ldap::{
        BindAuth, BindRequest, LdapMessage, LdapOp, ResultCode, SearchFilter, SearchRequest,
        SearchScope, read_message, write_message,
    };
    use crate::radius::{
        ATTR_USER_NAME, ATTR_USER_PASSWORD, MAX_RADIUS_PACKET_LEN, PacketCode, RadiusAttribute,
        decode_packet, encode_access_request, hide_password, verify_message_authenticator,
        verify_response_authenticator,
    };
    use ident_base::{SecretBytes, UnixTime};
    use ident_factor::{Digits, OtpAlg, OtpKey, Period, Skew, Totp};
    use std::net::{TcpListener, TcpStream, UdpSocket};
    use std::thread;

    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    const TOTP_TIME_SECS: u64 = 59;
    const TOTP_CODE_6: &str = "287082";

    fn make_auth() -> Result<DirectoryAuthenticator, crate::Error> {
        let mut auth = DirectoryAuthenticator::new(Digits::Six)?;
        let pw = SecretBytes::new(b"pw-secret".to_vec());
        let verifier = Box::new(HmacPasswordVerifier::from_password([0x11; 32], &pw)?);
        let key = OtpKey::import(TOTP_SECRET.to_vec())
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let period = Period::new(30).map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let totp = Totp::new(key, OtpAlg::Sha1, Digits::Six, period, Skew::Exact);
        auth.insert_user(DirectoryUser::new(
            UserProfile {
                username: "alice".to_owned(),
                display_name: "Alice Example".to_owned(),
                email: "alice@example.org".to_owned(),
                groups: vec!["admins".to_owned()],
            },
            verifier,
            totp,
        ));
        Ok(auth)
    }

    #[expect(clippy::disallowed_methods, reason = "loopback test TCP listener")]
    fn bind_tcp_loopback() -> Result<TcpListener, crate::Error> {
        TcpListener::bind("127.0.0.1:0").map_err(|_| crate::Error::new(ErrorKind::Io))
    }

    #[expect(clippy::disallowed_methods, reason = "loopback test TCP client")]
    fn connect_tcp_loopback(addr: std::net::SocketAddr) -> Result<TcpStream, crate::Error> {
        TcpStream::connect(addr).map_err(|_| crate::Error::new(ErrorKind::Io))
    }

    #[expect(clippy::disallowed_methods, reason = "loopback test UDP socket")]
    fn bind_udp_loopback() -> Result<UdpSocket, crate::Error> {
        UdpSocket::bind("127.0.0.1:0").map_err(|_| crate::Error::new(ErrorKind::Io))
    }

    #[test]
    fn ldap_loopback_enforces_mfa_and_blocks_anonymous_search() -> Result<(), crate::Error> {
        let listener = bind_tcp_loopback()?;
        let addr = listener
            .local_addr()
            .map_err(|_| crate::Error::new(ErrorKind::Io))?;

        let server = thread::spawn(move || -> Result<(), crate::Error> {
            let (mut stream, _) = listener
                .accept()
                .map_err(|_| crate::Error::new(ErrorKind::Io))?;
            let mut auth = make_auth()?;
            let mut rng = ident_testkit::seeded(10);
            handle_ldap_connection(
                &mut stream,
                &mut auth,
                &LdapConfig::default(),
                UnixTime::new(TOTP_TIME_SECS),
                &mut rng,
            )
        });

        let mut client = connect_tcp_loopback(addr)?;

        // 1. Search BEFORE bind must fail with InsufficientAccessRights.
        let search = LdapMessage {
            message_id: 1,
            op: LdapOp::SearchRequest(SearchRequest {
                base_object: "dc=example,dc=org".to_owned(),
                scope: SearchScope::WholeSubtree,
                deref_aliases: 0,
                size_limit: 10,
                time_limit: 5,
                types_only: false,
                filter: SearchFilter::Equality {
                    attr: "uid".to_owned(),
                    value: "alice".to_owned(),
                },
                attributes: vec!["uid".to_owned(), "mail".to_owned()],
            }),
        };
        write_message(&mut client, &search)?;
        let Some(LdapMessage {
            op: LdapOp::SearchResultDone(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::InsufficientAccessRights);

        // 2. Bare password bind (without TOTP) must fail with InvalidCredentials.
        write_message(
            &mut client,
            &LdapMessage {
                message_id: 2,
                op: LdapOp::BindRequest(BindRequest {
                    version: 3,
                    name: "uid=alice,dc=example,dc=org".to_owned(),
                    auth: BindAuth::Simple(SecretBytes::new(b"pw-secret".to_vec())),
                }),
            },
        )?;
        let Some(LdapMessage {
            op: LdapOp::BindResponse(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::InvalidCredentials);

        // 3. Valid password + TOTP bind succeeds.
        write_message(
            &mut client,
            &LdapMessage {
                message_id: 3,
                op: LdapOp::BindRequest(BindRequest {
                    version: 3,
                    name: "uid=alice,dc=example,dc=org".to_owned(),
                    auth: BindAuth::Simple(SecretBytes::new(
                        format!("pw-secret{TOTP_CODE_6}").into_bytes(),
                    )),
                }),
            },
        )?;
        let Some(LdapMessage {
            op: LdapOp::BindResponse(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::Success);

        // 4. Search AFTER valid bind returns entry and SearchResultDone(Success).
        write_message(&mut client, &search)?;
        let Some(LdapMessage {
            op: LdapOp::SearchResultEntry(entry),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(entry.object_name, "uid=alice");
        let Some(LdapMessage {
            op: LdapOp::SearchResultDone(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::Success);

        // 5. Re-bind with replayed TOTP fails AND clears session identity.
        write_message(
            &mut client,
            &LdapMessage {
                message_id: 4,
                op: LdapOp::BindRequest(BindRequest {
                    version: 3,
                    name: "uid=alice,dc=example,dc=org".to_owned(),
                    auth: BindAuth::Simple(SecretBytes::new(
                        format!("pw-secret{TOTP_CODE_6}").into_bytes(),
                    )),
                }),
            },
        )?;
        let Some(LdapMessage {
            op: LdapOp::BindResponse(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::InvalidCredentials);

        write_message(&mut client, &search)?;
        let Some(LdapMessage {
            op: LdapOp::SearchResultDone(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::InsufficientAccessRights);

        write_message(
            &mut client,
            &LdapMessage {
                message_id: 5,
                op: LdapOp::UnbindRequest,
            },
        )?;
        server
            .join()
            .map_err(|_| crate::Error::new(ErrorKind::Io))??;
        Ok(())
    }

    #[test]
    fn radius_loopback_enforces_mfa_and_message_authenticator() -> Result<(), crate::Error> {
        let server_sock = bind_udp_loopback()?;
        let server_addr = server_sock
            .local_addr()
            .map_err(|_| crate::Error::new(ErrorKind::Io))?;
        let secret = SecretBytes::new(b"shared-radius-secret".to_vec());
        let server_secret = SecretBytes::new(b"shared-radius-secret".to_vec());

        let server = thread::spawn(move || -> Result<(), crate::Error> {
            let mut auth = make_auth()?;
            let mut rng = ident_testkit::seeded(11);
            let cfg = RadiusConfig {
                shared_secret: server_secret,
                require_message_authenticator: true,
                app_identity_prefix: None,
            };
            // Serve two requests: bare password (Reject), then password + TOTP (Accept).
            let r1 = handle_radius_once(
                &server_sock,
                &mut auth,
                &cfg,
                UnixTime::new(TOTP_TIME_SECS),
                &mut rng,
            )?;
            assert!(matches!(r1, Some((_, PacketCode::AccessReject))));
            let r2 = handle_radius_once(
                &server_sock,
                &mut auth,
                &cfg,
                UnixTime::new(TOTP_TIME_SECS),
                &mut rng,
            )?;
            assert!(matches!(r2, Some((_, PacketCode::AccessAccept))));
            // Replay of the same TOTP must be rejected.
            let r3 = handle_radius_once(
                &server_sock,
                &mut auth,
                &cfg,
                UnixTime::new(TOTP_TIME_SECS),
                &mut rng,
            )?;
            assert!(matches!(r3, Some((_, PacketCode::AccessReject))));
            Ok(())
        });

        let client_sock = bind_udp_loopback()?;

        let send_and_recv =
            |id: u8, req_auth: [u8; 16], pw: &[u8]| -> Result<PacketCode, crate::Error> {
                let hidden = hide_password(&secret, &req_auth, &SecretBytes::new(pw.to_vec()))?;
                let pkt = encode_access_request(
                    id,
                    req_auth,
                    &[
                        RadiusAttribute {
                            kind: ATTR_USER_NAME,
                            value: b"alice".to_vec(),
                        },
                        RadiusAttribute {
                            kind: ATTR_USER_PASSWORD,
                            value: hidden,
                        },
                    ],
                    Some(&secret),
                )?;
                client_sock
                    .send_to(&pkt, server_addr)
                    .map_err(|_| crate::Error::new(ErrorKind::Io))?;
                let mut local_buf = vec![0u8; MAX_RADIUS_PACKET_LEN];
                let (n, _) = client_sock
                    .recv_from(&mut local_buf)
                    .map_err(|_| crate::Error::new(ErrorKind::Io))?;
                let raw = local_buf
                    .get(..n)
                    .ok_or_else(|| crate::Error::new(ErrorKind::Malformed))?;
                assert_eq!(
                    verify_response_authenticator(raw, &req_auth, &secret),
                    Ok(true)
                );
                assert_eq!(
                    verify_message_authenticator(raw, &req_auth, &secret),
                    Ok(true)
                );
                Ok(decode_packet(raw)?.code)
            };

        // 1. Bare password rejected.
        assert_eq!(
            send_and_recv(1, [0x01; 16], b"pw-secret")?,
            PacketCode::AccessReject
        );
        // 2. Password + TOTP accepted.
        let good_pw = format!("pw-secret{TOTP_CODE_6}");
        assert_eq!(
            send_and_recv(2, [0x02; 16], good_pw.as_bytes())?,
            PacketCode::AccessAccept
        );
        // 3. Replay rejected.
        assert_eq!(
            send_and_recv(3, [0x03; 16], good_pw.as_bytes())?,
            PacketCode::AccessReject
        );

        server
            .join()
            .map_err(|_| crate::Error::new(ErrorKind::Io))??;
        Ok(())
    }

    #[test]
    fn ldap_loopback_app_identity_prefix_strips_prefix_and_verifies_token()
    -> Result<(), crate::Error> {
        use crate::auth::AppTokenVerifier;
        use ident_jose::{
            AnyVerifyKey, Audience, EdDsa, Header, Issuer, Jwk, Leeway, SecretJwk, TokenKind, Typ,
            Unsigned,
        };
        use serde::{Deserialize, Serialize};

        #[derive(Serialize, Deserialize)]
        struct TestClaims {
            iss: String,
            aud: String,
            sub: String,
            client_id: String,
            scope: String,
            exp: u64,
        }

        struct TestAccessToken;

        impl TokenKind for TestAccessToken {
            const TYP: Typ = Typ::ACCESS_TOKEN;
            type Claims = TestClaims;
        }

        let jwk_json = r#"{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
        let secret_jwk = SecretJwk::decode(jwk_json.as_bytes())
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let public_jwk = Jwk::decode(
            br#"{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let signer = secret_jwk
            .signing_key::<EdDsa>()
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let verify_key = AnyVerifyKey::from_jwk(&public_jwk)
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let claims = TestClaims {
            iss: "https://id.example.org".to_owned(),
            aud: "directory".to_owned(),
            sub: "app-sync".to_owned(),
            client_id: "app-sync".to_owned(),
            scope: "directory:bind".to_owned(),
            exp: 2_000,
        };
        let compact = Unsigned::<EdDsa>::jwt::<TestAccessToken>(Header::new(), &claims)
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?
            .sign(&signer)
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;

        let listener = bind_tcp_loopback()?;
        let addr = listener
            .local_addr()
            .map_err(|_| crate::Error::new(ErrorKind::Io))?;
        let server = thread::spawn(move || -> Result<(), crate::Error> {
            let (mut stream, _) = listener
                .accept()
                .map_err(|_| crate::Error::new(ErrorKind::Io))?;
            let verifier = AppTokenVerifier::new(
                verify_key,
                Issuer::new("https://id.example.org")
                    .map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
                Audience::new("directory").map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
                Leeway::new(30).map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
                "directory:bind".to_owned(),
            )?;
            let mut auth = make_auth()?.with_app_token_verifier(verifier);
            let mut rng = ident_testkit::seeded(12);
            let cfg = LdapConfig {
                app_identity_prefix: Some("app:".to_owned()),
            };
            handle_ldap_connection(&mut stream, &mut auth, &cfg, UnixTime::new(1_000), &mut rng)
        });

        let mut client = connect_tcp_loopback(addr)?;
        write_message(
            &mut client,
            &LdapMessage {
                message_id: 1,
                op: LdapOp::BindRequest(BindRequest {
                    version: 3,
                    name: "uid=app:app-sync,dc=example,dc=org".to_owned(),
                    auth: BindAuth::Simple(SecretBytes::new(compact.as_str().as_bytes().to_vec())),
                }),
            },
        )?;
        let Some(LdapMessage {
            op: LdapOp::BindResponse(res),
            ..
        }) = read_message(&mut client)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(res.code, ResultCode::Success);
        write_message(
            &mut client,
            &LdapMessage {
                message_id: 2,
                op: LdapOp::UnbindRequest,
            },
        )?;
        server
            .join()
            .map_err(|_| crate::Error::new(ErrorKind::Io))??;
        Ok(())
    }
}
