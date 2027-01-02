use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use ed25519_dalek::SigningKey;
use ident_mcp::{Config, McpServer, run_stdio};
use ident_tls::rustls::RootCertStore;
use ident_tls::rustls_pki_types::{CertificateDer, PrivateKeyDer};
use ident_tls::{accept_tls, server_config};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{DerSignature, SigningKey as P256Key};
use p256::pkcs8::EncodePrivateKey as _;
use serde::{Deserialize, Serialize};

type Check = Result<(), String>;

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![u8::try_from(len).unwrap_or(0)]
    } else if len <= 0xff {
        vec![0x81, u8::try_from(len).unwrap_or(0)]
    } else {
        let hi = u8::try_from((len >> 8) & 0xff).unwrap_or(0);
        let lo = u8::try_from(len & 0xff).unwrap_or(0);
        vec![0x82, hi, lo]
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend_from_slice(body);
    out
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, bytes)
}

fn der_utf8(s: &str) -> Vec<u8> {
    der_tlv(0x0c, s.as_bytes())
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![0x00];
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_int(n: u8) -> Vec<u8> {
    der_tlv(0x02, &[n])
}

fn der_name(cn: &str) -> Vec<u8> {
    let oid_cn = der_oid(&[0x55, 0x04, 0x03]);
    let atv = der_seq(&[oid_cn, der_utf8(cn)]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[rdn])
}

fn alg_ecdsa_sha256() -> Vec<u8> {
    der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])])
}

fn spki_p256(key: &P256Key) -> Vec<u8> {
    let alg = der_seq(&[
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let point = key.verifying_key().to_sec1_point(false);
    der_seq(&[alg, der_bit_string(point.as_bytes())])
}

fn validity() -> Vec<u8> {
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    der_seq(&[not_before, not_after])
}

fn ext_bc(is_ca: bool) -> Vec<u8> {
    let val = if is_ca {
        der_seq(&[der_tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    der_seq(&[
        der_oid(&[0x55, 0x1d, 0x13]),
        der_tlv(0x01, &[0xff]),
        der_tlv(0x04, &val),
    ])
}

fn ext_san_dns(dns: &str) -> Vec<u8> {
    let san = der_seq(&[der_tlv(0x82, dns.as_bytes())]);
    der_seq(&[der_oid(&[0x55, 0x1d, 0x11]), der_tlv(0x04, &san)])
}

fn sign_cert(
    serial: u8,
    issuer: &str,
    subject: &str,
    subject_key: &P256Key,
    issuer_key: &P256Key,
    exts: Vec<Vec<u8>>,
) -> CertificateDer<'static> {
    let version = der_tlv(0xa0, &der_int(2));
    let extensions = der_tlv(0xa3, &der_seq(&exts));
    let tbs = der_seq(&[
        version,
        der_int(serial),
        alg_ecdsa_sha256(),
        der_name(issuer),
        validity(),
        der_name(subject),
        spki_p256(subject_key),
        extensions,
    ]);
    let sig: DerSignature = issuer_key.sign(&tbs);
    CertificateDer::from(der_seq(&[
        tbs,
        alg_ecdsa_sha256(),
        der_bit_string(sig.as_bytes()),
    ]))
}

fn make_localhost_pki(
    seed: u8,
) -> Result<
    (
        CertificateDer<'static>,
        CertificateDer<'static>,
        PrivateKeyDer<'static>,
    ),
    String,
> {
    let ca_k = P256Key::from_slice(&[seed; 32]).map_err(|e| e.to_string())?;
    let srv_k = P256Key::from_slice(&[seed + 1; 32]).map_err(|e| e.to_string())?;
    let ca = sign_cert(
        1,
        "MCP Test CA",
        "MCP Test CA",
        &ca_k,
        &ca_k,
        vec![ext_bc(true)],
    );
    let srv = sign_cert(
        2,
        "MCP Test CA",
        "localhost",
        &srv_k,
        &ca_k,
        vec![ext_bc(false), ext_san_dns("localhost")],
    );
    let doc = srv_k.to_pkcs8_der().map_err(|e| e.to_string())?;
    let key = PrivateKeyDer::Pkcs8(doc.as_bytes().to_vec().into());
    Ok((ca, srv, key))
}

#[derive(Clone)]
struct MockState {
    groups: Vec<String>,
    users: BTreeMap<String, Vec<String>>,
    grant_write: bool,
    mutations: Vec<String>,
}

impl MockState {
    fn new(grant_write: bool) -> Self {
        let mut users = BTreeMap::new();
        users.insert("ada".to_owned(), vec!["staff".to_owned()]);
        users.insert("bob".to_owned(), vec![]);
        Self {
            groups: vec!["staff".to_owned()],
            users,
            grant_write,
            mutations: Vec::new(),
        }
    }
}

#[derive(Serialize)]
struct MockToken<'a> {
    access_token: &'a str,
    token_type: &'static str,
    scope: &'a str,
}

#[derive(Serialize)]
struct MockRoster {
    users: Vec<MockUser>,
}

#[derive(Serialize)]
struct MockUser {
    username: String,
    name: String,
    email: String,
    active: bool,
    groups: Vec<String>,
}

#[derive(Deserialize, Serialize)]
struct GroupName {
    name: String,
}

#[derive(Deserialize, Serialize)]
struct GroupRemoved {
    removed: String,
}

#[derive(Deserialize, Serialize)]
struct MembershipsReq {
    groups: Vec<String>,
}

#[derive(Serialize)]
struct MembershipsResp {
    username: String,
    groups: Vec<String>,
}

fn http_reply(status: u16, reason: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn handle_mock_conn(
    tcp: TcpStream,
    scfg: Arc<ident_tls::rustls::ServerConfig>,
    state: Arc<Mutex<MockState>>,
) -> Result<(), String> {
    let mut tls = accept_tls(tcp, scfg).map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 16_384];
    let mut filled = 0usize;
    loop {
        let slice = buf.get_mut(filled..).ok_or("buffer full")?;
        if slice.is_empty() {
            break;
        }
        match tls.read(slice) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if let Some(head_end) = buf
                    .get(..filled)
                    .and_then(|s| s.windows(4).position(|w| w == b"\r\n\r\n"))
                {
                    let head = core::str::from_utf8(buf.get(..head_end).unwrap_or(&[]))
                        .map_err(|e| e.to_string())?;
                    let cl = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if filled >= head_end + 4 + cl {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let raw = core::str::from_utf8(buf.get(..filled).unwrap_or(&[])).map_err(|e| e.to_string())?;
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let mut req_line = head.lines().next().unwrap_or("").split_whitespace();
    let method = req_line.next().unwrap_or("");
    let path = req_line.next().unwrap_or("");
    let auth = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("authorization")
                .then(|| v.trim())
        })
        .unwrap_or("");

    let mut st = state.lock().map_err(|_| "mutex poisoned".to_owned())?;
    let reply = match (method, path) {
        ("POST", "/token") => {
            let wants_write = body.contains("groups%3Awrite") || body.contains("groups:write");
            let tok = if wants_write && st.grant_write {
                "tok-rw"
            } else {
                "tok-ro"
            };
            let scope = if tok == "tok-rw" {
                "directory:read groups:write"
            } else {
                "directory:read"
            };
            let json = serde_json::to_string(&MockToken {
                access_token: tok,
                token_type: "Bearer",
                scope,
            })
            .map_err(|e| e.to_string())?;
            http_reply(200, "OK", &json)
        }
        ("GET", "/api/v1/directory/roster") => {
            if auth != "Bearer tok-ro" && auth != "Bearer tok-rw" {
                http_reply(401, "Unauthorized", r#"{"error":"invalid_token"}"#)
            } else {
                let users = st
                    .users
                    .iter()
                    .map(|(u, gs)| MockUser {
                        username: u.clone(),
                        name: u.clone(),
                        email: format!("{u}@example.org"),
                        active: true,
                        groups: gs.clone(),
                    })
                    .collect();
                let json =
                    serde_json::to_string(&MockRoster { users }).map_err(|e| e.to_string())?;
                http_reply(200, "OK", &json)
            }
        }
        ("POST", "/api/v1/directory/groups") => {
            if auth != "Bearer tok-rw" {
                http_reply(403, "Forbidden", r#"{"error":"insufficient_scope"}"#)
            } else {
                let g: GroupName = serde_json::from_str(body).map_err(|e| e.to_string())?;
                if !st.groups.contains(&g.name) {
                    st.groups.push(g.name.clone());
                }
                st.mutations.push(format!("create:{}", g.name));
                let json = serde_json::to_string(&g).map_err(|e| e.to_string())?;
                http_reply(201, "Created", &json)
            }
        }
        ("DELETE", p) if p.starts_with("/api/v1/directory/groups/") => {
            if auth != "Bearer tok-rw" {
                http_reply(403, "Forbidden", r#"{"error":"insufficient_scope"}"#)
            } else {
                let name = p.trim_start_matches("/api/v1/directory/groups/").to_owned();
                st.groups.retain(|g| g != &name);
                st.mutations.push(format!("remove:{name}"));
                let json = serde_json::to_string(&GroupRemoved { removed: name })
                    .map_err(|e| e.to_string())?;
                http_reply(200, "OK", &json)
            }
        }
        ("PUT", p) if p.starts_with("/api/v1/directory/memberships/") => {
            if auth != "Bearer tok-rw" {
                http_reply(403, "Forbidden", r#"{"error":"insufficient_scope"}"#)
            } else {
                let user = p
                    .trim_start_matches("/api/v1/directory/memberships/")
                    .to_owned();
                let req: MembershipsReq = serde_json::from_str(body).map_err(|e| e.to_string())?;
                st.users.insert(user.clone(), req.groups.clone());
                st.mutations.push(format!("set:{user}:{:?}", req.groups));
                let json = serde_json::to_string(&MembershipsResp {
                    username: user,
                    groups: req.groups,
                })
                .map_err(|e| e.to_string())?;
                http_reply(200, "OK", &json)
            }
        }
        _ => http_reply(404, "Not Found", r#"{"error":"not_found"}"#),
    };
    tls.write_all(&reply).map_err(|e| e.to_string())?;
    tls.flush().map_err(|e| e.to_string())?;
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "loopback mock TLS test server binds ephemeral local port"
)]
fn start_mock_server(
    state: Arc<Mutex<MockState>>,
    seed: u8,
) -> Result<(RootCertStore, std::net::SocketAddr, thread::JoinHandle<()>), String> {
    let (ca, srv, key) = make_localhost_pki(seed)?;
    let mut roots = RootCertStore::empty();
    roots.add(ca).map_err(|e| e.to_string())?;
    let scfg = server_config(vec![srv], key).map_err(|e| e.to_string())?;
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let handle = thread::spawn(move || {
        for incoming in listener.incoming().take(12) {
            let Ok(tcp) = incoming else {
                break;
            };
            let _ = handle_mock_conn(tcp, scfg.clone(), state.clone());
        }
    });
    Ok((roots, addr, handle))
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test creates isolated temp directory for apps.json"
)]
fn temp_dir(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("ident-mcp-test-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn valid_apps_json(groups: &str) -> String {
    format!(
        r#"{{
  "clients": [
    {{
      "client_id": "wiki",
      "redirect_uris": ["https://wiki.example.org/callback"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "id_token_signed_response_alg": "ES256",
      "groups": {groups}
    }}
  ],
  "machines": [],
  "resources": []
}}"#
    )
}

fn send_lines(server: &McpServer, lines: &[String]) -> Result<Vec<String>, String> {
    let mut input = String::new();
    for l in lines {
        input.push_str(l);
        input.push('\n');
    }
    let mut output = Vec::new();
    run_stdio(server, Cursor::new(input.as_bytes()), &mut output).map_err(|e| e.to_string())?;
    let text = String::from_utf8(output).map_err(|e| e.to_string())?;
    Ok(text.lines().map(str::to_owned).collect())
}

#[derive(Serialize)]
struct PlanCall {
    jsonrpc: &'static str,
    id: u32,
    method: &'static str,
    params: PlanParams,
}

#[derive(Serialize)]
struct PlanParams {
    name: &'static str,
    arguments: PlanArgs,
}

#[derive(Serialize)]
struct PlanArgs {
    apps_json: String,
    write: bool,
}

fn plan_req(id: u32, apps_json: String, write: bool) -> Result<String, String> {
    serde_json::to_string(&PlanCall {
        jsonrpc: "2.0",
        id,
        method: "tools/call",
        params: PlanParams {
            name: "ident_plan_app_change",
            arguments: PlanArgs { apps_json, write },
        },
    })
    .map_err(|e| e.to_string())
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test writes fixture files and verifies 0600 mode"
)]
#[test]
fn stdio_protocol_apps_validation_and_loopback_roster_and_apply() -> Check {
    let dir = temp_dir("e2e")?;
    let apps_path = dir.join("apps.json");
    let dir_cfg_path = dir.join("vlans.json");
    let initial_apps = valid_apps_json(r#"["staff"]"#);
    fs::write(&apps_path, &initial_apps).map_err(|e| e.to_string())?;
    fs::write(&dir_cfg_path, r#"{"group_vlans":{"staff":10,"ops":20}}"#)
        .map_err(|e| e.to_string())?;

    let state = Arc::new(Mutex::new(MockState::new(true)));
    let (roots, addr, _srv) = start_mock_server(state.clone(), 0x51)?;
    let cfg = Config {
        issuer: "https://localhost".to_owned(),
        client_id: "mcp-config".to_owned(),
        kid: "k1".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x11; 32]),
        apps_path: apps_path.clone(),
        directory_config_path: Some(dir_cfg_path),
        ca_roots: roots,
        allow_groups_write: true,
        connect_addr: Some(addr),
        server_name: Some("localhost".to_owned()),
    };
    let server = McpServer::new(cfg);

    let proposed_apps = valid_apps_json(r#"["staff","ops"]"#);
    let replies = send_lines(
        &server,
        &[
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#.to_owned(),
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ident_inspect_apps"}}"#.to_owned(),
            plan_req(4, valid_apps_json("[]"), false)?,
            plan_req(5, valid_apps_json("\"everybody\""), false)?,
            plan_req(6, proposed_apps.clone(), false)?,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"ident_list_roster"}}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"ident_plan_group_changes","arguments":{"create_groups":["ops"],"memberships":{"ada":["ops","staff"]}}}}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"ident_apply_group_changes","arguments":{"create_groups":["ops"],"confirm":false}}}"#.to_owned(),
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"ident_apply_group_changes","arguments":{"create_groups":["ops"],"memberships":{"ada":["ops","staff"]},"confirm":true}}}"#.to_owned(),
        ],
    )?;

    // Notification produced no reply, so 10 replies total.
    assert_eq!(replies.len(), 10);

    // tools/list includes all 5 tool names.
    let list_reply = replies.get(1).ok_or("missing tools/list")?;
    for tool in [
        "ident_list_roster",
        "ident_inspect_apps",
        "ident_plan_app_change",
        "ident_plan_group_changes",
        "ident_apply_group_changes",
    ] {
        assert!(list_reply.contains(tool), "missing {tool} in {list_reply}");
    }

    // inspect_apps succeeded with VLAN map.
    let inspect = replies.get(2).ok_or("missing inspect")?;
    assert!(inspect.contains(r#""valid":true"#), "{inspect}");
    assert!(inspect.contains(r#""ops":20"#), "{inspect}");

    // Empty groups and "everybody" refused.
    assert!(
        replies
            .get(3)
            .ok_or("missing empty")?
            .contains(r#""valid":false"#)
    );
    assert!(
        replies
            .get(4)
            .ok_or("missing everybody")?
            .contains(r#""valid":false"#)
    );

    // Dry-run plan did NOT mutate apps.json on disk.
    assert!(
        replies
            .get(5)
            .ok_or("missing plan")?
            .contains(r#""wrote":false"#)
    );
    assert_eq!(
        fs::read_to_string(&apps_path).map_err(|e| e.to_string())?,
        initial_apps
    );

    // Live roster returned ada & bob.
    let roster = replies.get(6).ok_or("missing roster")?;
    assert!(roster.contains(r#""username":"ada""#), "{roster}");

    // Plan did NOT mutate mock server.
    assert!(
        replies
            .get(7)
            .ok_or("missing gplan")?
            .contains(r#""applied":false"#)
    );

    // confirm: false refused.
    assert!(
        replies
            .get(8)
            .ok_or("missing unconfirmed")?
            .contains(r#""isError":true"#)
    );

    // confirm: true applied group create + membership change.
    assert!(
        replies
            .get(9)
            .ok_or("missing applied")?
            .contains(r#""applied":true"#)
    );
    let mutations = state
        .lock()
        .map_err(|_| "mutex poisoned".to_owned())?
        .mutations
        .clone();
    assert!(mutations.contains(&"create:ops".to_owned()));
    assert!(mutations.iter().any(|m| m.starts_with("set:ada:")));

    // Verify write: true atomically writes apps.json with 0600 mode on Unix.
    let write_replies = send_lines(&server, &[plan_req(11, proposed_apps.clone(), true)?])?;
    assert!(
        write_replies
            .first()
            .ok_or("missing write reply")?
            .contains(r#""wrote":true"#)
    );
    assert_eq!(
        fs::read_to_string(&apps_path).map_err(|e| e.to_string())?,
        proposed_apps
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&apps_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test writes fixture apps.json for readonly fail-closed test"
)]
#[test]
fn apply_fails_closed_on_readonly_token_and_when_disabled() -> Check {
    let dir = temp_dir("ro")?;
    let apps_path = dir.join("apps.json");
    fs::write(&apps_path, valid_apps_json(r#"["staff"]"#)).map_err(|e| e.to_string())?;

    // Server refuses groups:write (grants only tok-ro) -> must fail closed with error.
    let state = Arc::new(Mutex::new(MockState::new(false)));
    let (roots, addr, _srv) = start_mock_server(state.clone(), 0x61)?;
    let cfg = Config {
        issuer: "https://localhost".to_owned(),
        client_id: "mcp-config".to_owned(),
        kid: "k1".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x22; 32]),
        apps_path,
        directory_config_path: None,
        ca_roots: roots,
        allow_groups_write: true,
        connect_addr: Some(addr),
        server_name: Some("localhost".to_owned()),
    };
    let server = McpServer::new(cfg);
    let replies = send_lines(
        &server,
        &[r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ident_apply_group_changes","arguments":{"create_groups":["ops"],"confirm":true}}}"#.to_owned()],
    )?;
    assert!(
        replies
            .first()
            .ok_or("missing reply")?
            .contains(r#""isError":true"#)
    );
    assert!(
        state
            .lock()
            .map_err(|_| "mutex poisoned".to_owned())?
            .mutations
            .is_empty()
    );
    let _ = fs::remove_dir_all(&dir);
    Ok(())
}

#[expect(
    clippy::disallowed_methods,
    reason = "regression test verifies stdio framing, atomic writes, and identifier rules"
)]
#[test]
fn stdio_framing_atomic_write_and_name_validation() -> Check {
    use ident_mcp::apps::atomic_write_0600;
    use ident_mcp::client::{Roster, RosterUser, validate_group_name, validate_username};
    use ident_mcp::server::{MAX_RPC_LINE_BYTES, compute_group_plan};
    use std::io::BufReader;

    let dir = temp_dir("bounds")?;
    let apps_path = dir.join("apps.tmp");
    let cfg = Config {
        issuer: "https://localhost".to_owned(),
        client_id: "mcp-config".to_owned(),
        kid: "k1".to_owned(),
        signing_key: SigningKey::from_bytes(&[0x33; 32]),
        apps_path: apps_path.clone(),
        directory_config_path: None,
        ca_roots: RootCertStore::empty(),
        allow_groups_write: false,
        connect_addr: None,
        server_name: None,
    };
    let server = McpServer::new(cfg);

    // 1. Valid exact MAX_RPC_LINE_BYTES line + '\n' via 8,192-byte BufReader.
    let prefix = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    let mut exact = String::from(prefix);
    exact.push_str(&" ".repeat(MAX_RPC_LINE_BYTES - prefix.len()));
    exact.push('\n');
    assert_eq!(exact.len(), MAX_RPC_LINE_BYTES + 1);

    // 2. Oversized line whose prefix is valid JSON followed by whitespace + '\n'.
    let mut oversized = String::from(r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    oversized.push_str(&" ".repeat(MAX_RPC_LINE_BYTES + 100 - oversized.len()));
    oversized.push('\n');

    let mut input = exact;
    input.push_str(&oversized);
    let mut output = Vec::new();
    let reader = BufReader::with_capacity(8_192, Cursor::new(input.as_bytes()));
    run_stdio(&server, reader, &mut output).map_err(|e| e.to_string())?;
    let text = String::from_utf8(output).map_err(|e| e.to_string())?;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines.first().is_some_and(|l| l.contains(r#""result":{}"#)));
    assert!(
        lines
            .get(1)
            .is_some_and(|l| l.contains("-32600") && l.contains("request line too large"))
    );

    // 3. Atomic write works when target itself ends in .tmp and enforces 0600 mode.
    fs::write(&apps_path, b"old").map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&apps_path, fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
    }
    atomic_write_0600(&apps_path, b"new").map_err(|e| e.to_string())?;
    assert_eq!(
        fs::read_to_string(&apps_path).map_err(|e| e.to_string())?,
        "new"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&apps_path)
            .map_err(|e| e.to_string())?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 4. Group & username validation rejects dot segments and malformed names.
    for bad in [
        "",
        ".",
        "..",
        "BAD",
        "has space",
        "a_b",
        "a.b",
        &"a".repeat(33),
    ] {
        assert!(
            validate_group_name(bad).is_err(),
            "expected invalid group: {bad}"
        );
    }
    for bad in ["", ".", "..", "a..b", "a.", "BAD", "1user", &"a".repeat(33)] {
        assert!(
            validate_username(bad).is_err(),
            "expected invalid user: {bad}"
        );
    }
    assert!(validate_group_name("ops-team-1").is_ok());
    assert!(validate_username("alice.smith_1").is_ok());

    let roster = Roster {
        users: vec![RosterUser {
            username: "ada".to_owned(),
            name: "Ada".to_owned(),
            email: "ada@example.org".to_owned(),
            active: true,
            groups: vec!["staff".to_owned()],
        }],
    };
    assert!(compute_group_plan(&roster, &["..".to_owned()], &[], &BTreeMap::new()).is_err());
    assert!(compute_group_plan(&roster, &[], &["BAD".to_owned()], &BTreeMap::new()).is_err());

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
