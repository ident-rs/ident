use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use getrandom::rand_core::UnwrapErr;
use http::header::SET_COOKIE;
use http::{Response, StatusCode};
use ident_accounts::ServiceName;
use ident_base::{Entropy, RandCore, UnixTime, b64url_decode, b64url_encode};
use ident_host::{
    API_PREFIX, Address, Bundle, LOGIN_PASSKEY_PATH, OwnOrigin, PASSKEY_START_PATH, RESUME_PATH,
    Route,
};
use ident_jose::{
    AnyVerifyKey, Audience, Issuer, JwkEntry, JwkSet, Jwt, Kid, Leeway, Policy, SigningAlg,
    TokenKind, Typ,
};
use ident_oidc_provider::{
    Admission, Client, ClientId, ConsentPolicy, Group, IssuerUrl, Pkce, RedirectUri, Refresh,
    Registration, TokenAlg,
};
use ident_standalone::{Config, Standalone, now, serve_until};
use ident_webauthn_rp::RpId;
use serde::Deserialize;
use sha2::{Digest, Sha256};

const ISSUER: &str = "https://id.example";
const RP: &str = "id.example";
const CLIENT: &str = "app-one";
const STAFF: &str = "staff";
const CALLBACK: &str = "https://app.example/cb";
const CALLBACK_QUERY: &str = "https%3A%2F%2Fapp.example%2Fcb";
const TIMEOUT: Duration = Duration::from_secs(30);
const FORM: &str = "application/x-www-form-urlencoded";

#[expect(
    clippy::disallowed_types,
    reason = "integration test uses OS randomness for authenticator and PKCE"
)]
fn entropy() -> RandCore<UnwrapErr<getrandom::SysRng>> {
    RandCore::new(UnwrapErr(getrandom::SysRng))
}

struct TempDir(PathBuf);

impl TempDir {
    #[expect(
        clippy::disallowed_methods,
        reason = "integration test creates an isolated temp directory"
    )]
    fn new() -> Result<Self, io::Error> {
        let mut id = [0u8; 16];
        entropy().fill(&mut id);
        let path = std::env::temp_dir().join(format!("ident-standalone-it-{}", b64url_encode(&id)));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    #[expect(
        clippy::disallowed_methods,
        reason = "integration test cleans up its temp directory"
    )]
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Authenticator {
    device: ident_testkit::Authenticator,
    user: String,
}

impl Authenticator {
    fn new(rp: &str, origin: &str, e: &mut impl Entropy) -> Self {
        let (mut id, mut scalar) = ([0; 32], [0; 32]);
        e.fill(&mut id);
        e.fill(&mut scalar);
        let mut device = ident_testkit::Authenticator::new(rp, origin, &id, &scalar);
        device.aaguid = [0; 16];
        Self {
            device,
            user: String::new(),
        }
    }

    fn create(&mut self, challenge: &str, user: &str) -> Result<String, ident_base::Error> {
        let made = self.device.create(&b64url_decode(challenge)?, true);
        user.clone_into(&mut self.user);
        let id = b64url_encode(self.device.id());
        Ok(format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","attestationObject":"{}","transports":["internal"]}},"clientExtensionResults":{{}}}}"#,
            b64url_encode(&made.client_data),
            b64url_encode(&made.attestation_object),
        ))
    }

    fn get(&mut self, challenge: &str) -> Result<String, ident_base::Error> {
        let said = self.device.get(&b64url_decode(challenge)?, true);
        let id = b64url_encode(self.device.id());
        Ok(format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}","userHandle":"{}"}},"clientExtensionResults":{{}}}}"#,
            b64url_encode(&said.client_data),
            b64url_encode(&said.authenticator_data),
            b64url_encode(&said.signature),
            self.user,
        ))
    }
}

fn parse_response(answer: &[u8]) -> Option<Response<Vec<u8>>> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, body) = answer.split_at_checked(end)?;
    let mut lines = std::str::from_utf8(head).ok()?.split("\r\n");
    let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    let mut response = Response::builder().status(status);
    for line in lines {
        let (name, value) = line.split_once(": ")?;
        response = response.header(name, value);
    }
    response.body(body.get(4..)?.to_vec()).ok()
}

fn basic(id: &str, secret: &str) -> String {
    let mut text = b64url_encode(format!("{id}:{secret}").as_bytes())
        .replace('-', "+")
        .replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    format!("Basic {text}")
}

fn send_oversized_head(at: SocketAddr, request: &str) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    let mut stream = connect_loopback(at)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    let _ = stream.write_all(request.as_bytes());
    let mut answer = Vec::new();
    match stream.read_to_end(&mut answer) {
        Ok(_) => {}
        Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset) && !answer.is_empty() => {}
        Err(e) => return Err(e.into()),
    }
    parse_response(&answer).ok_or_else(|| "no HTTP response".into())
}

#[expect(
    clippy::disallowed_methods,
    reason = "integration test opens loopback TCP client connections"
)]
fn connect_loopback(at: SocketAddr) -> Result<TcpStream, io::Error> {
    TcpStream::connect(at)
}

fn send_raw(at: SocketAddr, request: &str) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    let mut stream = connect_loopback(at)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    parse_response(&answer).ok_or_else(|| "no HTTP response".into())
}

fn send(
    at: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    let body = body.unwrap_or_default();
    let mut request = format!("{method} {target} HTTP/1.1\r\n");
    write!(request, "host: {at}\r\nconnection: close\r\n")?;
    for (name, value) in headers {
        write!(request, "{name}: {value}\r\n")?;
    }
    write!(request, "content-length: {}\r\n\r\n{body}", body.len())?;
    send_raw(at, &request)
}

fn expect_status(
    target: &str,
    want: StatusCode,
    response: Response<Vec<u8>>,
) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    if response.status() == want {
        return Ok(response);
    }
    let body = String::from_utf8_lossy(response.body());
    Err(format!(
        "{target} answered {} (want {want}): {body}",
        response.status()
    )
    .into())
}

struct Browser {
    at: SocketAddr,
    origin: String,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    fn new(at: SocketAddr, origin: &str) -> Self {
        Self {
            at,
            origin: origin.to_owned(),
            cookies: BTreeMap::new(),
        }
    }

    fn cookie(&self) -> String {
        self.cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn keep(&mut self, response: &Response<Vec<u8>>) {
        for line in response.headers().get_all(SET_COOKIE) {
            let line = line.to_str().unwrap_or_default();
            let mut parts = line.split("; ");
            let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
                continue;
            };
            if parts.any(|attr| attr == "Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    fn redirected(&mut self, target: &str) -> Result<String, Box<dyn Error>> {
        let response = send(self.at, "GET", target, &[("cookie", &self.cookie())], None)?;
        self.keep(&response);
        let response = expect_status(target, StatusCode::FOUND, response)?;
        Ok(response
            .headers()
            .get(http::header::LOCATION)
            .ok_or("missing location header")?
            .to_str()?
            .to_owned())
    }

    fn post_status(
        &mut self,
        target: &str,
        body: &str,
    ) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
        let headers = [
            ("origin", self.origin.as_str()),
            ("content-type", "application/json"),
            ("cookie", &self.cookie()),
        ];
        let response = send(self.at, "POST", target, &headers, Some(body))?;
        self.keep(&response);
        Ok(response)
    }

    fn post(&mut self, target: &str, body: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let response = self.post_status(target, body)?;
        Ok(expect_status(target, StatusCode::OK, response)?.into_body())
    }

    fn change(
        &mut self,
        method: &str,
        target: &str,
        body: &str,
        status: StatusCode,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let headers = [
            ("origin", self.origin.as_str()),
            ("content-type", "application/json"),
            ("cookie", &self.cookie()),
        ];
        let response = send(self.at, method, target, &headers, Some(body))?;
        self.keep(&response);
        Ok(expect_status(target, status, response)?.into_body())
    }
}

#[derive(Deserialize)]
struct Creation {
    challenge: String,
    user: User,
}

#[derive(Deserialize)]
struct User {
    id: String,
}

#[derive(Deserialize)]
struct Codes {
    codes: Vec<String>,
}

#[derive(Deserialize)]
struct Asked {
    challenge: String,
}

#[derive(Deserialize)]
struct Listed {
    version: String,
}

#[derive(Deserialize)]
struct Resumed {
    location: String,
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
}

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    nonce: Option<String>,
}

fn verify_id_token(
    token: &str,
    jwks: &JwkSet,
    nonce: &str,
    at: UnixTime,
) -> Result<(String, Kid), Box<dyn Error>> {
    let jwt = Jwt::parse(token)?;
    let kid = jwt.kid().ok_or("missing kid")?.clone();
    let key = match jwks.find(&kid) {
        Some(JwkEntry::Public(key)) => AnyVerifyKey::from_jwk_for(key, SigningAlg::Es256)?,
        _ => return Err("unknown signing key".into()),
    };
    let policy = Policy::<IdToken>::new(
        Issuer::new(ISSUER)?,
        Audience::new(CLIENT)?,
        Leeway::new(0)?,
    )?;
    let claims = jwt.verify_any(&key)?.claims(&policy, at)?;
    if claims.nonce.as_deref() != Some(nonce) {
        return Err("nonce mismatch".into());
    }
    Ok((claims.sub, kid))
}

fn parameter<'a>(url: &'a str, name: &str) -> Option<&'a str> {
    let (_, pairs) = url.split_once(['?', '#'])?;
    pairs
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
}

fn returned_code<'a>(url: &'a str, state: &str) -> Option<&'a str> {
    let (to, _) = url.split_once('?')?;
    if to != CALLBACK || parameter(url, "state")? != state {
        return None;
    }
    parameter(url, "code")
}

fn path_of(url: &str) -> Result<&str, String> {
    url.strip_prefix(ISSUER)
        .ok_or_else(|| format!("{url} is not at {ISSUER}"))
}

fn make_config(data_dir: &Path) -> Result<Config, Box<dyn Error>> {
    let own = OwnOrigin::parse(ISSUER).map_err(|e| format!("{e:?}"))?;
    let address = Address::new(IssuerUrl::parse(ISSUER)?, own, RpId::parse(RP)?)
        .map_err(|e| format!("address error: {e:?}"))?;
    let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("pages: {e:?}"))?;
    Ok(Config {
        data_dir: data_dir.to_path_buf(),
        address,
        service_name: ServiceName::parse("Ident standalone test")?,
        pages,
        backdate_initial_keys: true,
    })
}

struct RunningServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<io::Result<()>>>,
}

impl RunningServer {
    #[expect(
        clippy::disallowed_methods,
        reason = "integration test binds loopback listener"
    )]
    fn start(host: Standalone) -> Result<Self, io::Error> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            let host = Mutex::new(host);
            let sink = Mutex::new(io::sink());
            serve_until(&listener, &host, &sink, &stop_bg)
        });
        Ok(Self {
            addr,
            stop,
            thread: Some(thread),
        })
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "integration test opens wakeup connection for clean shutdown"
    )]
    fn shutdown(&mut self) -> Result<(), Box<dyn Error>> {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.thread.take() {
            handle.join().map_err(|_| "server thread panicked")??;
        }
        Ok(())
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn oidc_flow(
    addr: SocketAddr,
    browser: &mut Browser,
    device: &mut Authenticator,
    secret: &str,
    rng: &mut impl Entropy,
) -> Result<(String, Kid), Box<dyn Error>> {
    let disc_res = expect_status(
        "/.well-known/openid-configuration",
        StatusCode::OK,
        send(addr, "GET", "/.well-known/openid-configuration", &[], None)?,
    )?;
    let discovery: Discovery = serde_json::from_slice(disc_res.body())?;
    assert_eq!(discovery.issuer, ISSUER);

    let mut fresh = || {
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        b64url_encode(&bytes)
    };
    let (state, nonce, verifier) = (fresh(), fresh(), fresh());
    let challenge = b64url_encode(&Sha256::digest(verifier.as_bytes()));

    let login = browser.redirected(&format!(
        "{}?response_type=code&client_id={CLIENT}&redirect_uri={CALLBACK_QUERY}&scope=openid&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
        path_of(&discovery.authorization_endpoint)?
    ))?;
    let ticket = parameter(&login, "ticket").ok_or("no ticket on login redirect")?;

    let asked: Asked = serde_json::from_slice(&browser.post(PASSKEY_START_PATH, "{}")?)?;
    browser.post(LOGIN_PASSKEY_PATH, &device.get(&asked.challenge)?)?;

    let resumed: Resumed = serde_json::from_slice(
        &browser.post(RESUME_PATH, &format!(r#"{{"ticket":"{ticket}"}}"#))?,
    )?;
    let code = returned_code(&resumed.location, &state).ok_or("callback missing code or state")?;

    let authz = basic(CLIENT, secret);
    let form = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={CALLBACK_QUERY}&code_verifier={verifier}"
    );
    let token_res = expect_status(
        &discovery.token_endpoint,
        StatusCode::OK,
        send(
            addr,
            "POST",
            path_of(&discovery.token_endpoint)?,
            &[("authorization", &authz), ("content-type", FORM)],
            Some(&form),
        )?,
    )?;
    let tokens: Tokens = serde_json::from_slice(token_res.body())?;

    let jwks_res = expect_status(
        &discovery.jwks_uri,
        StatusCode::OK,
        send(addr, "GET", path_of(&discovery.jwks_uri)?, &[], None)?,
    )?;
    let jwks = JwkSet::decode_public(jwks_res.body())?;

    verify_id_token(&tokens.id_token, &jwks, &nonce, now())
}

#[test]
fn setup_passkey_oidc_and_restart_preserve_state() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let mut rng = entropy();

    // First start: creates keys.json and durable stores.
    let (host, setup_token) = Standalone::open(make_config(dir.path())?, now())?;
    let setup_token = setup_token.ok_or("fresh state dir must yield a setup token")?;
    let registration = Registration::new(
        ClientId::parse(CLIENT)?,
        vec![RedirectUri::parse(CALLBACK)?],
        Refresh::Denied,
        TokenAlg::Es256,
        Admission::groups(vec![Group::parse(STAFF)?])?,
    )?;
    let (client, client_secret) = Client::confidential(
        registration,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut rng,
    );
    let secret = client_secret.to_text();
    host.register(client)?;

    let mut server1 = RunningServer::start(host)?;
    let mut browser = Browser::new(server1.addr, ISSUER);
    let mut device = Authenticator::new(RP, ISSUER, &mut rng);

    // 1. Found deployment via /setup.
    let setup_body = format!(
        r#"{{"token":"{}","username":"ada","email":"ada@{RP}","name":"ada"}}"#,
        setup_token.display()
    );
    browser.post(&format!("{API_PREFIX}{}", Route::Setup.path()), &setup_body)?;

    // 2. Enroll passkey.
    let options: Creation = serde_json::from_slice(&browser.post(
        &format!("{API_PREFIX}{}", Route::EnrolPasskeyStart.path()),
        "{}",
    )?)?;
    let response = device.create(&options.challenge, &options.user.id)?;
    let codes: Codes = serde_json::from_slice(&browser.post(
        &format!("{API_PREFIX}{}", Route::EnrolPasskeyFinish.path()),
        &format!(r#"{{"label":"Laptop","response":{response}}}"#),
    )?)?;
    assert!(!codes.codes.is_empty());

    // 3. Sign in with passkey, create `staff` group, join it.
    let asked: Asked = serde_json::from_slice(&browser.post(PASSKEY_START_PATH, "{}")?)?;
    browser.post(LOGIN_PASSKEY_PATH, &device.get(&asked.challenge)?)?;
    let groups_path = format!("{API_PREFIX}{}", Route::Groups.path());
    let Listed { version } =
        serde_json::from_slice(&browser.change("GET", &groups_path, "", StatusCode::OK)?)?;
    browser.change(
        Route::GroupMake.method(),
        &format!("{API_PREFIX}{}", Route::GroupMake.path()),
        &format!(r#"{{"version":"{version}","name":"{STAFF}"}}"#),
        StatusCode::NO_CONTENT,
    )?;
    browser.change(
        Route::SetGroups.method(),
        &format!(
            "{API_PREFIX}{}",
            Route::SetGroups.path().replace("{id}", &options.user.id)
        ),
        &format!(r#"{{"from":[],"groups":["{STAFF}"]}}"#),
        StatusCode::NO_CONTENT,
    )?;

    // 4. Full OIDC discovery + auth code + PKCE + token exchange before restart (fresh browser).
    let mut oidc_browser = Browser::new(server1.addr, ISSUER);
    let (sub_before, kid_before) = oidc_flow(
        server1.addr,
        &mut oidc_browser,
        &mut device,
        &secret,
        &mut rng,
    )?;

    // 5. Reject oversized request head on the live socket.
    let oversized = format!("GET / HTTP/1.1\r\nx-big: {}\r\n\r\n", "a".repeat(20_000));
    let too_big = send_oversized_head(server1.addr, &oversized)?;
    assert_eq!(
        too_big.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );

    // 6. Stop server #1 cleanly and drop it so only disk state remains.
    server1.shutdown()?;
    drop(server1);

    // 7. Reopen from the exact same data directory WITHOUT registering the client again.
    let (host2, second_setup) = Standalone::open(make_config(dir.path())?, now())?;
    assert!(
        second_setup.is_none(),
        "restart must not emit a new setup token"
    );
    let mut server2 = RunningServer::start(host2)?;

    // Fresh browser (no carried-over cookies).
    let mut browser2 = Browser::new(server2.addr, ISSUER);

    // /setup must be refused after restart.
    let repeat_setup =
        browser2.post_status(&format!("{API_PREFIX}{}", Route::Setup.path()), &setup_body)?;
    assert_ne!(repeat_setup.status(), StatusCode::OK);

    // Admin account, passkey, group membership, registered client, and signing key all survived.
    let (sub_after, kid_after) =
        oidc_flow(server2.addr, &mut browser2, &mut device, &secret, &mut rng)?;
    assert_eq!(sub_after, sub_before);
    assert_eq!(kid_after, kid_before);

    server2.shutdown()?;
    Ok(())
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration test removes keys.json to verify fail-closed startup"
)]
fn refuses_to_regenerate_keys_when_store_exists() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (host, setup) = Standalone::open(make_config(dir.path())?, now())?;
    assert!(setup.is_some());
    let mut rng = entropy();
    let registration = Registration::new(
        ClientId::parse(CLIENT)?,
        vec![RedirectUri::parse(CALLBACK)?],
        Refresh::Denied,
        TokenAlg::Es256,
        Admission::groups(vec![Group::parse(STAFF)?])?,
    )?;
    let (client, _) = Client::confidential(
        registration,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut rng,
    );
    host.register(client)?;
    drop(host);

    fs::remove_file(dir.path().join("keys.json"))?;
    match Standalone::open(make_config(dir.path())?, now()) {
        Err(_) => Ok(()),
        Ok(_) => Err("must refuse to regenerate keys when provider store already exists".into()),
    }
}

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

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0);
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn make_localhost_pki() -> Result<
    (
        ident_tls::rustls_pki_types::CertificateDer<'static>,
        ident_tls::rustls_pki_types::CertificateDer<'static>,
        ident_tls::rustls_pki_types::PrivateKeyDer<'static>,
    ),
    Box<dyn Error>,
> {
    use p256::ecdsa::signature::Signer as _;
    use p256::pkcs8::EncodePrivateKey as _;

    let ca_key = p256::ecdsa::SigningKey::from_slice(&[0x50; 32])?;
    let srv_key = p256::ecdsa::SigningKey::from_slice(&[0x51; 32])?;
    let alg = der_seq(&[tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])]);
    let spki = |k: &p256::ecdsa::SigningKey| {
        der_seq(&[
            der_seq(&[
                tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            ]),
            der_bit_string(&k.verifying_key().to_sec1_bytes()),
        ])
    };
    let cn = |name: &[u8]| {
        der_seq(&[der_set(&[der_seq(&[
            tlv(0x06, &[0x55, 0x04, 0x03]),
            tlv(0x0c, name),
        ])])])
    };
    let bc = |is_ca: bool| {
        let v = if is_ca {
            der_seq(&[tlv(0x01, &[0xff])])
        } else {
            der_seq(&[])
        };
        der_seq(&[
            tlv(0x06, &[0x55, 0x1d, 0x13]),
            tlv(0x01, &[0xff]),
            tlv(0x04, &v),
        ])
    };
    let validity = der_seq(&[tlv(0x17, b"200101000000Z"), tlv(0x17, b"350101000000Z")]);

    let ca_tbs = der_seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[1]),
        alg.clone(),
        cn(b"Test CA"),
        validity.clone(),
        cn(b"Test CA"),
        spki(&ca_key),
        tlv(0xa3, &der_seq(&[bc(true)])),
    ]);
    let ca_sig: p256::ecdsa::DerSignature = ca_key.sign(&ca_tbs);
    let ca_cert = ident_tls::rustls_pki_types::CertificateDer::from(der_seq(&[
        ca_tbs,
        alg.clone(),
        der_bit_string(ca_sig.as_bytes()),
    ]));

    let san = der_seq(&[
        tlv(0x06, &[0x55, 0x1d, 0x11]),
        tlv(0x04, &der_seq(&[tlv(0x82, b"localhost")])),
    ]);
    let srv_tbs = der_seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[2]),
        alg.clone(),
        cn(b"Test CA"),
        validity,
        cn(b"localhost"),
        spki(&srv_key),
        tlv(0xa3, &der_seq(&[bc(false), san])),
    ]);
    let srv_sig: p256::ecdsa::DerSignature = ca_key.sign(&srv_tbs);
    let srv_cert = ident_tls::rustls_pki_types::CertificateDer::from(der_seq(&[
        srv_tbs,
        alg,
        der_bit_string(srv_sig.as_bytes()),
    ]));
    let pkcs8 = srv_key.to_pkcs8_der()?;
    let priv_key =
        ident_tls::rustls_pki_types::PrivateKeyDer::Pkcs8(pkcs8.as_bytes().to_vec().into());
    Ok((ca_cert, srv_cert, priv_key))
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration test binds loopback TLS listener"
)]
fn serves_discovery_over_native_https() -> Result<(), Box<dyn Error>> {
    let dir = TempDir::new()?;
    let (host, _) = Standalone::open(make_config(dir.path())?, now())?;
    let (ca, cert, key) = make_localhost_pki()?;
    let mut roots = ident_tls::rustls::RootCertStore::empty();
    roots.add(ca)?;
    let tls_server = ident_tls::server_config(vec![cert], key)?;
    let tls_client = ident_tls::client_config(roots)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let host = Mutex::new(host);
        let sink = Mutex::new(io::sink());
        ident_standalone::serve_tls_until(&listener, tls_server, &host, &sink, &stop_bg)
    });

    let tcp = connect_loopback(addr)?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    let server_name = ident_tls::rustls_pki_types::ServerName::try_from("localhost")?.to_owned();
    let mut tls = ident_tls::connect_tls(tcp, tls_client, server_name)?;
    let req = format!(
        "GET /.well-known/openid-configuration HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())?;
    tls.flush()?;
    let mut answer = Vec::new();
    match tls.read_to_end(&mut answer) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !answer.is_empty() => {}
        Err(e) => return Err(e.into()),
    }
    let resp = parse_response(&answer).ok_or("no HTTPS response")?;
    assert_eq!(resp.status(), StatusCode::OK);
    let disc: Discovery = serde_json::from_slice(resp.body())?;
    assert_eq!(disc.issuer, ISSUER);

    stop.store(true, Ordering::Release);
    let _ = connect_loopback(addr);
    handle.join().map_err(|_| "server thread panicked")??;
    Ok(())
}

struct ReadyAnswers;

impl ident_standalone::Answers for ReadyAnswers {
    fn handle(&mut self, _request: &http::Request<Vec<u8>>, _now: UnixTime) -> Response<Vec<u8>> {
        Response::new(b"ready".to_vec())
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "integration test binds loopback TLS listener"
)]
fn https_sends_close_notify_before_eof() -> Result<(), Box<dyn Error>> {
    let (ca, cert, key) = make_localhost_pki()?;
    let mut roots = ident_tls::rustls::RootCertStore::empty();
    roots.add(ca)?;
    let tls_server = ident_tls::server_config(vec![cert], key)?;
    let tls_client = ident_tls::client_config(roots)?;

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        let host = Mutex::new(ReadyAnswers);
        let sink = Mutex::new(io::sink());
        ident_standalone::serve_tls_until(&listener, tls_server, &host, &sink, &stop_bg)
    });

    let tcp = connect_loopback(addr)?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    let server_name = ident_tls::rustls_pki_types::ServerName::try_from("localhost")?.to_owned();
    let mut tls = ident_tls::connect_tls(tcp, tls_client, server_name)?;
    let req = format!("GET /ready HTTP/1.1\r\nhost: {addr}\r\nconnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())?;
    tls.flush()?;

    let mut answer = Vec::new();
    let read_result = tls.read_to_end(&mut answer);
    stop.store(true, Ordering::Release);
    let _ = connect_loopback(addr);
    handle.join().map_err(|_| "server thread panicked")??;

    read_result?;
    let text = String::from_utf8(answer)?;
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n"),
        "unexpected response head: {text}"
    );
    assert!(
        text.ends_with("\r\n\r\nready"),
        "unexpected response body: {text}"
    );
    Ok(())
}
