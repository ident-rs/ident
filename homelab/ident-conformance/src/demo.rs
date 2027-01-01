use std::error::Error;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;
use std::thread;

use http::StatusCode;
use ident_accounts::SetupToken;
use ident_base::{Entropy, b64url_encode};
use ident_host::{
    API_PREFIX, Address, LOGIN_PASSKEY_PATH, OwnOrigin, PASSKEY_START_PATH, Page, RESUME_PATH,
    Route,
};
use ident_jose::{JwkSet, SigningAlg};
use ident_oidc_provider::{
    Admission, Client, ClientId, ConsentPolicy, EMERGENCY_LEAD_SECS, Group, IssuerUrl, Pkce,
    RedirectUri, Refresh, Registration, TokenAlg,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::client::{App, Browser, basic};
use crate::device::Authenticator;
use crate::entropy::source;
use crate::judge::{Expected, parameter, returned, subject};
use crate::server::{now, serve};
use crate::shell::{Deployed, address, bundle};

const USAGE: &str = "usage: demo [--serve PAGES]";
const ISSUER: &str = "https://id.example";
const RP: &str = "id.example";
const CLIENT: &str = "demo-app";
const STAFF: &str = "staff";
const CALLBACK: &str = "https://app.example/cb";
const UNLISTED: &str = "00000000000000000000000000000000000:0";
const CALLBACK_QUERY: &str = "https%3A%2F%2Fapp.example%2Fcb";

#[derive(Deserialize)]
struct Codes {
    codes: Vec<String>,
}

pub(crate) struct Enrolled {
    pub(crate) account: String,
    codes: usize,
}

#[derive(Deserialize)]
struct Listed {
    version: String,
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
struct Asked {
    challenge: String,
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

#[expect(
    clippy::disallowed_methods,
    reason = "the demo is a shell: it is where sockets are opened"
)]
fn deploy(built: Option<&Path>) -> Result<(SocketAddr, SetupToken, String), Box<dyn Error>> {
    let pages = bundle(built)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let at = listener.local_addr()?;
    let address = match built {
        None => address(ISSUER, RP)?,
        Some(_) => {
            let own = OwnOrigin::parse(&local(at)).map_err(|e| format!("{e:?}"))?;
            Address::on_this_machine(IssuerUrl::parse(ISSUER)?, own)
                .map_err(|e| format!("the demo is not on this machine: {e:?}"))?
        }
    };
    let made = now().saturating_sub(EMERGENCY_LEAD_SECS);
    let (client, secret) = Client::confidential(
        registration()?,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut source(),
    );
    let secret = secret.to_text();
    let (deployed, setup) = Deployed::new(address, made, pages, UNLISTED)?;
    deployed.register(client)?;
    thread::spawn(move || serve(&listener, &Mutex::new(deployed), &Mutex::new(io::sink())));
    Ok((at, setup, secret))
}

fn registration() -> Result<Registration, Box<dyn Error>> {
    Ok(Registration::new(
        ClientId::parse(CLIENT)?,
        vec![RedirectUri::parse(CALLBACK)?],
        Refresh::Denied,
        TokenAlg::Es256,
        Admission::groups(vec![Group::parse(STAFF)?])?,
    )?)
}

/// `localhost` is the one name without TLS that may have passkeys.
fn local(at: SocketAddr) -> String {
    format!("http://localhost:{}", at.port())
}

fn path(url: &str) -> Result<&str, String> {
    url.strip_prefix(ISSUER)
        .ok_or_else(|| format!("{url} is not at the issuer"))
}

pub(crate) fn founder(setup: &str, username: &str, domain: &str) -> String {
    format!(
        r#"{{"token":"{setup}","username":"{username}","email":"{username}@{domain}","name":"{username}"}}"#
    )
}

pub(crate) fn enrol(
    browser: &mut Browser,
    device: &mut Authenticator,
) -> Result<Enrolled, Box<dyn Error>> {
    let start = format!("{API_PREFIX}{}", Route::EnrolPasskeyStart.path());
    let options: Creation = serde_json::from_slice(&browser.post(&start, "{}")?)?;
    let response = device.create(&options.challenge, &options.user.id)?;
    let finish = format!("{API_PREFIX}{}", Route::EnrolPasskeyFinish.path());
    let body = format!(r#"{{"label":"Demo passkey","response":{response}}}"#);
    let codes: Codes = serde_json::from_slice(&browser.post(&finish, &body)?)?;
    Ok(Enrolled {
        account: options.user.id,
        codes: codes.codes.len(),
    })
}

/// Who administers makes the group that the applications let in, and joins it.
pub(crate) fn join(
    browser: &mut Browser,
    device: &mut Authenticator,
    account: &str,
) -> Result<(), Box<dyn Error>> {
    let asked: Asked = serde_json::from_slice(&browser.post(PASSKEY_START_PATH, "{}")?)?;
    browser.post(LOGIN_PASSKEY_PATH, &device.get(&asked.challenge)?)?;
    let groups = format!("{API_PREFIX}{}", Route::Groups.path());
    let listed = browser.change("GET", &groups, "", StatusCode::OK)?;
    let Listed { version } = serde_json::from_slice(&listed)?;
    let changes = [
        (
            Route::GroupMake,
            format!(r#"{{"version":"{version}","name":"{STAFF}"}}"#),
        ),
        (
            Route::SetGroups,
            format!(r#"{{"from":[],"groups":["{STAFF}"]}}"#),
        ),
    ];
    for (route, body) in changes {
        let path = route.path().replace("{id}", account);
        let target = format!("{API_PREFIX}{path}");
        browser.change(route.method(), &target, &body, StatusCode::NO_CONTENT)?;
    }
    Ok(())
}

fn tell(out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let mut e = source();
    let (at, setup, secret) = deploy(None)?;
    writeln!(
        out,
        "1. A new deployment, {ISSUER}, answers on {at}, without TLS.\n   Its signing keys are dated back {} minutes, as a new key signs only after that time.",
        EMERGENCY_LEAD_SECS / 60
    )?;

    let mut browser = Browser::new(at, ISSUER);
    let mut device = Authenticator::new(RP, ISSUER, &mut e);
    browser.post(
        &format!("{API_PREFIX}{}", Route::Setup.path()),
        &founder(&setup.display().to_string(), "ada", RP),
    )?;
    writeln!(
        out,
        "2. The setup token is used once: ada is the first administrator."
    )?;

    let Enrolled { account, codes } = enrol(&mut browser, &mut device)?;
    writeln!(
        out,
        "3. ada's device makes a passkey, and ada is given {codes} recovery codes."
    )?;

    let app = App { at };
    let discovery: Discovery =
        serde_json::from_slice(&app.get("/.well-known/openid-configuration")?)?;
    if discovery.issuer != ISSUER {
        return Err(format!("{} is another issuer", discovery.issuer).into());
    }
    let mut fresh = || {
        let mut bytes = [0; 32];
        e.fill(&mut bytes);
        b64url_encode(&bytes)
    };
    let (state, nonce, verifier) = (fresh(), fresh(), fresh());
    let challenge = b64url_encode(&Sha256::digest(verifier.as_bytes()));
    let login = browser.redirected(&format!(
        "{}?response_type=code&client_id={CLIENT}&redirect_uri={CALLBACK_QUERY}&scope=openid&state={state}&nonce={nonce}&code_challenge={challenge}&code_challenge_method=S256",
        path(&discovery.authorization_endpoint)?
    ))?;
    let ticket = parameter(&login, "ticket").ok_or("the browser was not sent to the login page")?;
    writeln!(
        out,
        "4. The app {CLIENT} sends the browser to sign in, and the login page opens."
    )?;

    join(&mut browser, &mut device, &account)?;
    writeln!(
        out,
        "5. ada signs in with the passkey, makes the group {STAFF}, which {CLIENT} lets in, and joins it."
    )?;

    let resumed = browser.post(RESUME_PATH, &format!(r#"{{"ticket":"{ticket}"}}"#))?;
    let resumed: Resumed = serde_json::from_slice(&resumed)?;
    let back = resumed.location;
    let code = returned(&back, CALLBACK, &state)
        .ok_or("the browser did not return to the app with its state and a code")?;
    writeln!(out, "6. The browser returns to {CALLBACK} with a code.")?;

    let tokens = app.post_form(
        path(&discovery.token_endpoint)?,
        &basic(CLIENT, &secret),
        &format!(
            "grant_type=authorization_code&code={code}&redirect_uri={CALLBACK_QUERY}&code_verifier={verifier}"
        ),
    )?;
    let token = serde_json::from_slice::<Tokens>(&tokens)?.id_token;
    writeln!(out, "7. The app exchanges the code for an ID token.")?;

    let jwks = JwkSet::decode_public(&app.get(path(&discovery.jwks_uri)?)?)?;
    let want = Expected {
        issuer: ISSUER,
        client: CLIENT,
        alg: SigningAlg::Es256,
        nonce: &nonce,
    };
    let subject = subject(&token, &jwks, &want, now())
        .map_err(|refusal| format!("the ID token is refused: {refusal:?}"))?;
    writeln!(
        out,
        "8. The ID token is good: signed by {ISSUER}, for {CLIENT}, for this request.\nada is signed in to {CLIENT} as {subject}."
    )?;
    Ok(())
}

fn stay(pages: &Path, input: &mut impl Read, out: &mut impl Write) -> Result<(), Box<dyn Error>> {
    let (at, setup, _) = deploy(Some(pages))?;
    writeln!(
        out,
        "This is a demo: all it holds is gone when it ends, with Ctrl-C or with its input.\nOpen this link in a browser on this machine to set it up: {}{}#{}",
        local(at),
        Page::Setup.path(),
        setup.display()
    )?;
    io::copy(input, &mut io::sink())?;
    Ok(())
}

pub fn demo(args: impl IntoIterator<Item = String>) -> ExitCode {
    let mut args = args.into_iter();
    let done = match (args.next().as_deref(), args.next(), args.next()) {
        (None, ..) => tell(&mut io::stdout()),
        (Some("--serve"), Some(pages), None) => {
            stay(pages.as_ref(), &mut io::stdin(), &mut io::stdout())
        }
        _ => {
            let _ = writeln!(io::stderr(), "{USAGE}");
            return ExitCode::from(2);
        }
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "demo: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::tell;

    #[test]
    fn a_whole_sign_in_ends_with_a_good_id_token() -> Result<(), Box<dyn std::error::Error>> {
        let mut out = Vec::new();
        tell(&mut out)?;
        let told = String::from_utf8(out)?;
        assert!(
            told.contains("\nada is signed in to demo-app as "),
            "{told}"
        );
        Ok(())
    }
}
