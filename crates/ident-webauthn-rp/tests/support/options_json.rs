use std::collections::BTreeMap;

use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    Allow, AppId, AuthenticationOptions, CredentialDescriptor, CredentialId, CrossOrigin, Hint,
    LargeBlobOp, PrfEval, Requirement, Timeout, Transport, UserHandle,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest as _, Sha256};

use crate::browser::browser;
use crate::hex::{encode, hex, hex_opt};
use crate::rig::{Fixed, relying_party};

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WrittenPrfValues {
    first: String,
    second: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WrittenPrf {
    eval: Option<WrittenPrfValues>,
    #[serde(rename = "evalByCredential")]
    eval_by_credential: Option<BTreeMap<String, WrittenPrfValues>>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WrittenLargeBlob {
    support: Option<String>,
    read: Option<bool>,
    write: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WrittenExtensions {
    #[serde(rename = "credProps")]
    cred_props: Option<bool>,
    appid: Option<String>,
    #[serde(rename = "appidExclude")]
    appid_exclude: Option<String>,
    prf: Option<WrittenPrf>,
    #[serde(rename = "largeBlob")]
    large_blob: Option<WrittenLargeBlob>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    r#type: Option<String>,
    id: Option<String>,
    transports: Option<Vec<String>>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    challenge: Option<String>,
    #[serde(rename = "rpId")]
    rp_id: Option<String>,
    timeout: Option<u32>,
    #[serde(rename = "allowCredentials")]
    allow: Option<Vec<Entry>>,
    #[serde(rename = "userVerification")]
    user_verification: Option<String>,
    hints: Option<Vec<String>>,
    extensions: Option<WrittenExtensions>,
}

#[derive(Deserialize)]
enum Op {
    #[serde(rename = "request_options_json")]
    Request,
}

#[derive(Deserialize)]
struct Rp {
    id: String,
    origins: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct Listed {
    #[serde(deserialize_with = "hex")]
    id: Vec<u8>,
    transports: Vec<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AllowCase {
    Named(String),
    Listed(Vec<Listed>),
}

#[derive(Deserialize)]
pub(crate) struct HexPrfEval {
    #[serde(deserialize_with = "hex")]
    pub(crate) first: Vec<u8>,
    #[serde(default, deserialize_with = "hex_opt")]
    pub(crate) second: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct AuthPrfInput {
    eval: Option<HexPrfEval>,
    #[serde(rename = "evalByCredential")]
    eval_by_credential: Option<BTreeMap<String, HexPrfEval>>,
}

#[derive(Deserialize)]
struct AuthLargeBlobInput {
    read: Option<bool>,
    #[serde(default, deserialize_with = "hex_opt")]
    write: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct AuthExtInput {
    appid: Option<String>,
    prf: Option<AuthPrfInput>,
    #[serde(rename = "largeBlob")]
    large_blob: Option<AuthLargeBlobInput>,
}

#[derive(Deserialize)]
struct Options {
    user_verification: String,
    timeout_secs: u32,
    #[serde(default)]
    hints: Vec<String>,
    extensions: Option<AuthExtInput>,
}

#[derive(Deserialize)]
struct Effect {
    ceremony_row: String,
}

#[derive(Deserialize)]
pub(crate) struct Expect<W> {
    json: W,
    effect: Effect,
}

#[derive(Deserialize)]
struct Request {
    id: String,
    #[allow(dead_code, reason = "names the shape: only this op reads")]
    op: Op,
    rp: Rp,
    allow: AllowCase,
    options: Options,
    #[serde(deserialize_with = "hex")]
    entropy: Vec<u8>,
    now: u64,
    expect: Expect<Written>,
}

#[derive(Deserialize)]
pub(crate) struct Other {
    pub(crate) id: String,
    pub(crate) op: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Case {
    Request(Box<Request>),
    Other(Other),
}

pub(crate) fn requirement(name: &str) -> Result<Requirement, &'static str> {
    match name {
        "required" => Ok(Requirement::Required),
        "preferred" => Ok(Requirement::Preferred),
        "discouraged" => Ok(Requirement::Discouraged),
        _ => Err("requirement"),
    }
}

pub(crate) fn hint(name: &str) -> Result<Hint, &'static str> {
    match name {
        "security-key" => Ok(Hint::SecurityKey),
        "client-device" => Ok(Hint::ClientDevice),
        "hybrid" => Ok(Hint::Hybrid),
        _ => Err("hint"),
    }
}

pub(crate) fn prf_eval(input: &HexPrfEval) -> Result<PrfEval, &'static str> {
    let eval = PrfEval::new(&input.first).map_err(|_| "prf first")?;
    match &input.second {
        Some(second) => eval.with_second(second).map_err(|_| "prf second"),
        None => Ok(eval),
    }
}

pub(crate) fn descriptor(listed: &Listed) -> Result<CredentialDescriptor, &'static str> {
    let transports = listed
        .transports
        .iter()
        .map(|name| Transport::parse(name).map_err(|_| "transport"))
        .collect::<Result<Vec<_>, _>>()?;
    let id = CredentialId::from_bytes(&listed.id).map_err(|_| "id")?;
    Ok(CredentialDescriptor::new(id, &transports))
}

fn written(c: &Request) -> Result<String, &'static str> {
    let origin = c.rp.origins.first().ok_or("origin")?;
    let rp = relying_party(&c.rp.id, origin, CrossOrigin::Deny)?;
    let timeout = Timeout::from_secs(c.options.timeout_secs).map_err(|_| "timeout")?;
    let mut options = c.options.hints.iter().try_fold(
        AuthenticationOptions::new(requirement(&c.options.user_verification)?, timeout),
        |options, name| hint(name).map(|hint| options.hint(hint)),
    )?;
    if let Some(ext) = &c.options.extensions {
        if let Some(app_id) = &ext.appid {
            options = options.app_id(AppId::parse(app_id).map_err(|_| "appid")?);
        }
        if let Some(prf) = &ext.prf {
            if let Some(eval) = &prf.eval {
                options = options.prf(prf_eval(eval)?);
            }
            if let Some(by_cred) = &prf.eval_by_credential {
                for (id_hex, eval) in by_cred {
                    let id = CredentialId::from_bytes(&ident_testkit::unhex(id_hex))
                        .map_err(|_| "cred id")?;
                    options = options.prf_for(id, prf_eval(eval)?);
                }
            }
        }
        if let Some(lb) = &ext.large_blob {
            if lb.read == Some(true) {
                options = options.large_blob(LargeBlobOp::Read);
            } else if let Some(write) = &lb.write {
                options = options.large_blob(LargeBlobOp::Write(write.clone()));
            }
        }
    }
    let user = UserHandle::from_stored(b"user-handle").map_err(|_| "user")?;
    let list = match &c.allow {
        AllowCase::Listed(listed) => listed
            .iter()
            .map(descriptor)
            .collect::<Result<Vec<_>, _>>()?,
        AllowCase::Named(_) => Vec::new(),
    };
    let allow = match &c.allow {
        AllowCase::Named(name) if name == "discoverable" => Allow::Discoverable,
        AllowCase::Named(_) => return Err("allow"),
        AllowCase::Listed(_) => Allow::User {
            user: &user,
            credentials: &list,
        },
    };
    let mut entropy = Fixed(c.entropy.clone(), ident_testkit::seeded(7));
    let (request, _) = rp
        .start_authentication(
            allow,
            &options,
            &browser(&[5; 32])?,
            ident_base::UnixTime::new(c.now),
            &mut entropy,
        )
        .map_err(|_| "start")?;
    serde_json::to_string(&request).map_err(|_| "write")
}

pub(crate) fn check_written<W: DeserializeOwned + PartialEq + core::fmt::Debug>(
    id: &str,
    text: Result<String, &'static str>,
    expect: &Expect<W>,
    challenge: fn(&W) -> Option<&str>,
    entropy: &[u8],
) -> Outcome {
    assert_eq!(text.as_ref().err(), None, "{id}: not written");
    let read = serde_json::from_str::<W>(&text.unwrap_or_default());
    assert_eq!(read.as_ref().err().map(ToString::to_string), None, "{id}");
    let Ok(read) = read else {
        return Outcome::NotApplicable;
    };
    assert_eq!(read, expect.json, "{id}: the text");
    let challenge = challenge(&read)
        .map(ident_base::b64url_decode)
        .and_then(Result::ok);
    assert_eq!(
        challenge.as_deref(),
        entropy.get(..32),
        "{id}: the challenge is the entropy drawn"
    );
    assert_eq!(
        challenge.map(|bytes| encode(&Sha256::digest(&bytes))),
        Some(expect.effect.ceremony_row.clone()),
        "{id}: the ceremony row"
    );
    Outcome::Checked
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/options-json.json"),
        9,
        |case| {
            let c = match case {
                Case::Request(c) => c,
                Case::Other(other) => {
                    assert_ne!(
                        other.op, "request_options_json",
                        "{}: a request case the shape cannot read",
                        other.id
                    );
                    return Outcome::NotApplicable;
                }
            };
            let text = written(c);
            check_written(
                &c.id,
                text,
                &c.expect,
                |w| w.challenge.as_deref(),
                &c.entropy,
            )
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 9));
}
