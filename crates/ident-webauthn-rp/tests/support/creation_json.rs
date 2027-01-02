use ident_base::UnixTime;
use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    AppId, Attachment, Conveyance, CoseAlgorithm, CounterPolicy, DisplayName, Format,
    LargeBlobRequest, PrfRequest, RegistrationOptions, RelyingPartyBuilder, ResidentKey, Timeout,
    UserEntity, UserHandle, UserName,
};
use serde::Deserialize;

use crate::browser::browser;
use crate::hex::hex;
use crate::oracle_options_json::{
    Entry, Expect, HexPrfEval, Listed, Other, WrittenExtensions, check_written, descriptor, hint,
    prf_eval, requirement,
};
use crate::rig::{Fixed, party};

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Party {
    id: Option<String>,
    name: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Holder {
    id: Option<String>,
    name: Option<String>,
    #[serde(rename = "displayName")]
    display_name: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Parameter {
    r#type: Option<String>,
    alg: Option<i64>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    #[serde(rename = "authenticatorAttachment")]
    attachment: Option<String>,
    #[serde(rename = "residentKey")]
    resident_key: Option<String>,
    #[serde(rename = "requireResidentKey")]
    require_resident_key: Option<bool>,
    #[serde(rename = "userVerification")]
    user_verification: Option<String>,
}

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    rp: Option<Party>,
    user: Option<Holder>,
    challenge: Option<String>,
    #[serde(rename = "pubKeyCredParams")]
    parameters: Option<Vec<Parameter>>,
    timeout: Option<u32>,
    #[serde(rename = "excludeCredentials")]
    exclude: Option<Vec<Entry>>,
    #[serde(rename = "authenticatorSelection")]
    selection: Option<Selection>,
    hints: Option<Vec<String>>,
    attestation: Option<String>,
    #[serde(rename = "attestationFormats")]
    formats: Option<Vec<String>>,
    extensions: Option<WrittenExtensions>,
}

#[derive(Deserialize)]
enum Op {
    #[serde(rename = "creation_options_json")]
    Creation,
}

#[derive(Deserialize)]
struct Rp {
    id: String,
    name: String,
    origins: Vec<String>,
}

#[derive(Deserialize)]
struct User {
    #[serde(deserialize_with = "hex")]
    handle: Vec<u8>,
    name: String,
    display_name: String,
}

fn oracle_default() -> Vec<i64> {
    vec![-7, -8, -35, -257]
}

#[derive(Deserialize)]
struct RegPrfInput {
    enable: Option<bool>,
    eval: Option<HexPrfEval>,
}

#[derive(Deserialize)]
struct RegLargeBlobInput {
    support: String,
}

#[derive(Deserialize)]
struct RegExtInput {
    #[serde(rename = "credProps")]
    cred_props: Option<bool>,
    #[serde(rename = "appidExclude")]
    appid_exclude: Option<String>,
    prf: Option<RegPrfInput>,
    #[serde(rename = "largeBlob")]
    large_blob: Option<RegLargeBlobInput>,
}

#[derive(Deserialize)]
struct Options {
    user_verification: String,
    resident_key: String,
    timeout_secs: u32,
    attachment: Option<String>,
    #[serde(default = "oracle_default")]
    algorithms: Vec<i64>,
    attestation: Option<String>,
    #[serde(default)]
    attestation_formats: Vec<String>,
    #[serde(default)]
    hints: Vec<String>,
    extensions: Option<RegExtInput>,
}

#[derive(Deserialize)]
struct Creation {
    id: String,
    #[allow(dead_code, reason = "names the shape: only this op reads")]
    op: Op,
    rp: Rp,
    user: User,
    exclude_credentials: Vec<Listed>,
    options: Options,
    #[serde(deserialize_with = "hex")]
    entropy: Vec<u8>,
    now: u64,
    expect: Expect<Written>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Case {
    Creation(Box<Creation>),
    Other(Other),
}

fn algorithm(number: i64) -> Result<CoseAlgorithm, &'static str> {
    match number {
        -7 => Ok(CoseAlgorithm::Es256),
        -8 => Ok(CoseAlgorithm::EdDsa),
        -35 => Ok(CoseAlgorithm::Es384),
        -257 => Ok(CoseAlgorithm::Rs256),
        _ => Err("algorithm"),
    }
}

fn format(name: &str) -> Result<Format, &'static str> {
    match name {
        "packed" => Ok(Format::Packed),
        "tpm" => Ok(Format::Tpm),
        _ => Err("format"),
    }
}

fn options(o: &Options) -> Result<RegistrationOptions, &'static str> {
    let resident_key = match o.resident_key.as_str() {
        "required" => ResidentKey::Required,
        "preferred" => ResidentKey::Preferred,
        "discouraged" => ResidentKey::Discouraged,
        _ => return Err("resident key"),
    };
    let timeout = Timeout::from_secs(o.timeout_secs).map_err(|_| "timeout")?;
    let mut options =
        RegistrationOptions::new(requirement(&o.user_verification)?, resident_key, timeout);
    for number in &o.algorithms {
        options = options.algorithm(algorithm(*number)?);
    }
    for name in &o.attestation_formats {
        options = options.attestation_format(format(name)?);
    }
    for name in &o.hints {
        options = options.hint(hint(name)?);
    }
    options = match o.attachment.as_deref() {
        None => options,
        Some("platform") => options.attachment(Attachment::Platform),
        Some(_) => return Err("attachment"),
    };
    options = match o.attestation.as_deref() {
        None => options,
        Some("direct") => options.attestation(Conveyance::Direct),
        Some(_) => return Err("attestation"),
    };
    if let Some(ext) = &o.extensions {
        if ext.cred_props == Some(true) {
            options = options.cred_props();
        }
        if let Some(app_id) = &ext.appid_exclude {
            options = options.app_id_exclude(AppId::parse(app_id).map_err(|_| "appidExclude")?);
        }
        if let Some(prf) = &ext.prf {
            let req = if let Some(eval) = &prf.eval {
                PrfRequest::Eval(prf_eval(eval)?)
            } else if prf.enable == Some(true) {
                PrfRequest::Enable
            } else {
                return Err("prf");
            };
            options = options.prf(req);
        }
        if let Some(lb) = &ext.large_blob {
            let req = match lb.support.as_str() {
                "required" => LargeBlobRequest::Required,
                "preferred" => LargeBlobRequest::Preferred,
                _ => return Err("largeBlob"),
            };
            options = options.large_blob(req);
        }
    }
    Ok(options)
}

fn written(c: &Creation) -> Result<String, &'static str> {
    let origin = c.rp.origins.first().ok_or("origin")?;
    let rp = party(&c.rp.id, &c.rp.name, origin, CounterPolicy::Reject)
        .and_then(RelyingPartyBuilder::build)
        .map_err(|_| "rp")?;
    let user = UserEntity::new(
        UserHandle::from_stored(&c.user.handle).map_err(|_| "handle")?,
        UserName::parse(&c.user.name).map_err(|_| "name")?,
        DisplayName::parse(&c.user.display_name).map_err(|_| "display")?,
    );
    let exclude = c
        .exclude_credentials
        .iter()
        .map(descriptor)
        .collect::<Result<Vec<_>, _>>()?;
    let mut entropy = Fixed(c.entropy.clone(), ident_testkit::seeded(7));
    let (creation, _) = rp
        .start_registration(
            &user,
            &exclude,
            &options(&c.options)?,
            &browser(&[5; 32])?,
            UnixTime::new(c.now),
            &mut entropy,
        )
        .map_err(|_| "start")?;
    serde_json::to_string(&creation).map_err(|_| "write")
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/options-json.json"),
        21,
        |case| {
            let c = match case {
                Case::Creation(c) => c,
                Case::Other(other) => {
                    assert_ne!(
                        other.op, "creation_options_json",
                        "{}: a creation case the shape cannot read",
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
    assert_eq!((tally.total(), tally.checked()), (43, 21));
}
