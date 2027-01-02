use ident_base::UnixTime;
use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    Allow, AppId, AuthenticationOptions, AuthenticationResponse, CounterPolicy,
    CredentialDescriptor, CredentialId, DisplayName, Error, LargeBlobOp, Origin, PrfEval,
    PrfRequest, RegistrationOptions, RegistrationResponse, RelyingParty, Requirement, ResidentKey,
    RpId, SpecStep, Timeout, TrustAnchor, UserEntity, UserHandle, UserName,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::ceremony::attested_id;
use crate::hex::{encode, hex_list, hex_opt};
use crate::refusal;
use crate::rig::{Fixed, USER, binding, party};

#[derive(Deserialize)]
struct Expect {
    digest: Option<String>,
    #[serde(flatten)]
    verdict: refusal::Expect,
}

#[derive(Deserialize)]
struct Name {
    name: String,
    display_name: String,
}

#[derive(Deserialize)]
struct PrfEvalInput {
    first: String,
    second: Option<String>,
}

#[derive(Deserialize)]
struct PrfInput {
    eval: Option<PrfEvalInput>,
}

#[derive(Deserialize)]
struct LargeBlobInput {
    write: Option<String>,
}

#[derive(Deserialize)]
struct ExtInput {
    prf: Option<PrfInput>,
    #[serde(rename = "largeBlob")]
    large_blob: Option<LargeBlobInput>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    unbuilt: Option<String>,
    extensions: Option<ExtInput>,
    input: Option<String>,
    input_b64url: Option<String>,
    input_len: Option<usize>,
    input_sha256: Option<String>,
    #[serde(default, deserialize_with = "hex_list")]
    exclude_credentials: Vec<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_list")]
    allow_credentials: Vec<Vec<u8>>,
    origins: Option<Vec<String>>,
    timeout_secs: Option<u32>,
    user: Option<Name>,
    #[serde(default, deserialize_with = "hex_opt")]
    signature: Option<Vec<u8>>,
    expect: Expect,
}

const NOW: UnixTime = UnixTime::new(crate::rig::NOW);
const CHALLENGE: &str = "EijdmqrPNtPCSCR4aUB_y-czWE3Q7fYuiakE10n5Mdc";

fn client_data(kind: &str) -> Vec<u8> {
    format!(
        r#"{{"type":"webauthn.{kind}","challenge":"{CHALLENGE}","origin":"https://example.org","crossOrigin":false}}"#
    )
    .into_bytes()
}

fn authenticator_data() -> Vec<u8> {
    [&Sha256::digest(b"example.org")[..], &[1], &[0; 4]].concat()
}

fn b64url_chunks(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(ident_base::MAX_B64URL_TEXT)
        .map(|chunk| {
            std::str::from_utf8(chunk)
                .ok()
                .and_then(|t| ident_base::b64url_decode(t).ok())
        })
        .collect::<Option<Vec<_>>>()
        .unwrap_or_default()
        .concat()
}

impl Case {
    fn bytes(&self) -> Vec<u8> {
        let bytes = match (&self.input_b64url, &self.input) {
            (Some(text), _) => b64url_chunks(text),
            (None, Some(text)) => ident_testkit::unhex(text),
            (None, None) => Vec::new(),
        };
        if let Some(len) = self.input_len {
            assert_eq!(bytes.len(), len, "{}: the case's length", self.id);
        }
        if let Some(digest) = &self.input_sha256 {
            let seen = encode(&Sha256::digest(&bytes));
            assert_eq!(&seen, digest, "{}: the case's SHA-256", self.id);
        }
        bytes
    }

    fn text(&self) -> &str {
        self.input.as_deref().unwrap_or_default()
    }
}

fn descriptors(ids: &[Vec<u8>]) -> Result<Vec<CredentialDescriptor>, Error> {
    ids.iter()
        .map(|id| CredentialId::from_bytes(id).map(|id| CredentialDescriptor::new(id, &[])))
        .collect()
}

fn relying_party(origins: &[String]) -> Result<RelyingParty, Error> {
    let (first, more) = origins
        .split_first()
        .map_or(("https://example.org", &[][..]), |(first, more)| {
            (first.as_str(), more)
        });
    let builder = party("example.org", "Example", first, CounterPolicy::Reject)?;
    more.iter()
        .try_fold(builder, |b, o| Origin::parse(o).map(|o| b.origin(o)))?
        .build()
}

fn prf_eval(input: &PrfEvalInput) -> Result<PrfEval, Error> {
    let eval = PrfEval::new(&b64url_chunks(&input.first))?;
    match &input.second {
        Some(second) => eval.with_second(&b64url_chunks(second)),
        None => Ok(eval),
    }
}

fn start_registration(c: &Case) -> Result<(), Error> {
    let rp = relying_party(&[])?;
    let user = c.user.as_ref().map_or_else(
        || Ok((UserName::parse("ada")?, DisplayName::parse("Ada")?)),
        |u| {
            Ok((
                UserName::parse(&u.name)?,
                DisplayName::parse(&u.display_name)?,
            ))
        },
    )?;
    let entity = UserEntity::new(UserHandle::from_stored(USER)?, user.0, user.1);
    let timeout = Timeout::from_secs(c.timeout_secs.unwrap_or(60))?;
    let mut options =
        RegistrationOptions::new(Requirement::Preferred, ResidentKey::Preferred, timeout);
    if let Some(ext) = &c.extensions
        && let Some(prf) = &ext.prf
        && let Some(eval) = &prf.eval
    {
        options = options.prf(PrfRequest::Eval(prf_eval(eval)?));
    }
    let exclude = descriptors(&c.exclude_credentials)?;
    let mut entropy = Fixed(vec![9; 32], ident_testkit::seeded(1));
    rp.start_registration(&entity, &exclude, &options, &binding(), NOW, &mut entropy)
        .map(|_| ())
}

fn start_authentication(c: &Case) -> Result<(), Error> {
    let rp = relying_party(&[])?;
    let user = UserHandle::from_stored(USER)?;
    let listed = descriptors(&c.allow_credentials)?;
    let mut options = AuthenticationOptions::new(Requirement::Preferred, Timeout::from_secs(60)?);
    if let Some(ext) = &c.extensions {
        if let Some(prf) = &ext.prf
            && let Some(eval) = &prf.eval
        {
            options = options.prf(prf_eval(eval)?);
        }
        if let Some(lb) = &ext.large_blob
            && let Some(write) = &lb.write
        {
            options = options.large_blob(LargeBlobOp::Write(b64url_chunks(write)));
        }
    }
    let mut entropy = Fixed(vec![9; 32], ident_testkit::seeded(1));
    let allow = Allow::User {
        user: &user,
        credentials: &listed,
    };
    rp.start_authentication(allow, &options, &binding(), NOW, &mut entropy)
        .map(|_| ())
}

fn read(c: &Case) -> Option<Result<(), Error>> {
    let (ad, get) = (authenticator_data(), client_data("get"));
    let assertion = |cdj: &[u8], ad: &[u8], sig: &[u8]| {
        AuthenticationResponse::new(b"id", cdj, ad, sig, None).map(|_| ())
    };
    let read = match c.op.as_str() {
        "client_data" => assertion(&c.bytes(), &ad, b"sig"),
        "authenticator_data" => assertion(&get, &c.bytes(), b"sig"),
        "assertion_response" => assertion(&get, &ad, &c.signature.clone().unwrap_or_default()),
        "attestation_object" => {
            let object = c.bytes();
            RegistrationResponse::new(&attested_id(&object), &client_data("create"), &object, &[])
                .map(|_| ())
        }
        "rp_id_parse" => RpId::parse(c.text()).map(|_| ()),
        "app_id_parse" => AppId::parse(c.text()).map(|_| ()),
        "largeblob_result" => AuthenticationResponse::new(b"id", &get, &ad, b"sig", None)
            .and_then(|r| r.with_large_blob_read(Some(&c.bytes())))
            .map(|_| ()),
        "trust_anchor_from_der" if cfg!(feature = "packed") => TrustAnchor::from_der(&c.bytes())
            .map(|anchor| {
                let digest = encode(anchor.digest().as_bytes());
                assert_eq!(Some(digest), c.expect.digest, "{}: digest", c.id);
            }),
        "user_handle_from_stored" => UserHandle::from_stored(&c.bytes()).map(|_| ()),
        "relying_party_build" => {
            relying_party(c.origins.as_deref().unwrap_or_default()).map(|_| ())
        }
        "start_registration" => start_registration(c),
        "start_authentication" => start_authentication(c),
        _ => return None,
    };
    Some(read)
}

fn numbered(op: &str) -> Option<fn(u8) -> SpecStep> {
    match op {
        "attestation_object" | "start_registration" => Some(SpecStep::Registration),
        "client_data" | "authenticator_data" | "assertion_response" | "start_authentication" => {
            Some(SpecStep::Authentication)
        }
        _ => None,
    }
}

pub(crate) fn cases() {
    let floor = if cfg!(feature = "packed") { 44 } else { 35 };
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/limits.json"),
        floor,
        |c| {
            assert!(c.unbuilt.is_none(), "{}: marked unbuilt", c.id);
            let Some(read) = read(c) else {
                return Outcome::NotApplicable;
            };
            c.expect.verdict.check(&c.id, numbered(&c.op), &read);
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (48, floor));
}
