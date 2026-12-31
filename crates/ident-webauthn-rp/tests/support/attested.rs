use ident_base::Digest;
use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    AttestationType, CoseAlgorithm, CounterPolicy, CredentialId, ErrorKind, Format, Key, Record,
    Requirement, SpecStep, Trust, TrustAnchor, TrustDecision, TrustPolicy, TrustSource, UserHandle,
};

use crate::ceremony::{Authentication, Registering, Registration, authenticate, register};
use crate::rig::{Asked, party, rp, sha};
use crate::w3c::{Section, field, sections};

pub(crate) type Rows = MemStore<Key, Record>;
pub(crate) type Refusal = Option<(ErrorKind, Option<SpecStep>)>;

pub(crate) const ROOT: &str =
    include_str!("../../../../vectors/w3c-webauthn-3/attestation-root.json");
const IN_2027: u64 = 1_800_000_000;
pub(crate) const FOUR: [CoseAlgorithm; 4] = [
    CoseAlgorithm::Es256,
    CoseAlgorithm::Es384,
    CoseAlgorithm::EdDsa,
    CoseAlgorithm::Rs256,
];

pub(crate) fn refusal(done: &Registering) -> Refusal {
    let error = done.result.as_ref().err()?;
    Some((error.kind(), error.spec_step()))
}

pub(crate) fn asserting(
    store: &mut Rows,
    s: &Section,
    signature: &[u8],
) -> Result<Refusal, &'static str> {
    let reg = s.block("registration").ok_or("registration")?;
    let auth = s.block("authentication").ok_or("authentication")?;
    let authentication = Authentication {
        id: &CredentialId::from_bytes(&field(reg, "credential_id")).map_err(|_| "id")?,
        user: &UserHandle::from_stored(b"user-handle").map_err(|_| "user")?,
        challenge: &field(auth, "challenge"),
        client_data_json: &field(auth, "clientDataJSON"),
        authenticator_data: &field(auth, "authenticatorData"),
        signature,
    };
    let done = authenticate(store, &rp()?, &authentication)?;
    Ok(done.err().map(|e| (e.kind(), e.spec_step())))
}

pub(crate) fn root() -> Result<TrustAnchor, &'static str> {
    let all = sections(ROOT);
    let block = all.first().and_then(|s| s.block("")).ok_or("16.1")?;
    TrustAnchor::from_der(&field(block, "attestation_ca_cert")).map_err(|_| "the root")
}

pub(crate) fn leaf(object: &[u8]) -> Result<&[u8], &'static str> {
    let label = b"\x63x5c\x81\x59";
    let at = object
        .windows(label.len())
        .position(|w| w == label)
        .ok_or("x5c")?;
    let rest = object.get(at + label.len()..).unwrap_or_default();
    let (length, rest) = rest.split_first_chunk().ok_or("length")?;
    rest.get(..usize::from(u16::from_be_bytes(*length)))
        .ok_or("certificate")
}

pub(crate) fn signed_part(cert: &[u8]) -> Result<&[u8], &'static str> {
    let tbs = cert.get(4..).ok_or("certificate")?;
    let [0x30, 0x82, high, low, ..] = tbs else {
        return Err("tbsCertificate");
    };
    tbs.get(..4 + usize::from(u16::from_be_bytes([*high, *low])))
        .ok_or("tbsCertificate")
}

pub(crate) fn attesting(
    store: &mut Rows,
    s: &Section,
    object: &[u8],
    source: &dyn TrustSource,
    policy: TrustPolicy,
) -> Result<Registering, &'static str> {
    let reg = s.block("registration").ok_or("registration")?;
    let rp = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|builder| builder.trust(policy).build())
    .map_err(|_| "rp")?;
    let registration = Registration {
        challenge: &field(reg, "challenge"),
        client_data_json: &field(reg, "clientDataJSON"),
        attestation_object: object,
        requirement: Requirement::Preferred,
        algorithms: &FOUR,
        raw_id: None,
        browsers: None,
        trust: source,
        now: IN_2027,
    };
    register(store, &rp, &registration)
}

pub(crate) const POLICIES: [TrustPolicy; 2] =
    [TrustPolicy::AcceptUntrusted, TrustPolicy::RequireTrusted];
pub(crate) const UNTRUSTED: Refusal =
    Some((ErrorKind::Untrusted, Some(SpecStep::Registration(24))));

pub(crate) fn trusted_as_stated(
    s: &Section,
    format: Format,
    kind: AttestationType,
    aaguid: &[u8],
) -> Result<(), &'static str> {
    let number = &s.section;
    let root = root()?;
    let anchors = [root.clone()];
    let reg = s.block("registration").ok_or("registration")?;
    let object = field(reg, "attestationObject");
    let chain = vec![Digest::from_bytes(sha(signed_part(leaf(&object)?)?))];
    for policy in POLICIES {
        for (answer, trust) in [
            (TrustDecision::Anchors(&anchors), Some(Trust::Anchored)),
            (TrustDecision::Anchors(&[]), Some(Trust::Unanchored)),
            (TrustDecision::Unknown, Some(Trust::Unanchored)),
            (TrustDecision::Denied, None),
        ] {
            let source = Asked::new(answer);
            let done = attesting(&mut Rows::default(), s, &object, &source, policy)?;
            let asked = source.queries.into_inner();
            let [(asked, model, listed)] = asked.as_slice() else {
                return Err("the source is asked once");
            };
            assert_eq!(
                (asked, model.as_bytes().as_slice(), listed),
                (&format, aaguid, &chain),
                "{number}"
            );
            let refused = trust.is_none()
                || (policy == TrustPolicy::RequireTrusted && trust != Some(Trust::Anchored));
            let case = format!("{number} {policy:?} {answer:?}");
            assert_eq!(refusal(&done), UNTRUSTED.filter(|_| refused), "{case}");
            let Ok(registered) = done.result else {
                assert_eq!((done.finished, done.left.len()), (true, 0), "{case}");
                continue;
            };
            let seen = registered.credential().attestation();
            assert_eq!(
                (seen.format(), seen.kind(), Some(seen.trust())),
                (format, kind, trust),
                "{case}"
            );
            let met = (trust == Some(Trust::Anchored)).then(|| root.digest());
            assert_eq!(
                (seen.chain(), seen.anchor()),
                (chain.as_slice(), met.as_ref()),
                "{case}"
            );
        }
    }
    Ok(())
}
