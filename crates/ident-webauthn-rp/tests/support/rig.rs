use std::cell::RefCell;

use ident_base::{BrowserBinding, Digest, Secret};
use ident_testkit::Authenticator;
pub(crate) use ident_testkit::Fixed;
use ident_webauthn_rp::{
    Aaguid, CounterPolicy, CrossOrigin, DisplayName, Error, Format, Origin, RelyingParty,
    RelyingPartyBuilder, RpId, TrustDecision, TrustQuery, TrustSource,
};
use sha2::{Digest as _, Sha256};

pub(crate) const NOW: u64 = 1_000;
pub(crate) const ID: &[u8] = b"virtual-credential";
pub(crate) const USER: &[u8] = b"user-handle";

pub(crate) struct Unknown;

impl TrustSource for Unknown {
    fn decide(&self, _: &TrustQuery<'_>) -> TrustDecision<'_> {
        TrustDecision::Unknown
    }
}

pub(crate) struct Asked<'a> {
    answer: TrustDecision<'a>,
    pub(crate) queries: RefCell<Vec<(Format, Aaguid, Vec<Digest>)>>,
}

impl<'a> Asked<'a> {
    pub(crate) fn new(answer: TrustDecision<'a>) -> Self {
        Self {
            answer,
            queries: RefCell::default(),
        }
    }
}

impl TrustSource for Asked<'_> {
    fn decide(&self, query: &TrustQuery<'_>) -> TrustDecision<'_> {
        let asked = (query.format(), query.aaguid(), query.chain().to_vec());
        self.queries.borrow_mut().push(asked);
        self.answer
    }
}

pub(crate) fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn client_data(kind: &str, challenge: &[u8]) -> Vec<u8> {
    ident_testkit::client_data(kind, "https://example.org", challenge)
}

pub(crate) fn device(count: u32) -> Authenticator {
    let mut device = Authenticator::new("example.org", "https://example.org", ID, &[3; 32]);
    device.count = count;
    device
}

pub(crate) fn party(
    rp_id: &str,
    name: &str,
    origin: &str,
    counter: CounterPolicy,
) -> Result<RelyingPartyBuilder, Error> {
    Ok(RelyingParty::builder(
        RpId::parse(rp_id)?,
        DisplayName::parse(name)?,
        Origin::parse(origin)?,
        counter,
    ))
}

pub(crate) fn relying_party(
    rp_id: &str,
    origin: &str,
    cross: CrossOrigin,
) -> Result<RelyingParty, &'static str> {
    party(rp_id, "Example", origin, CounterPolicy::Reject)
        .and_then(|builder| builder.cross_origin(cross).build())
        .map_err(|_| "rp")
}

pub(crate) fn rp() -> Result<RelyingParty, &'static str> {
    relying_party("example.org", "https://example.org", CrossOrigin::Deny)
}

pub(crate) fn binding() -> BrowserBinding {
    BrowserBinding::from(&Secret::new([5; 32]))
}
