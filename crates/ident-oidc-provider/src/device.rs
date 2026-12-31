use core::fmt;

use http::{Request, StatusCode};
use ident_base::{Digest, Effect, Entropy, Rows, SecretBytes, UnixTime};
use serde::Serialize;

use crate::assertion;
use crate::authorize::{OFFLINE, answered_scopes, asked_scopes, commit};
use crate::client::{client_digest, client_key};
use crate::device_approve::Approval;
use crate::device_decide::State;
use crate::device_poll::Pace;
use crate::device_start::{Refusal, letter, start};
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::mint::mint;
use crate::names::{ClientId, Scopes};
use crate::provider::Provider;
use crate::record::{Key, Record};
use crate::resource::{Named, ResourceId};
use crate::respond;
use crate::step::{Load, Next, Outcome, Step};
use crate::token::{Ctx, authenticated, deny, posted};

/// RFC 8628 6.1.
pub const CODE_ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ";

pub const CODE_LEN: usize = 8;

pub const POLL_INTERVAL_SECS: u64 = 5;

/// RFC 8628 3.5.
pub const SLOW_DOWN_SECS: u64 = 5;

pub const MAX_DEVICE_SECS: u64 = 1_800;

#[derive(Clone, PartialEq, Eq)]
pub struct UserCode(String);

impl UserCode {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let code: String = text
            .chars()
            .filter(|c| *c != '-' && !c.is_whitespace())
            .map(|c| c.to_ascii_uppercase())
            .collect();
        if code.chars().count() != CODE_LEN || !code.chars().all(|c| CODE_ALPHABET.contains(c)) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self(code))
    }

    fn draw(e: &mut impl Entropy) -> Self {
        let mut code = String::with_capacity(CODE_LEN);
        while code.len() < CODE_LEN {
            let mut byte = [0; 1];
            e.fill(&mut byte);
            let [byte] = byte;
            let place = letter(byte).map(usize::from);
            code.extend(place.and_then(|i| CODE_ALPHABET.chars().nth(i)));
        }
        Self(code)
    }

    fn shown(&self) -> String {
        let (first, last) = self.0.split_at(CODE_LEN / 2);
        format!("{first}-{last}")
    }

    pub(crate) fn digest(&self) -> Digest {
        SecretBytes::new(self.0.as_bytes().to_vec()).digest()
    }
}

impl fmt::Debug for UserCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserCode")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceGrant {
    Allowed,
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    pub(crate) client: Digest,
    pub(crate) scopes: Scopes,
    pub(crate) resource: Option<ResourceId>,
    pub(crate) offline: bool,
    pub(crate) expires: UnixTime,
    pub(crate) id: ClientId,
    pub(crate) state: State<Approval>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCodeRecord {
    pub(crate) device: Digest,
    pub(crate) client: Digest,
    pub(crate) expires: UnixTime,
}

/// RFC 8628 3.2.
#[derive(Serialize)]
struct Body<'a> {
    device_code: &'a str,
    user_code: &'a str,
    verification_uri: &'a str,
    expires_in: u64,
    interval: u64,
}

impl Provider {
    /// RFC 8628 3.1.
    pub fn device_authorization(&self, request: &Request<Vec<u8>>, now: UnixTime) -> Step {
        let parsed = posted(request).and_then(|(form, creds)| {
            let scopes = asked_scopes(&form).map_err(ErrorCode::response)?;
            Ok((creds, scopes, Named::parse(&form)))
        });
        let (creds, scopes, resource) = match parsed {
            Ok(parsed) => parsed,
            Err(response) => return Step::Done(Outcome::Respond(response)),
        };
        let ctx = self.client_ctx(creds, now);
        Step::Load(match ctx.creds.assertion() {
            Some(sent) => assertion::first(&ctx, ctx.creds.id(), sent),
            None => {
                let mut keys = vec![client_key(ctx.creds.id())];
                keys.extend(resource.key());
                let page = self.verification().to_owned();
                Load::new(keys, move |rows, mut e| {
                    let asked = scopes.as_ref();
                    begin(&ctx, asked, &resource, &page, rows, &mut e).unwrap_or_else(|next| next)
                })
            }
        })
    }
}

fn begin(
    ctx: &Ctx,
    asked: Option<&Scopes>,
    resource: &Named,
    page: &str,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Next, Next> {
    let id = ctx.creds.id();
    let (row, client) = authenticated(ctx, id, rows)?;
    let life = ctx.lifetimes.device_code();
    let allowed = client.device == DeviceGrant::Allowed;
    let (asked, expires) = start(allowed, asked, ctx.now.secs(), life).map_err(|r| {
        deny(match r {
            Refusal::Client => ErrorCode::UnauthorizedClient,
            Refusal::Scopes => ErrorCode::InvalidScope,
        })
    })?;
    let expires = UnixTime::new(expires);
    let known = resource.known(rows, asked);
    let known = known.ok_or_else(|| deny(ErrorCode::InvalidScope))?;
    let scopes = answered_scopes(client, &known);
    let admitted = resource.admitted(rows, client, &scopes).map_err(deny)?;
    let (resource, resource_row) = admitted.map(|a| (a.audience.id, a.row)).unzip();
    let (code, user) = (mint(e), UserCode::draw(e));
    let body = respond::serialized(&Body {
        device_code: &code.text,
        user_code: &user.shown(),
        verification_uri: page,
        expires_in: life,
        interval: POLL_INTERVAL_SECS,
    })
    .map_err(|failure| Next::Done(Outcome::Respond(failure)))?;
    let device = Record::Device(DeviceRecord {
        client: client.owner(id),
        offline: scopes.has(OFFLINE),
        scopes,
        resource,
        expires,
        id: id.clone(),
        state: State::Pending(Pace::starting(ctx.now.secs())),
    });
    let named = Record::UserCode(UserCodeRecord {
        device: code.digest,
        client: client_digest(id),
        expires,
    });
    let (device_expiry, named_expiry) = (device.expiry(), named.expiry());
    let builder = Effect::builder(e)
        .expect(client_key(id), row)
        .create(Key::Device(code.digest), device, device_expiry)
        .create(Key::UserCode(user.digest()), named, named_expiry);
    let builder = match resource_row {
        Some((key, row)) => builder.expect(key, row),
        None => builder,
    };
    Ok(commit(
        builder,
        Outcome::Respond(respond::json(StatusCode::OK, body)),
    ))
}
