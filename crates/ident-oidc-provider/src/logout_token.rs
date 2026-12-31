use core::fmt;

use http::StatusCode;
use ident_base::{Entropy, UnixTime};
use ident_jose::{TokenKind, Typ};
use serde::{Deserialize, Serialize};

use crate::alg::{KeyPurpose, TokenAlg};
use crate::idtoken;
use crate::mint::mint;
use crate::names::{ClientId, Subject};
use crate::profile::Sid;
use crate::provider::Provider;
use crate::step::{Outcome, SignRequest, Step, server_error};

/// OpenID Connect Back-Channel Logout 1.0, 4.
pub const LOGOUT_TOKEN_SECS: u64 = 120;

#[derive(Clone, PartialEq, Eq)]
pub struct LogoutNotice {
    pub(crate) client: ClientId,
    pub(crate) uri: String,
    pub(crate) alg: TokenAlg,
    pub(crate) sub: Subject,
    pub(crate) session: Option<Sid>,
    pub(crate) spare: bool,
}

impl LogoutNotice {
    pub const fn client(&self) -> &ClientId {
        &self.client
    }

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub const fn subject(&self) -> &Subject {
        &self.sub
    }

    /// `None` for all of them.
    pub const fn session(&self) -> Option<&Sid> {
        self.session.as_ref()
    }

    /// Whether other notices name each session of the person, so that a refusal of this one leaves nobody signed in.
    pub const fn is_spare(&self) -> bool {
        self.spare
    }
}

impl fmt::Debug for LogoutNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutNotice")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

#[must_use]
pub struct LogoutRequest {
    uri: String,
    body: Vec<u8>,
}

impl LogoutRequest {
    pub const CONTENT_TYPE: &'static str = "application/x-www-form-urlencoded";

    pub fn uri(&self) -> &str {
        &self.uri
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

impl fmt::Debug for LogoutRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogoutRequest").finish_non_exhaustive()
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Told,
    /// Do not try again.
    Refused,
    Again,
}

impl Delivery {
    /// `None` for no answer (OpenID Connect Back-Channel Logout 1.0, 2.5 and 2.8).
    pub fn of(status: Option<StatusCode>) -> Self {
        match status {
            Some(status) if status.is_success() => Self::Told,
            Some(StatusCode::BAD_REQUEST) => Self::Refused,
            _ => Self::Again,
        }
    }
}

struct LogoutToken;

#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    iat: u64,
    exp: u64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    events: Events,
}

#[derive(Serialize, Deserialize)]
struct Events {
    #[serde(rename = "http://schemas.openid.net/event/backchannel-logout")]
    logout: Empty,
}

#[derive(Serialize, Deserialize)]
struct Empty {}

impl TokenKind for LogoutToken {
    const TYP: Typ = Typ::Explicit("logout+jwt");
    type Claims = Claims;
}

impl Provider {
    /// OpenID Connect Back-Channel Logout 1.0, 2.4 and 2.5.
    pub fn logout_request(
        &self,
        notice: &LogoutNotice,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Step {
        let claims = Claims {
            iss: self.issuer.as_str().to_owned(),
            sub: notice.sub.as_str().to_owned(),
            aud: notice.client.as_str().to_owned(),
            iat: now.secs(),
            exp: now.saturating_add(LOGOUT_TOKEN_SECS).secs(),
            jti: mint(e).text,
            sid: notice.session.as_ref().map(|sid| sid.as_str().to_owned()),
            events: Events { logout: Empty {} },
        };
        let uri = notice.uri.clone();
        self.keys
            .choose(KeyPurpose::IdToken, notice.alg, now)
            .and_then(|key| idtoken::under::<LogoutToken>(key, &claims).ok())
            .and_then(|unsigned| {
                let then = move |token: ident_jose::Compact| {
                    let body = format!("logout_token={}", token.as_str()).into_bytes();
                    Step::Done(Outcome::LogoutRequest(LogoutRequest { uri, body }))
                };
                SignRequest::new(&self.keys, KeyPurpose::IdToken, now, unsigned, then).ok()
            })
            .map_or_else(server_error, Step::Sign)
    }
}
