use ident_base::Digest;
use ident_jose::{Compact, TokenKind, Typ};
use serde::{Deserialize, Serialize};

use crate::access::{self, GoodFor, Issued};
use crate::alg::KeyPurpose;
use crate::client::client_digest;
use crate::idtoken;
use crate::mint::Minted;
use crate::names::{ClientId, Scopes, Subject};
use crate::profile::Profile;
use crate::resource::Audience;
use crate::step::{SignRequest, Step, server_error};
use crate::token::{Ctx, scope_text};

struct AccessToken;

/// RFC 9068 2.2.
#[derive(Serialize, Deserialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    jti: String,
    client_id: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
}

impl TokenKind for AccessToken {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = Claims;
}

pub(crate) struct Holder<'a> {
    pub(crate) client: &'a ClientId,
    pub(crate) owner: Digest,
    pub(crate) sub: &'a Subject,
    pub(crate) scopes: &'a Scopes,
    pub(crate) profile: &'a Profile,
}

pub(crate) fn issue(
    ctx: &Ctx,
    minted: Minted,
    holder: &Holder<'_>,
    audience: Option<Audience>,
    then: impl FnOnce(Issued) -> Step + Send + 'static,
) -> Step {
    let life = ctx.lifetimes.access_token();
    let Some(audience) = audience else {
        return then(access::issue(
            minted,
            (client_digest(holder.client), holder.owner),
            holder.sub,
            holder.scopes,
            holder.profile,
            ctx.now,
            life,
        ));
    };
    let groups = holder.scopes.has("groups").then(|| {
        let groups = holder.profile.groups().iter();
        groups.map(|g| g.as_str().to_owned()).collect()
    });
    let whom = Whom {
        client: holder.client,
        sub: holder.sub.as_str(),
        groups,
        life,
    };
    sign(ctx, minted, whom, audience, then).map_or_else(server_error, Step::Sign)
}

pub(crate) fn for_client(
    ctx: &Ctx,
    minted: Minted,
    client: &ClientId,
    audience: Audience,
    then: impl FnOnce(Issued) -> Step + Send + 'static,
) -> Option<SignRequest> {
    let whom = Whom {
        client,
        sub: client.as_str(),
        groups: None,
        life: ctx.lifetimes.machine_token(),
    };
    sign(ctx, minted, whom, audience, then)
}

struct Whom<'a> {
    client: &'a ClientId,
    sub: &'a str,
    groups: Option<Vec<String>>,
    life: u64,
}

fn sign(
    ctx: &Ctx,
    minted: Minted,
    whom: Whom<'_>,
    audience: Audience,
    then: impl FnOnce(Issued) -> Step + Send + 'static,
) -> Option<SignRequest> {
    let claims = Claims {
        iss: ctx.issuer.clone(),
        sub: whom.sub.to_owned(),
        aud: audience.id.as_str().to_owned(),
        exp: ctx.now.saturating_add(whom.life).secs(),
        iat: ctx.now.secs(),
        jti: minted.text,
        client_id: whom.client.as_str().to_owned(),
        scope: scope_text(&audience.scopes),
        groups: whom.groups,
    };
    let digest = minted.digest;
    let key = ctx
        .keys
        .choose(KeyPurpose::AccessToken, audience.alg, ctx.now)?;
    let unsigned = idtoken::under::<AccessToken>(key, &claims).ok()?;
    let then = move |token: Compact| {
        then(Issued {
            text: token.as_str().to_owned(),
            digest,
            good_for: GoodFor::Resource(audience),
        })
    };
    SignRequest::new(&ctx.keys, KeyPurpose::AccessToken, ctx.now, unsigned, then).ok()
}
