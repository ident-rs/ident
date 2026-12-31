use std::sync::Arc;

use http::StatusCode;
use ident_base::{Entropy, Rows};
use serde::Serialize;

use crate::access::Issued;
use crate::assertion::{self, Assertion, Proven};
use crate::authorize::commit;
use crate::client::client_key;
use crate::error::ErrorCode;
use crate::jwt_access;
use crate::mint::mint;
use crate::names::ClientId;
use crate::record::{Key, Record};
use crate::resource::{Admitted, Named};
use crate::respond;
use crate::step::{Load, Next, Outcome, Step};
use crate::token::{Ctx, authenticated, deny, scope_text};

pub const MAX_MACHINE_TOKEN_SECS: u64 = 300;

#[derive(Clone)]
pub(crate) struct Ask {
    client: ClientId,
    resource: Named,
    scope: Option<String>,
}

impl Ask {
    pub(crate) fn new(client: ClientId, resource: Named, scope: Option<&str>) -> Self {
        Self {
            client,
            resource,
            scope: scope.map(str::to_owned),
        }
    }

    fn keys(&self, assertion: &Assertion) -> Vec<Key> {
        let mut keys = assertion.keys(&self.client).to_vec();
        keys.extend(self.resource.key());
        keys
    }
}

/// RFC 6749 4.4.3.
#[derive(Serialize)]
struct Body<'a> {
    access_token: &'a str,
    token_type: &'static str,
    expires_in: u64,
    scope: &'a str,
}

pub(crate) fn unproven(ctx: &Ctx, ask: &Ask) -> Load {
    let (ctx, client) = (ctx.clone(), ask.client.clone());
    Load::new(vec![client_key(&client)], move |rows, _| {
        authenticated(&ctx, &client, rows)
            .map_or_else(|next| next, |_| deny(ErrorCode::UnauthorizedClient))
    })
}

pub(crate) fn first(ctx: &Ctx, ask: &Ask, assertion: &Arc<Assertion>) -> Load {
    let (ctx, ask, assertion) = (ctx.clone(), ask.clone(), Arc::clone(assertion));
    Load::new(ask.keys(&assertion), move |rows, mut e| {
        let audience = match decide(&ctx, &ask, &assertion, rows, &mut e) {
            Ok((_, admitted)) => admitted.audience,
            Err(next) => return next,
        };
        let (rctx, rask, sent) = (ctx.clone(), ask.clone(), Arc::clone(&assertion));
        let minted = mint(&mut e);
        jwt_access::for_client(&ctx, minted, &ask.client, audience, move |issued| {
            release(rctx, rask, sent, issued)
        })
        .map_or_else(
            || deny(ErrorCode::ServerError),
            |request| Next::Sign(Box::new(request)),
        )
    })
}

fn release(ctx: Ctx, ask: Ask, assertion: Arc<Assertion>, issued: Issued) -> Step {
    let body = respond::serialized(&Body {
        access_token: &issued.text,
        token_type: "Bearer",
        expires_in: ctx.lifetimes.machine_token(),
        scope: &scope_text(issued.scopes()),
    });
    let body = match body {
        Ok(body) => body,
        Err(failure) => return Step::Done(Outcome::Respond(failure)),
    };
    Step::Load(Load::new(ask.keys(&assertion), move |rows, mut e| {
        let (proven, admitted) = match decide(&ctx, &ask, &assertion, rows, &mut e) {
            Ok(decided) => decided,
            Err(next) => return next,
        };
        let answer = respond::json(StatusCode::OK, body.clone());
        issued
            .settled(proven.spend(&mut e), Some(&admitted))
            .map_or_else(deny, |builder| commit(builder, Outcome::Respond(answer)))
    }))
}

fn decide<'a>(
    ctx: &Ctx,
    ask: &Ask,
    assertion: &Assertion,
    rows: &'a Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<(Proven<'a>, Admitted<'a>), Next> {
    let proven = assertion::proven(ctx, &ask.client, assertion, rows).map_err(deny)?;
    match ask
        .resource
        .asked(rows, proven.client, ask.scope.as_deref())
    {
        Ok(admitted) => Ok((proven, admitted)),
        Err(ErrorCode::ServerError) => Err(deny(ErrorCode::ServerError)),
        Err(refusal) => Err(commit(
            proven.spend(e),
            Outcome::Respond(refusal.response()),
        )),
    }
}
