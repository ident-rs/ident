use std::sync::Arc;

use http::header::ALLOW;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use ident_base::{Digest, Effect, Entropy, Row, Rows, Secret, SecretBytes, Slot, UnixTime};
use ident_jose::Compact;
use serde::Serialize;

use crate::access::Issued;
use crate::alg::{KeyPurpose, PublishedKey};
use crate::assertion;
use crate::authorize::{answered_scopes, commit};
use crate::client::{Credentials, client_key, registered};
use crate::credentials::{self, Ask};
use crate::device_approve::Approval;
use crate::device_token::{self, Poll};
use crate::error::ErrorCode;
use crate::form::{Form, form_encoded};
use crate::idtoken::{self, Fields};
use crate::jwt_access::{self, Holder};
use crate::keys::SigningKeys;
use crate::lifetimes::Lifetimes;
use crate::mint::{Minted, mint};
use crate::names::{ClientId, Scope, Scopes};
use crate::offline;
use crate::profile::{Group, Sid};
use crate::provider::Provider;
use crate::reached::{Seen, needed, reach, seen, stale};
use crate::record::{ClientRecord, CodeRecord, Key, Record, RefreshRecord, SpentRecord};
use crate::refresh::{self, Restart, Rotation};
use crate::resource::{Admitted, Named, ResourceId};
use crate::respond;
use crate::scope_claims::ScopeClaims;
use crate::step::{Load, Next, Outcome, SignRequest, Step, server_error};
use crate::subject::SubjectWait;

pub(crate) const GRANT: &str = "authorization_code";
pub(crate) const REFRESH_GRANT: &str = "refresh_token";
pub(crate) const CLIENT_GRANT: &str = "client_credentials";
pub(crate) const DEVICE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) issuer: String,
    pub(crate) lifetimes: Lifetimes,
    pub(crate) now: UnixTime,
    pub(crate) keys: Arc<SigningKeys>,
    pub(crate) creds: Arc<Credentials>,
}

#[derive(Clone)]
struct Exchange {
    client: ClientId,
    code: Option<Digest>,
    redirect_uri: String,
    verifier: Option<String>,
    resource: Named,
}

struct Redeem<'a> {
    key: Key,
    row: &'a Row<Record>,
    code: &'a crate::record::CodeRecord,
}

#[derive(Clone)]
pub(crate) struct Prepared {
    pub(crate) access: Issued,
    pub(crate) refresh: Minted,
    pub(crate) id_token: String,
    pub(crate) groups: Vec<Group>,
}

pub(crate) struct Granted<'a> {
    pub(crate) key: Key,
    pub(crate) row: &'a Row<Record>,
    pub(crate) who: Approval,
    pub(crate) scopes: &'a Scopes,
    pub(crate) resource: Option<&'a ResourceId>,
    pub(crate) offline: bool,
    pub(crate) kept: UnixTime,
    pub(crate) reached: Option<Sid>,
}

#[derive(Serialize)]
pub(crate) struct Body<'a> {
    pub(crate) access_token: &'a str,
    pub(crate) token_type: &'static str,
    pub(crate) expires_in: u64,
    pub(crate) scope: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) refresh_token: Option<&'a str>,
    pub(crate) id_token: &'a str,
}

enum Grant {
    Code(Exchange),
    Refresh(Rotation),
    Client(Ask),
    Device(Poll),
}

pub(crate) fn deny(code: ErrorCode) -> Next {
    Next::Done(Outcome::Respond(code.response()))
}

pub(crate) fn grant_row<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Result<&'a Row<Record>, Next> {
    match rows.get(key) {
        Some(Slot::Absent) => Err(deny(ErrorCode::InvalidGrant)),
        Some(Slot::Row(row)) => Ok(row),
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

fn method_not_allowed(method: &Method) -> Response<Vec<u8>> {
    let mut response = ErrorCode::InvalidRequest.response();
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    if method == Method::HEAD {
        response.body_mut().clear();
    }
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static("POST"));
    response
}

pub(crate) fn posted(request: &Request<Vec<u8>>) -> Result<(Form, Credentials), Response<Vec<u8>>> {
    let invalid = || ErrorCode::InvalidRequest.response();
    if request.method() != Method::POST {
        return Err(method_not_allowed(request.method()));
    }
    if !form_encoded(request) {
        return Err(invalid());
    }
    let form = Form::parse(request.body()).map_err(|_| invalid())?;
    let creds = Credentials::parse(request, &form)?;
    Ok((form, creds))
}

fn parse(request: &Request<Vec<u8>>) -> Result<(Credentials, Grant), Response<Vec<u8>>> {
    let invalid = || ErrorCode::InvalidRequest.response();
    let (form, creds) = posted(request)?;
    let get = |name: &str| form.get(name).map_err(ErrorCode::response);
    match get("grant_type")? {
        Some(GRANT) => {}
        Some(REFRESH_GRANT) => {
            let token = get("refresh_token")?.ok_or_else(invalid)?;
            let rotation = Rotation::new(
                creds.id().clone(),
                token,
                get("scope")?,
                Named::parse(&form),
            );
            return Ok((creds, Grant::Refresh(rotation)));
        }
        Some(CLIENT_GRANT) => {
            let ask = Ask::new(creds.id().clone(), Named::parse(&form), get("scope")?);
            return Ok((creds, Grant::Client(ask)));
        }
        Some(DEVICE_GRANT) => {
            let code = get("device_code")?.ok_or_else(invalid)?;
            let poll = Poll::new(code, Named::parse(&form));
            return Ok((creds, Grant::Device(poll)));
        }
        Some(_) => return Err(ErrorCode::UnsupportedGrantType.response()),
        None => return Err(invalid()),
    }
    let code = get("code")?.ok_or_else(invalid)?;
    let redirect_uri = get("redirect_uri")?.ok_or_else(invalid)?.to_owned();
    let verifier = get("code_verifier")?.map(str::to_owned);
    let exchange = Exchange {
        client: creds.id().clone(),
        code: Secret::<32>::from_b64url(code)
            .ok()
            .map(|secret| secret.digest()),
        redirect_uri,
        verifier,
        resource: Named::parse(&form),
    };
    Ok((creds, Grant::Code(exchange)))
}

fn verifier_matches(challenge: &Digest, verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
        && SecretBytes::new(verifier.as_bytes().to_vec()).digest() == *challenge
}

fn pkce_holds(challenge: Option<&Digest>, verifier: Option<&str>) -> bool {
    match (challenge, verifier) {
        (Some(challenge), Some(verifier)) => verifier_matches(challenge, verifier),
        (None, None) => true,
        _ => false,
    }
}

fn redeem<'a>(
    ctx: &Ctx,
    ex: &Exchange,
    client: &ClientRecord,
    rows: &'a Rows<Key, Record>,
) -> Result<Redeem<'a>, Next> {
    let owner = client.owner(&ex.client);
    let Some(digest) = ex.code else {
        return Err(deny(ErrorCode::InvalidGrant));
    };
    let row = grant_row(rows, &Key::Code(digest))?;
    match row.record() {
        Record::Code(code) => {
            let valid = code.client == owner
                && code.expires > ctx.now
                && code.redirect_uri.as_str() == ex.redirect_uri
                && pkce_holds(code.challenge.as_ref(), ex.verifier.as_deref());
            if valid {
                Ok(Redeem {
                    key: Key::Code(digest),
                    row,
                    code,
                })
            } else {
                Err(deny(ErrorCode::InvalidGrant))
            }
        }
        Record::CodeSpent(spent) => {
            let (rctx, rex) = (ctx.clone(), ex.clone());
            let restart = Arc::new(move || first(&rctx, &rex));
            Err(reused(
                ctx,
                &owner,
                (Key::Code(digest), row),
                spent,
                restart,
            ))
        }
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

/// RFC 6749 4.1.2.
pub(crate) fn reused(
    ctx: &Ctx,
    owner: &Digest,
    (key, row): (Key, &Row<Record>),
    spent: &SpentRecord,
    restart: Restart,
) -> Next {
    let client = ctx.creds.id();
    if spent.client != *owner {
        return deny(ErrorCode::InvalidGrant);
    }
    match (spent.access, spent.successor) {
        (access, Some(named)) => {
            refresh::end_family_of_code(ctx, (client, *owner), restart, (key, row), named, access)
        }
        (Some(access), None) => revoke(client_key(client), key, access),
        (None, None) => deny(ErrorCode::InvalidGrant),
    }
}

fn revoke(client: Key, code: Key, access: Digest) -> Next {
    let keys = vec![client, code, Key::Access(access)];
    Next::Load(Load::new(keys, move |rows, mut e| {
        let (Some(Slot::Row(client_row)), Some(Slot::Row(code_row))) =
            (rows.get(&client), rows.get(&code))
        else {
            return deny(ErrorCode::InvalidGrant);
        };
        let builder = Effect::builder(&mut e)
            .expect(client, client_row)
            .expect(code, code_row);
        let builder = match refresh::removing(rows, access, builder) {
            Ok(builder) => builder,
            Err(refusal) => return refusal,
        };
        commit(
            builder,
            Outcome::Respond(ErrorCode::InvalidGrant.response()),
        )
    }))
}

fn first(ctx: &Ctx, ex: &Exchange) -> Load {
    beginning(ctx, ex, None)
}

fn beginning(ctx: &Ctx, ex: &Exchange, reached: Option<Key>) -> Load {
    let (ctx, ex) = (ctx.clone(), ex.clone());
    let mut keys = row_keys(&ex);
    keys.extend(reached);
    Load::new(keys, move |rows, mut e| {
        attempt(&ctx, &ex, reached, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn row_keys(ex: &Exchange) -> Vec<Key> {
    let mut keys = spending(ex);
    keys.extend(ex.resource.key());
    keys
}

fn spending(ex: &Exchange) -> Vec<Key> {
    let mut keys = vec![client_key(&ex.client)];
    keys.extend(ex.code.map(Key::Code));
    keys
}

pub(crate) fn scope_text(scopes: &Scopes) -> String {
    scopes
        .iter()
        .map(Scope::as_str)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn authenticated<'a>(
    ctx: &Ctx,
    client: &ClientId,
    rows: &'a Rows<Key, Record>,
) -> Result<(&'a Row<Record>, &'a ClientRecord), Next> {
    let stored = registered(rows, &client_key(client))
        .map_err(deny)?
        .map(|(row, client)| ((row, client), client));
    ctx.creds
        .authenticate(stored)
        .map_err(|response| Next::Done(Outcome::Respond(response)))
}

fn attempt(
    ctx: &Ctx,
    ex: &Exchange,
    reached: Option<Key>,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let (_, client) = authenticated(ctx, &ex.client, rows)?;
    let Redeem { code, .. } = redeem(ctx, ex, client, rows)?;
    if let Some(resource) = ex.resource.left_out(code.resource.as_ref()) {
        let ex = Exchange {
            resource,
            ..ex.clone()
        };
        return Ok(Next::Load(first(ctx, &ex)));
    }
    let needed = needed(client, &code.sub);
    if reached.is_none() && needed.is_some() {
        return Ok(Next::Load(beginning(ctx, ex, needed)));
    }
    let seen = reached.map(|key| seen(rows, key)).transpose()?;
    let audience = ex
        .resource
        .kept(code.resource.as_ref(), rows, client, &code.scopes)
        .map_err(deny)?
        .map(|admitted| admitted.audience);
    let mut e = e;
    let (minted, refresh) = (mint(&mut e), mint(&mut e));
    let key = ctx
        .keys
        .choose(KeyPurpose::IdToken, client.id_token_alg(), ctx.now)
        .ok_or_else(|| deny(ErrorCode::ServerError))?
        .clone();
    let (ctx, ex, code) = (ctx.clone(), ex.clone(), code.clone());
    let (sub, generation) = (code.sub.clone(), code.generation);
    let session = code.session.as_ref().map(|session| session.sid.clone());
    let role = client.role_claim().cloned();
    Ok(Next::Subject(
        SubjectWait::new(sub, move |state| {
            match state.filter(|state| state.admits(generation)) {
                Some(state) => {
                    let holder = Holder {
                        client: &ex.client,
                        owner: code.client,
                        sub: &code.sub,
                        scopes: &code.scopes,
                        profile: &state.profile,
                    };
                    let (rctx, rex, rcode) = (ctx.clone(), ex.clone(), code.clone());
                    let account = ScopeClaims::of(&code.scopes, &state.profile, role.as_ref());
                    let groups = state.profile.groups().to_vec();
                    jwt_access::issue(&ctx, minted, &holder, audience, move |access| {
                        let told = (account, groups);
                        let code = (&rcode, seen);
                        sign(&rctx, &rex, code, &key, (access, refresh), told)
                    })
                }
                None => Step::Load(refused(&ctx, &ex)),
            }
        })
        .within(session),
    ))
}

fn sign(
    ctx: &Ctx,
    ex: &Exchange,
    (code, seen): (&CodeRecord, Option<Seen>),
    key: &PublishedKey,
    issued: (Issued, Minted),
    (account, groups): (ScopeClaims, Vec<Group>),
) -> Step {
    let (access, refresh) = issued;
    let text = access.text.clone();
    let fields = Fields {
        issuer: &ctx.issuer,
        sub: code.sub.as_str(),
        client: ex.client.as_str(),
        nonce: code.nonce.as_ref().map(crate::names::Opaque::as_str),
        auth_time: code.auth_time,
        now: ctx.now,
        life: ctx.lifetimes.id_token(),
        access_token: &text,
        session: code.session.as_ref(),
        account,
    };
    let (rctx, rex) = (ctx.clone(), ex.clone());
    signed(ctx, key, fields, move |id_token| {
        let prepared = Prepared {
            access,
            refresh,
            id_token,
            groups,
        };
        Step::Load(settling(&rctx, &rex, &prepared, seen))
    })
}

pub(crate) fn signed(
    ctx: &Ctx,
    key: &PublishedKey,
    fields: Fields<'_>,
    then: impl FnOnce(String) -> Step + Send + 'static,
) -> Step {
    let then = move |id_token: Compact| then(id_token.as_str().to_owned());
    idtoken::unsigned(key, fields)
        .ok()
        .and_then(|unsigned| {
            SignRequest::new(&ctx.keys, KeyPurpose::IdToken, ctx.now, unsigned, then).ok()
        })
        .map_or_else(server_error, Step::Sign)
}

fn refused(ctx: &Ctx, ex: &Exchange) -> Load {
    let (ctx, ex) = (ctx.clone(), ex.clone());
    Load::new(spending(&ex), move |rows, mut e| {
        refusal(&ctx, &ex, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn refusal(
    ctx: &Ctx,
    ex: &Exchange,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let mut e = e;
    let (client, registered) = authenticated(ctx, &ex.client, rows)?;
    let Redeem { key, row, code } = redeem(ctx, ex, registered, rows)?;
    let ends = (code.client, code.expires);
    Ok(spend_refused(ctx, client, (key, row), ends, &mut e))
}

pub(crate) fn spend_refused(
    ctx: &Ctx,
    client: &Row<Record>,
    (key, row): (Key, &Row<Record>),
    (owner, expires): (Digest, UnixTime),
    e: &mut impl Entropy,
) -> Next {
    let id = ctx.creds.id();
    let spent = Record::CodeSpent(SpentRecord {
        client: owner,
        access: None,
        successor: None,
        expires,
    });
    let expiry = spent.expiry();
    let builder = Effect::builder(e)
        .expect(client_key(id), client)
        .update(key, row, spent, expiry);
    commit(
        builder,
        Outcome::Respond(ErrorCode::InvalidGrant.response()),
    )
}

fn settling(ctx: &Ctx, ex: &Exchange, prepared: &Prepared, seen: Option<Seen>) -> Load {
    let (ctx, ex, prepared) = (ctx.clone(), ex.clone(), prepared.clone());
    let mut keys = row_keys(&ex);
    keys.extend(seen.map(|seen| seen.key));
    Load::new(keys, move |rows, mut e| {
        settle(&ctx, &ex, &prepared, seen, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn settle(
    ctx: &Ctx,
    ex: &Exchange,
    prepared: &Prepared,
    seen: Option<Seen>,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let mut e = e;
    let (client, registered) = authenticated(ctx, &ex.client, rows)?;
    let Redeem { key, row, code } = redeem(ctx, ex, registered, rows)?;
    if stale(registered, &code.sub, seen, rows)? {
        return Ok(Next::Load(first(ctx, ex)));
    }
    if !registered.admits(&prepared.groups) || registered.unmet(code.session.as_ref()).is_some() {
        return refusal(ctx, ex, rows, e);
    }
    let admitted = ex
        .resource
        .kept(code.resource.as_ref(), rows, registered, &code.scopes)
        .map_err(deny)?;
    let granted = Granted {
        key,
        row,
        who: Approval {
            sub: code.sub.clone(),
            auth_time: code.auth_time,
            generation: code.generation,
            session: code.session.clone(),
        },
        scopes: &code.scopes,
        resource: code.resource.as_ref(),
        offline: code.offline,
        kept: ctx.now,
        reached: code.session.as_ref().map(|session| session.sid.clone()),
    };
    let client = (client, registered);
    give(
        ctx,
        client,
        granted,
        admitted.as_ref(),
        prepared,
        rows,
        &mut e,
    )
}

pub(crate) fn give(
    ctx: &Ctx,
    (client, registered): (&Row<Record>, &ClientRecord),
    granted: Granted<'_>,
    admitted: Option<&Admitted<'_>>,
    prepared: &Prepared,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Next, Next> {
    let id = ctx.creds.id();
    let owner = registered.owner(id);
    let refresh =
        offline::issues(granted.offline, registered.may_refresh()).then_some(&prepared.refresh);
    let access = prepared
        .access
        .answering(answered_scopes(registered, granted.scopes));
    let body = respond::serialized(&Body {
        access_token: &access.text,
        token_type: "Bearer",
        expires_in: ctx.lifetimes.access_token(),
        scope: &scope_text(access.scopes()),
        refresh_token: refresh.map(|minted| minted.text.as_str()),
        id_token: &prepared.id_token,
    })
    .map_err(|failure| Next::Done(Outcome::Respond(failure)))?;
    let deadline = ctx.now.saturating_add(ctx.lifetimes.refresh());
    let spent = Record::CodeSpent(SpentRecord {
        client: owner,
        access: Some(access.digest),
        successor: refresh.map(|minted| minted.digest),
        expires: if refresh.is_some() {
            deadline
        } else {
            let ends = ctx.now.saturating_add(ctx.lifetimes.access_token());
            ends.max(granted.kept)
        },
    });
    let spent_expiry = spent.expiry();
    let builder = Effect::builder(e).expect(client_key(id), client).update(
        granted.key,
        granted.row,
        spent,
        spent_expiry,
    );
    let builder = access.settled(builder, admitted).map_err(deny)?;
    let (sub, session) = (&granted.who.sub, granted.reached.as_ref());
    let builder = reach(builder, rows, sub, (id, registered), session, ctx.now)?;
    let builder = match refresh {
        Some(minted) => {
            let issued = Record::Refresh(RefreshRecord {
                client: owner,
                sub: granted.who.sub,
                auth_time: granted.who.auth_time,
                generation: granted.who.generation,
                session: granted.who.session,
                scopes: granted.scopes.clone(),
                resource: granted.resource.cloned(),
                deadline,
                access: access.digest,
                rotation: 0,
            });
            let expiry = issued.expiry();
            builder.create(Key::Refresh(minted.digest), issued, expiry)
        }
        None => builder,
    };
    Ok(commit(
        builder,
        Outcome::Respond(respond::json(StatusCode::OK, body)),
    ))
}

impl Provider {
    /// RFC 6749 3.2, OpenID Connect Core 3.1.3, RFC 8628 3.4.
    /// Nothing here counts wrong client secrets: the host must (RFC 6749 2.3.1).
    pub fn token(&self, request: &Request<Vec<u8>>, now: UnixTime) -> Step {
        let (creds, grant) = match parse(request) {
            Ok(parsed) => parsed,
            Err(response) => return Step::Done(Outcome::Respond(response)),
        };
        let ctx = self.client_ctx(creds, now);
        Step::Load(match (grant, ctx.creds.assertion()) {
            (Grant::Client(ask), Some(sent)) => credentials::first(&ctx, &ask, sent),
            (Grant::Client(ask), None) => credentials::unproven(&ctx, &ask),
            (_, Some(sent)) => assertion::first(&ctx, ctx.creds.id(), sent),
            (Grant::Code(ex), None) => first(&ctx, &ex),
            (Grant::Refresh(rq), None) => refresh::first(&ctx, &rq),
            (Grant::Device(poll), None) => device_token::first(&ctx, &poll),
        })
    }

    pub(crate) fn client_ctx(&self, creds: Credentials, now: UnixTime) -> Ctx {
        Ctx {
            issuer: self.issuer.as_str().to_owned(),
            lifetimes: self.lifetimes,
            now,
            keys: Arc::clone(&self.keys),
            creds: Arc::new(creds),
        }
    }
}

#[cfg(test)]
mod tests;
