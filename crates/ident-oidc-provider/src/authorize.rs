use http::{Method, Response, StatusCode};
use ident_base::{
    Builder, Digest, Effect, Entropy, Pending, Row, Rows, SecretBytes, Slot, UnixTime,
};

use crate::client::client_key;
use crate::device_approve::FreshLogin;
use crate::device_decide;
use crate::error::ErrorCode;
use crate::form::Form;
use crate::hint;
use crate::interaction::Browser;
use crate::lifetimes::Lifetimes;
use crate::mint::mint;
use crate::names::{ClientId, Opaque, Scopes, Subject, Ticket};
use crate::pkce;
use crate::profile::{Group, Name};
use crate::provider::Provider;
use crate::record::{
    ClientRecord, CodeRecord, ConsentPolicy, ConsentRecord, Key, Pkce, Reauth, Record, Refresh,
    Request, Requested, Session, Stage, TicketRecord,
};
use crate::resource::{Named, ResourceId};
use crate::respond::{self, Refused};
use crate::step::{Closed, Load, NeedConsent, NeedLogin, Next, Outcome, Step};
use crate::subject::{Generation, SubjectWait};
use crate::token::deny;
use crate::uri::RedirectUri;

pub(crate) const OFFLINE: &str = "offline_access";

const CLOSED: &str =
    "This account is not let into this application. Ask the person who runs the sign-in service.";

#[derive(Clone)]
pub(crate) struct Ctx {
    pub(crate) issuer: String,
    pub(crate) lifetimes: Lifetimes,
    pub(crate) now: UnixTime,
    pub(crate) binding: Digest,
    pub(crate) login: Option<Authn>,
    pub(crate) redirect: StatusCode,
}

pub(crate) type Authn = (Subject, UnixTime, Generation, Option<Session>);

pub(crate) fn same_session(asked: &Authn, current: &Authn) -> bool {
    asked.0 == current.0
        && asked.2 == current.2
        && current.1 >= asked.1
        && asked.3.as_ref().map(|s| &s.sid) == current.3.as_ref().map(|s| &s.sid)
}

#[derive(Clone, Copy, Default)]
struct Prompt {
    none: bool,
    login: bool,
    consent: bool,
    select_account: bool,
}

impl Prompt {
    /// OpenID Connect Core 3.1.2.1.
    fn parse(text: Option<&str>) -> Result<Self, ErrorCode> {
        let mut prompt = Self::default();
        for token in text.into_iter().flat_map(|t| t.split(' ')) {
            match token {
                "none" => prompt.none = true,
                "login" => prompt.login = true,
                "consent" => prompt.consent = true,
                "select_account" => prompt.select_account = true,
                _ => return Err(ErrorCode::InvalidRequest),
            }
        }
        if prompt.none && (prompt.login || prompt.consent || prompt.select_account) {
            return Err(ErrorCode::InvalidRequest);
        }
        Ok(prompt)
    }
}

#[derive(Clone)]
struct Rest {
    scopes: Scopes,
    nonce: Option<Opaque>,
    challenge: Option<Digest>,
    max_age: Option<u64>,
    hint: Option<Subject>,
    login_hint: Option<Opaque>,
    prompt: Prompt,
    resource: Named,
}

#[derive(Clone)]
struct Parsed {
    client: ClientId,
    redirect_uri: RedirectUri,
    state: Option<Opaque>,
    rest: Result<Rest, ErrorCode>,
}

pub(crate) struct Seen<'a> {
    pub(crate) client: (Key, &'a Row<Record>),
    pub(crate) consent: Option<(Key, Slot<'a, Record>)>,
    pub(crate) ticket: Option<Key>,
    pub(crate) resource: Option<(Key, &'a Row<Record>)>,
}

impl Seen<'_> {
    pub(crate) fn guards(
        &self,
        e: &mut impl Entropy,
        writes_consent: bool,
    ) -> Builder<Key, Record> {
        let mut builder = Effect::builder(e).expect(self.client.0, self.client.1);
        if let Some(ticket) = self.ticket {
            builder = builder.consume(ticket);
        }
        if let Some((key, row)) = self.resource {
            builder = builder.expect(key, row);
        }
        match &self.consent {
            Some((key, Slot::Row(row))) if !writes_consent => builder.expect(*key, row),
            Some((key, _)) if !writes_consent => builder.expect_absent(*key),
            _ => builder,
        }
    }
}

pub(crate) fn consent_key(sub: &Subject, client: &ClientId, resource: Option<&ResourceId>) -> Key {
    let mut bytes = [sub.as_str().as_bytes(), &[0], client.as_str().as_bytes()].concat();
    if let Some(id) = resource {
        bytes.push(0);
        bytes.extend_from_slice(id.as_str().as_bytes());
    }
    Key::Consent(SecretBytes::new(bytes).digest())
}

pub(crate) fn form(request: &http::Request<Vec<u8>>) -> Option<Form> {
    let text = match *request.method() {
        Method::GET => request.uri().query().unwrap_or_default().as_bytes(),
        Method::POST => request.body().as_slice(),
        _ => return None,
    };
    Form::parse(text).ok()
}

fn opaque(form: &Form, name: &str) -> Result<Option<Opaque>, ErrorCode> {
    form.get(name)?
        .map(|text| Opaque::parse(text).map_err(|_| ErrorCode::InvalidRequest))
        .transpose()
}

pub(crate) fn state(form: &Form) -> Result<Option<Opaque>, ErrorCode> {
    form.get("state")?
        .map(|text| Opaque::state(text).map_err(|_| ErrorCode::InvalidRequest))
        .transpose()
}

fn max_age(text: &str) -> Result<u64, ErrorCode> {
    if text.bytes().all(|b| b.is_ascii_digit()) {
        text.parse().map_err(|_| ErrorCode::InvalidRequest)
    } else {
        Err(ErrorCode::InvalidRequest)
    }
}

pub(crate) fn page() -> Next {
    refused(Refused::Request)
}

fn refused(why: Refused) -> Next {
    Next::Done(Outcome::Respond(respond::page(why)))
}

/// RFC 9207 2.
pub(crate) fn error_response(
    ctx: &Ctx,
    uri: &RedirectUri,
    state: Option<&Opaque>,
    code: ErrorCode,
) -> Response<Vec<u8>> {
    answer(ctx, uri, &[("error", code.name())], state)
}

/// RFC 6749 4.1.2.1.
fn closed_response(ctx: &Ctx, uri: &RedirectUri, state: Option<&Opaque>) -> Response<Vec<u8>> {
    let denied = ("error", ErrorCode::AccessDenied.name());
    answer(ctx, uri, &[denied, ("error_description", CLOSED)], state)
}

fn answer(
    ctx: &Ctx,
    uri: &RedirectUri,
    first: &[(&str, &str)],
    state: Option<&Opaque>,
) -> Response<Vec<u8>> {
    let mut params = first.to_vec();
    if let Some(state) = state {
        params.push(("state", state.as_str()));
    }
    params.push(("iss", &ctx.issuer));
    respond::redirect(ctx.redirect, uri, &params)
}

pub(crate) fn refuse(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
    code: ErrorCode,
) -> Next {
    let response = error_response(ctx, &request.redirect_uri, request.state.as_ref(), code);
    commit(seen.guards(e, false), Outcome::Respond(response))
}

pub(crate) fn refuse_closed(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
) -> Next {
    let response = closed_response(ctx, &request.redirect_uri, request.state.as_ref());
    commit(seen.guards(e, false), Outcome::Respond(response))
}

fn fail(ctx: &Ctx, uri: &RedirectUri, state: Option<&Opaque>, code: ErrorCode) -> Next {
    Next::Done(Outcome::Respond(error_response(ctx, uri, state, code)))
}

pub(crate) fn commit(builder: Builder<Key, Record>, outcome: Outcome) -> Next {
    builder.build().map_or_else(
        |_| deny(ErrorCode::ServerError),
        |effect| Next::Commit(Pending::new(Box::new(move || Step::Done(outcome)), effect)),
    )
}

pub(crate) fn client_row<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Option<(&'a Row<Record>, &'a ClientRecord)> {
    match rows.get(key) {
        Some(Slot::Row(row)) => match row.record() {
            Record::Client(client) => Some((row, client)),
            _ => None,
        },
        _ => None,
    }
}

fn name_of(row: &Row<Record>) -> Option<Name> {
    match row.record() {
        Record::Client(client) => client.name().cloned(),
        _ => None,
    }
}

pub(crate) fn remembered<'a>(
    slot: Option<Slot<'a, Record>>,
    owner: &Digest,
) -> Result<Option<&'a ConsentRecord>, ()> {
    match slot {
        None | Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => match row.record() {
            Record::Consent(consent) => Ok(Some(consent).filter(|given| given.owner == *owner)),
            _ => Err(()),
        },
        Some(_) => Err(()),
    }
}

/// OpenID Connect Core 3.1.2.1.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Freshness {
    since: Option<UnixTime>,
    max_age: Option<u64>,
}

impl Freshness {
    pub(crate) const fn new(reauth: Reauth, issued: UnixTime, max_age: Option<u64>) -> Self {
        let since = match reauth {
            Reauth::Required => Some(issued),
            Reauth::NotRequired => None,
        };
        Self { since, max_age }
    }

    pub(crate) fn holds(self, auth_time: UnixTime, now: UnixTime) -> bool {
        self.since.is_none_or(|since| auth_time >= since)
            && self
                .max_age
                .is_none_or(|max| auth_time >= now.saturating_sub(max))
    }
}

/// OpenID Connect Core 3.1.2.4.
pub(crate) fn granted(
    client: &ClientRecord,
    remembered: Option<&ConsentRecord>,
    scopes: &Scopes,
    force: bool,
) -> bool {
    let administrative = client.consent() == ConsentPolicy::Preauthorized && !force;
    let remembered = client.confidential()
        && !force
        && remembered.is_some_and(|consent| consent.scopes.covers(scopes));
    administrative || remembered
}

pub(crate) enum Entry {
    Open,
    Closed,
    Ask(SubjectWait),
}

pub(crate) fn entry(
    client: &ClientRecord,
    who: &Authn,
    groups: Option<&[Group]>,
    again: impl FnOnce(Vec<Group>) -> Load + Send + 'static,
) -> Entry {
    let generation = who.2;
    match groups {
        _ if client.admits(groups.unwrap_or_default()) => Entry::Open,
        Some(_) => Entry::Closed,
        None => Entry::Ask(SubjectWait::new(who.0.clone(), move |state| {
            let groups = state.map(|state| state.groups_under(generation));
            Step::Load(again(groups.unwrap_or_default()))
        })),
    }
}

pub(crate) fn issue(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
    who: &Authn,
    scopes: &Scopes,
    remember: Option<ConsentRecord>,
) -> Next {
    let code = mint(e);
    let record = Record::Code(CodeRecord {
        client: request.owner,
        redirect_uri: request.redirect_uri.clone(),
        challenge: request.challenge,
        nonce: request.nonce.clone(),
        sub: who.0.clone(),
        auth_time: who.1,
        generation: who.2,
        session: who.3.clone(),
        scopes: scopes.clone(),
        resource: request.resource.clone(),
        offline: scopes.has(OFFLINE),
        expires: ctx.now.saturating_add(ctx.lifetimes.code()),
    });
    let expiry = record.expiry();
    let write = remember.zip(seen.consent.clone());
    let mut builder =
        seen.guards(e, write.is_some())
            .create(Key::Code(code.digest), record, expiry);
    if let Some((consent, (key, slot))) = write {
        let record = Record::Consent(consent);
        let expiry = record.expiry();
        builder = match slot {
            Slot::Row(row) => builder.update(key, row, record, expiry),
            _ => builder.create(key, record, expiry),
        };
    }
    let response = answer(
        ctx,
        &request.redirect_uri,
        &[("code", &code.text)],
        request.state.as_ref(),
    );
    commit(builder, Outcome::Respond(response))
}

pub(crate) fn ask(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
    stage: Stage,
    authn: Option<Authn>,
) -> Next {
    keep(ctx, e, seen, request, stage, authn, |ticket| match stage {
        Stage::Login(reauth) => Outcome::NeedLogin(NeedLogin::new(
            ticket,
            reauth,
            Freshness::new(reauth, ctx.now, request.max_age),
            request.login_hint.clone(),
        )),
        Stage::Consent => Outcome::NeedConsent(NeedConsent::new(
            ticket,
            request.client.clone(),
            request.scopes.clone(),
            request.resource.clone(),
            matches!(seen.client.1.record(), Record::Client(client) if client.confidential()),
            name_of(seen.client.1),
        )),
    })
}

pub(crate) fn closed(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
    who: Authn,
) -> Next {
    keep(ctx, e, seen, request, Stage::Consent, Some(who), |ticket| {
        let name = name_of(seen.client.1);
        Outcome::Closed(Closed::new(ticket, request.client.clone(), name))
    })
}

fn keep(
    ctx: &Ctx,
    e: &mut impl Entropy,
    seen: &Seen<'_>,
    request: &Request,
    stage: Stage,
    authn: Option<Authn>,
    outcome: impl FnOnce(Ticket) -> Outcome,
) -> Next {
    let minted = mint(e);
    let record = Record::Ticket(TicketRecord {
        stage,
        binding: ctx.binding,
        request: Requested::Authorization(Box::new(request.clone())),
        authn,
        issued: ctx.now,
        expires: ctx.now.saturating_add(ctx.lifetimes.ticket()),
    });
    let expiry = record.expiry();
    let builder = seen
        .guards(e, false)
        .create(Key::Ticket(minted.digest), record, expiry);
    commit(builder, outcome(Ticket::issued(minted.text, minted.digest)))
}

impl Provider {
    pub fn authorize(
        &self,
        request: &http::Request<Vec<u8>>,
        browser: &Browser,
        now: UnixTime,
    ) -> Step {
        let Some(parsed) = self.parse(request, now) else {
            return Step::Done(Outcome::Respond(respond::page(Refused::Request)));
        };
        let ctx = self.ctx(browser, now, StatusCode::FOUND);
        Step::Load(load(ctx, parsed, browser.authn_at(now), None))
    }

    pub(crate) fn ctx(&self, browser: &Browser, now: UnixTime, redirect: StatusCode) -> Ctx {
        Ctx {
            issuer: self.issuer.as_str().to_owned(),
            lifetimes: self.lifetimes,
            now,
            binding: browser.digest(),
            login: browser.authn_at(now),
            redirect,
        }
    }

    /// RFC 6749 4.1.2.1: with none of these there is nowhere to redirect to.
    fn parse(&self, request: &http::Request<Vec<u8>>, now: UnixTime) -> Option<Parsed> {
        let form = form(request)?;
        let client = ClientId::parse(form.get("client_id").ok()??).ok()?;
        let redirect_uri = RedirectUri::parse(form.get("redirect_uri").ok()??).ok()?;
        let state = state(&form);
        Some(Parsed {
            client,
            redirect_uri,
            state: state.as_ref().ok().cloned().flatten(),
            rest: state.and_then(|_| self.rest(&form, now)),
        })
    }

    fn rest(&self, form: &Form, now: UnixTime) -> Result<Rest, ErrorCode> {
        match form.get("response_type")? {
            Some("code") => {}
            Some(_) => return Err(ErrorCode::UnsupportedResponseType),
            None => return Err(ErrorCode::InvalidRequest),
        }
        if form.get("response_mode")?.is_some_and(|m| m != "query") {
            return Err(ErrorCode::InvalidRequest);
        }
        let scopes = asked_scopes(form)?.ok_or(ErrorCode::InvalidScope)?;
        for (name, code) in [
            ("request", ErrorCode::RequestNotSupported),
            ("request_uri", ErrorCode::RequestUriNotSupported),
            ("registration", ErrorCode::RegistrationNotSupported),
        ] {
            if form.get(name)?.is_some() {
                return Err(code);
            }
        }
        let challenge = pkce::challenge(
            form.get("code_challenge_method")?,
            form.get("code_challenge")?,
        )?;
        let prompt = Prompt::parse(form.get("prompt")?)?;
        let max_age = form.get("max_age")?.map(max_age).transpose()?;
        let nonce = opaque(form, "nonce")?;
        let login_hint = opaque(form, "login_hint")?;
        let hint = form
            .get("id_token_hint")?
            .map(|token| {
                hint::subject(&self.keys, &self.issuer, token, now)
                    .map_err(|_| ErrorCode::InvalidRequest)
            })
            .transpose()?;
        Ok(Rest {
            scopes,
            nonce,
            challenge,
            max_age,
            hint,
            login_hint,
            prompt,
            resource: Named::parse(form),
        })
    }
}

pub(crate) fn asked_scopes(form: &Form) -> Result<Option<Scopes>, ErrorCode> {
    Ok(form
        .get("scope")?
        .and_then(|text| Scopes::parse(text).ok())
        .filter(|scopes| scopes.has("openid")))
}

/// OpenID Connect Core 11.
pub(crate) fn answered_scopes(client: &ClientRecord, scopes: &Scopes) -> Scopes {
    if client.refresh == Refresh::Allowed {
        scopes.clone()
    } else {
        scopes.without(OFFLINE)
    }
}

fn load(ctx: Ctx, parsed: Parsed, authn: Option<Authn>, groups: Option<Vec<Group>>) -> Load {
    let resource = parsed.rest.as_ref().ok().and_then(|r| r.resource.id());
    let mut keys = vec![client_key(&parsed.client)];
    keys.extend(
        authn
            .iter()
            .map(|(sub, ..)| consent_key(sub, &parsed.client, resource.as_ref())),
    );
    keys.extend(parsed.rest.iter().filter_map(|rest| rest.resource.key()));
    Load::new(keys, move |rows, mut e| {
        decide(
            &ctx,
            &parsed,
            authn.as_ref(),
            groups.as_deref(),
            rows,
            &mut e,
        )
    })
}

fn decide(
    ctx: &Ctx,
    parsed: &Parsed,
    authn: Option<&Authn>,
    groups: Option<&[Group]>,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Next {
    let ckey = client_key(&parsed.client);
    let Some((crow, client)) = client_row(rows, &ckey) else {
        return refused(match rows.get(&ckey) {
            Some(Slot::Absent) => Refused::Client,
            _ => Refused::Request,
        });
    };
    if !client.registers(&parsed.redirect_uri) {
        return refused(Refused::Redirect);
    }
    let (uri, state) = (&parsed.redirect_uri, parsed.state.as_ref());
    let rest = match &parsed.rest {
        Ok(rest) => rest,
        Err(code) => return fail(ctx, uri, state, *code),
    };
    if rest.challenge.is_none() && (client.pkce() == Pkce::Required || rest.resource.any()) {
        return fail(ctx, uri, state, ErrorCode::InvalidRequest);
    }
    let Some(scopes) = rest.resource.known(rows, &rest.scopes) else {
        return fail(ctx, uri, state, ErrorCode::InvalidScope);
    };
    let scopes = answered_scopes(client, &scopes);
    let admitted = match rest.resource.admitted(rows, client, &scopes) {
        Ok(admitted) => admitted,
        Err(code) => return fail(ctx, uri, state, code),
    };
    let (resource, resource_row) = admitted.map(|a| (a.audience.id, a.row)).unzip();
    let consent = authn.and_then(|(sub, ..)| {
        let key = consent_key(sub, &parsed.client, resource.as_ref());
        rows.get(&key).map(|slot| (key, slot))
    });
    let owner = client.owner(&parsed.client);
    let Ok(remembered) = remembered(consent.as_ref().map(|(_, slot)| slot.clone()), &owner) else {
        return fail(ctx, uri, state, ErrorCode::ServerError);
    };
    let max_age = device_decide::max_age(client.fresh == FreshLogin::Required, rest.max_age);
    let request = Request {
        client: parsed.client.clone(),
        owner,
        redirect_uri: parsed.redirect_uri.clone(),
        state: parsed.state.clone(),
        scopes,
        resource,
        nonce: rest.nonce.clone(),
        challenge: rest.challenge,
        max_age,
        hint: rest.hint.clone(),
        login_hint: rest.login_hint.clone(),
        force_consent: rest.prompt.consent,
    };
    let seen = Seen {
        client: (ckey, crow),
        consent,
        ticket: None,
        resource: resource_row,
    };
    let elapsed = |(_, auth_time, ..): &Authn| ctx.now.secs().saturating_sub(auth_time.secs());
    let stale = authn
        .zip(max_age)
        .is_some_and(|(a, max)| max == 0 || elapsed(a) > max);
    let other = authn
        .zip(rest.hint.as_ref())
        .is_some_and(|((sub, ..), hint)| sub != hint);
    let unmet = authn.is_some_and(|(.., session)| client.unmet(session.as_ref()).is_some());
    let fresh = rest.prompt.login || stale;
    let ready = granted(client, remembered, &request.scopes, request.force_consent);
    match authn {
        Some(who) if !fresh && !other && !unmet && !rest.prompt.select_account => {
            let (rctx, rparsed, rwho) = (ctx.clone(), parsed.clone(), who.clone());
            let again = move |groups| load(rctx, rparsed, Some(rwho), Some(groups));
            match entry(client, who, groups, again) {
                Entry::Open => {}
                Entry::Closed if !rest.prompt.none => {
                    return closed(ctx, e, &seen, &request, who.clone());
                }
                Entry::Closed => {
                    let response = closed_response(ctx, uri, state);
                    return Next::Done(Outcome::Respond(response));
                }
                Entry::Ask(wait) => return Next::Subject(wait),
            }
            if ready {
                issue(ctx, e, &seen, &request, who, &request.scopes, None)
            } else if rest.prompt.none {
                fail(ctx, uri, state, ErrorCode::ConsentRequired)
            } else {
                ask(ctx, e, &seen, &request, Stage::Consent, Some(who.clone()))
            }
        }
        _ if rest.prompt.none => fail(ctx, uri, state, ErrorCode::LoginRequired),
        _ => {
            let reauth = if fresh {
                Reauth::Required
            } else {
                Reauth::NotRequired
            };
            ask(ctx, e, &seen, &request, Stage::Login(reauth), None)
        }
    }
}

#[cfg(test)]
mod tests;
