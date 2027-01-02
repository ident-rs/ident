use core::fmt;

use http::StatusCode;
use ident_base::{Builder, Digest, Effect, Entropy, Rows, Slot, UnixTime};

use crate::authorize::{Authn, Ctx, Entry, Freshness, OFFLINE, client_row, commit, entry, page};
use crate::device::{DeviceGrant, DeviceRecord, UserCode};
use crate::device_decide::{self as kernel, Act, Answer, Refusal, Turn, Wait};
use crate::error::ErrorCode;
use crate::interaction::{Browser, Decision, Grant};
use crate::mint::mint;
use crate::names::{Subject, Ticket};
use crate::profile::Group;
use crate::provider::Provider;
use crate::record::{Key, Reauth, Record, Requested, Session, Stage, TicketRecord};
use crate::step::{Load, NeedConsent, NeedLogin, Next, Outcome, Step};
use crate::subject::Generation;
use crate::token::deny;

pub const MAX_LOGIN_AGE_SECS: u64 = 300;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshLogin {
    Required,
    NotRequired,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceEnd {
    Allowed,
    Denied,
    /// The person may not enter the client. Another still may.
    Closed,
    Unknown,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Approval {
    pub(crate) sub: Subject,
    pub(crate) auth_time: UnixTime,
    pub(crate) generation: Generation,
    pub(crate) session: Option<Session>,
}

impl fmt::Debug for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval")
            .field("auth_time", &self.auth_time)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Deed {
    Ask(Authn),
    Approve(Authn, Grant),
    Deny,
}

impl Provider {
    /// Answers a user code that a person typed. Nothing here counts wrong ones: the host must (RFC 8628 5.1).
    pub fn device_verify(&self, code: &UserCode, browser: &Browser, now: UnixTime) -> Step {
        let ctx = self.ctx(browser, now, StatusCode::SEE_OTHER);
        let code = code.digest();
        let who = browser
            .authn_at(now)
            .filter(|(_, at, ..)| kernel::fresh(at.secs(), now.secs()));
        Step::Load(match who {
            None => Load::new(vec![unnamed(&ctx)], move |_, mut e| {
                let builder = Effect::builder(&mut e).expect_absent(unnamed(&ctx));
                login(&ctx, builder, code, &mut e)
            }),
            Some(who) => find(ctx, None, code, Deed::Ask(who)),
        })
    }
}

const fn unnamed(ctx: &Ctx) -> Key {
    Key::Ticket(ctx.binding)
}

pub(crate) fn resume(
    ctx: &Ctx,
    decision: &Decision,
    key: Key,
    ticket: &TicketRecord,
    code: Digest,
    e: &mut impl Entropy,
) -> Next {
    if !ticket.binding.ct_eq(&ctx.binding) {
        return page();
    }
    let who = ticket.authn.as_ref();
    let current = ctx.login.as_ref();
    let wait = match ticket.stage {
        Stage::Login(_) => Wait::Login {
            issued: ticket.issued.secs(),
        },
        Stage::Consent => Wait::Consent {
            asked: who.zip(current).is_some_and(|(who, cur)| {
                who.0 == cur.0
                    && who.2 == cur.2
                    && (!matches!(decision, Decision::Consented(_))
                        || (cur.1 >= who.1 && kernel::fresh(cur.1.secs(), ctx.now.secs())))
            }),
        },
    };
    let (answer, deed) = match (decision, who, current) {
        (Decision::LoggedIn(claim), _, _) => {
            let who = claim.authn();
            let auth_time = who.1.secs();
            (Answer::LoggedIn { auth_time }, Deed::Ask(who))
        }
        (Decision::Consented(grant), Some(_), Some(cur)) => {
            let deed = Deed::Approve(cur.clone(), grant.clone());
            (Answer::Decided, deed)
        }
        (Decision::Consented(_), ..) => return page(),
        (Decision::Denied, ..) => (Answer::Decided, Deed::Deny),
    };
    match kernel::turn(wait, answer, ctx.now.secs()) {
        Turn::Refuse => page(),
        Turn::Login => login(ctx, Effect::builder(e).consume(key), code, e),
        Turn::Code => Next::Load(find(ctx.clone(), Some(key), code, deed)),
    }
}

const fn ended(end: DeviceEnd) -> Next {
    Next::Done(Outcome::Device(end))
}

#[derive(Clone, Copy)]
struct Found {
    code: Digest,
    device: Key,
    client: Key,
    ticket: Option<Key>,
}

impl Found {
    fn keys(self) -> Vec<Key> {
        let keys = [Key::UserCode(self.code), self.device, self.client];
        keys.into_iter().chain(self.ticket).collect()
    }
}

fn find(ctx: Ctx, ticket: Option<Key>, code: Digest, deed: Deed) -> Load {
    let user = Key::UserCode(code);
    Load::new(vec![user], move |rows, _| {
        let Some(Slot::Row(row)) = rows.get(&user) else {
            return ended(DeviceEnd::Unknown);
        };
        let Record::UserCode(named) = row.record() else {
            return ended(DeviceEnd::Unknown);
        };
        let found = Found {
            code,
            device: Key::Device(named.device),
            client: Key::Client(named.client),
            ticket,
        };
        Next::Load(load(ctx.clone(), deed.clone(), found, None))
    })
}

fn load(ctx: Ctx, deed: Deed, found: Found, groups: Option<Vec<Group>>) -> Load {
    Load::new(found.keys(), move |rows, mut e| {
        decide(&ctx, &deed, found, groups.as_deref(), rows, &mut e)
    })
}

fn decide(
    ctx: &Ctx,
    deed: &Deed,
    found: Found,
    groups: Option<&[Group]>,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Next {
    let present = |key: &Key| matches!(rows.get(key), Some(Slot::Row(_)));
    if found.ticket.is_some_and(|key| !present(&key)) {
        return page();
    }
    let ukey = Key::UserCode(found.code);
    let (Some(Slot::Row(user)), Some(Slot::Row(row)), Some((crow, client))) = (
        rows.get(&ukey),
        rows.get(&found.device),
        client_row(rows, &found.client),
    ) else {
        return ended(DeviceEnd::Unknown);
    };
    let Record::Device(device) = row.record() else {
        return ended(DeviceEnd::Unknown);
    };
    if client.device != DeviceGrant::Allowed || client.owner(&device.id) != device.client {
        return ended(DeviceEnd::Unknown);
    }
    if let Deed::Approve(_, grant) = deed
        && grant.device() != Some(&device.id)
    {
        return page();
    }
    let act = match deed {
        Deed::Ask(_) => Act::Ask,
        Deed::Approve((sub, auth_time, generation, session), grant) => Act::Approve {
            who: Approval {
                sub: sub.clone(),
                auth_time: *auth_time,
                generation: *generation,
                session: session.clone(),
            },
            within: device.scopes.covers(grant.scopes()) && grant.scopes().has("openid"),
        },
        Deed::Deny => Act::Deny,
    };
    let state = match kernel::decide(&device.state, act) {
        Ok(state) => state,
        Err(Refusal::Code) => return ended(DeviceEnd::Unknown),
        Err(Refusal::Scopes) => return deny(ErrorCode::ServerError),
    };
    if let Deed::Ask(who) | Deed::Approve(who, _) = deed {
        if let Some(amr) = client.unmet(who.3.as_ref()) {
            return Next::Done(Outcome::NeedAmr(amr));
        }
        let (rctx, rdeed) = (ctx.clone(), deed.clone());
        let again = move |groups| load(rctx, rdeed, found, Some(groups));
        match entry(client, who, groups, again) {
            Entry::Open => {}
            Entry::Closed => return ended(DeviceEnd::Closed),
            Entry::Ask(wait) => return Next::Subject(wait),
        }
    }
    let builder = Effect::builder(e)
        .expect(ukey, user)
        .expect(found.client, crow);
    let builder = match found.ticket {
        Some(key) => builder.consume(key),
        None => builder,
    };
    let (state, scopes, end) = match (state, deed) {
        (Some(state), Deed::Approve(_, grant)) => (state, grant.scopes(), DeviceEnd::Allowed),
        (Some(state), Deed::Deny) => (state, &device.scopes, DeviceEnd::Denied),
        (_, Deed::Ask(who)) => {
            let name = client.name().cloned();
            let ask = |ticket| {
                let (client, scopes) = (device.id.clone(), device.scopes.clone());
                let resource = device.resource.clone();
                let expires = device.expires;
                let need = NeedConsent::for_device(ticket, client, scopes, resource, expires, name);
                Outcome::NeedConsent(need)
            };
            let builder = builder.expect(found.device, row);
            let (stage, who) = (Stage::Consent, Some(who.clone()));
            return keep(ctx, builder, stage, who, found.code, ask, e);
        }
        (None, _) => return deny(ErrorCode::ServerError),
    };
    let record = Record::Device(DeviceRecord {
        offline: scopes.has(OFFLINE),
        scopes: scopes.clone(),
        state,
        ..device.clone()
    });
    let expiry = record.expiry();
    commit(
        builder.update(found.device, row, record, expiry),
        Outcome::Device(end),
    )
}

fn login(ctx: &Ctx, builder: Builder<Key, Record>, code: Digest, e: &mut impl Entropy) -> Next {
    let (reauth, now) = (Reauth::Required, ctx.now);
    let ask = |ticket| {
        let fresh = Freshness::new(reauth, now, Some(MAX_LOGIN_AGE_SECS));
        Outcome::NeedLogin(NeedLogin::new(ticket, reauth, fresh, None))
    };
    keep(ctx, builder, Stage::Login(reauth), None, code, ask, e)
}

fn keep(
    ctx: &Ctx,
    builder: Builder<Key, Record>,
    stage: Stage,
    authn: Option<Authn>,
    code: Digest,
    ask: impl FnOnce(Ticket) -> Outcome,
    e: &mut impl Entropy,
) -> Next {
    let minted = mint(e);
    let record = Record::Ticket(TicketRecord {
        stage,
        binding: ctx.binding,
        request: Requested::Device(code),
        authn,
        issued: ctx.now,
        expires: ctx.now.saturating_add(ctx.lifetimes.ticket()),
    });
    let expiry = record.expiry();
    let outcome = ask(Ticket::issued(minted.text, minted.digest));
    commit(
        builder.create(Key::Ticket(minted.digest), record, expiry),
        outcome,
    )
}
