use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Row, Rows, Secret};

use crate::access::Issued;
use crate::alg::{KeyPurpose, PublishedKey};
use crate::authorize::commit;
use crate::client::client_key;
use crate::device::{DeviceGrant, DeviceRecord};
use crate::device_approve::Approval;
use crate::device_decide::State;
use crate::device_poll::{self as kernel, Answer};
use crate::error::ErrorCode;
use crate::idtoken::Fields;
use crate::jwt_access::{self, Holder};
use crate::mint::{Minted, mint};
use crate::profile::Group;
use crate::reached::{Seen, needed, seen, stale};
use crate::record::{ClientRecord, Key, Record};
use crate::resource::Named;
use crate::scope_claims::ScopeClaims;
use crate::step::{Load, Next, Outcome, Step};
use crate::subject::SubjectWait;
use crate::token::{
    Ctx, Granted, Prepared, authenticated, deny, give, grant_row, reused, signed, spend_refused,
};

#[derive(Clone)]
pub(crate) struct Poll {
    code: Option<Digest>,
    resource: Named,
}

impl Poll {
    pub(crate) fn new(code: &str, resource: Named) -> Self {
        let code = Secret::<32>::from_b64url(code).ok();
        Self {
            code: code.map(|secret| secret.digest()),
            resource,
        }
    }
}

struct Approved<'a> {
    client: &'a Row<Record>,
    registered: &'a ClientRecord,
    key: Key,
    row: &'a Row<Record>,
    device: &'a DeviceRecord,
    who: &'a Approval,
}

pub(crate) fn first(ctx: &Ctx, poll: &Poll) -> Load {
    beginning(ctx, poll, None)
}

fn beginning(ctx: &Ctx, poll: &Poll, reached: Option<Key>) -> Load {
    let (rctx, rpoll) = (ctx.clone(), poll.clone());
    let mut keys = keys(ctx, poll);
    keys.extend(reached);
    Load::new(keys, move |rows, mut e| {
        attempt(&rctx, &rpoll, reached, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn keys(ctx: &Ctx, poll: &Poll) -> Vec<Key> {
    let mut keys = spending(ctx, poll);
    keys.extend(poll.resource.key());
    keys
}

fn spending(ctx: &Ctx, poll: &Poll) -> Vec<Key> {
    let mut keys = vec![client_key(ctx.creds.id())];
    keys.extend(poll.code.map(Key::Device));
    keys
}

fn approved<'a>(
    ctx: &Ctx,
    poll: &Poll,
    rows: &'a Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Approved<'a>, Next> {
    let id = ctx.creds.id();
    let (client, registered) = authenticated(ctx, id, rows)?;
    if registered.device != DeviceGrant::Allowed {
        return Err(deny(ErrorCode::UnauthorizedClient));
    }
    let key = Key::Device(poll.code.ok_or_else(|| deny(ErrorCode::InvalidGrant))?);
    let row = grant_row(rows, &key)?;
    let owner = registered.owner(id);
    let device = match row.record() {
        Record::Device(device) => device,
        Record::CodeSpent(spent) => {
            let (rctx, rpoll) = (ctx.clone(), poll.clone());
            let restart = Arc::new(move || first(&rctx, &rpoll));
            return Err(reused(ctx, &owner, (key, row), spent, restart));
        }
        _ => return Err(deny(ErrorCode::ServerError)),
    };
    let (own, expires) = (device.client == owner, device.expires.secs());
    let (code, pace) = match kernel::poll(own, expires, &device.state, ctx.now.secs()) {
        Answer::Approved(who) => {
            return Ok(Approved {
                client,
                registered,
                key,
                row,
                device,
                who,
            });
        }
        Answer::Unknown => return Err(deny(ErrorCode::InvalidGrant)),
        Answer::Expired => return Err(deny(ErrorCode::ExpiredToken)),
        Answer::Denied => return Err(deny(ErrorCode::AccessDenied)),
        Answer::Pending(pace) => (ErrorCode::AuthorizationPending, pace),
        Answer::SlowDown(pace) => (ErrorCode::SlowDown, pace),
    };
    let record = Record::Device(DeviceRecord {
        state: State::Pending(pace),
        ..device.clone()
    });
    let expiry = record.expiry();
    let builder = Effect::builder(e)
        .expect(client_key(id), client)
        .update(key, row, record, expiry);
    Err(commit(builder, Outcome::Respond(code.response())))
}

fn attempt(
    ctx: &Ctx,
    poll: &Poll,
    reached: Option<Key>,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Next, Next> {
    let found = approved(ctx, poll, rows, e)?;
    let (registered, device) = (found.registered, found.device);
    if let Some(resource) = poll.resource.left_out(device.resource.as_ref()) {
        let poll = Poll {
            resource,
            ..poll.clone()
        };
        return Ok(Next::Load(first(ctx, &poll)));
    }
    let needed = needed(registered, &found.who.sub);
    if reached.is_none() && needed.is_some() {
        return Ok(Next::Load(beginning(ctx, poll, needed)));
    }
    let seen = reached.map(|key| seen(rows, key)).transpose()?;
    let audience = poll
        .resource
        .kept(device.resource.as_ref(), rows, registered, &device.scopes)
        .map_err(deny)?
        .map(|admitted| admitted.audience);
    let (minted, refresh) = (mint(e), mint(e));
    let key = ctx
        .keys
        .choose(KeyPurpose::IdToken, registered.id_token_alg(), ctx.now)
        .ok_or_else(|| deny(ErrorCode::ServerError))?
        .clone();
    let (ctx, poll) = (ctx.clone(), poll.clone());
    let role = registered.role_claim().cloned();
    let (who, scopes, owner) = (found.who.clone(), device.scopes.clone(), device.client);
    Ok(Next::Subject(SubjectWait::new(
        who.sub.clone(),
        move |state| match state.filter(|state| state.admits(who.generation)) {
            Some(state) => {
                let holder = Holder {
                    client: ctx.creds.id(),
                    owner,
                    sub: &who.sub,
                    scopes: &scopes,
                    profile: &state.profile,
                };
                let (rctx, rwho) = (ctx.clone(), who.clone());
                let account = ScopeClaims::of(&scopes, &state.profile, role.as_ref());
                let told = (account, state.profile.groups().to_vec());
                jwt_access::issue(&ctx, minted, &holder, audience, move |access| {
                    let issued = (access, refresh);
                    sign(&rctx, (&poll, seen), &rwho, &key, issued, told)
                })
            }
            None => Step::Load(Load::new(spending(&ctx, &poll), move |rows, mut e| {
                refusal(&ctx, &poll, rows, &mut e).unwrap_or_else(|next| next)
            })),
        },
    )))
}

fn sign(
    ctx: &Ctx,
    (poll, seen): (&Poll, Option<Seen>),
    who: &Approval,
    key: &PublishedKey,
    (access, refresh): (Issued, Minted),
    (account, groups): (ScopeClaims, Vec<Group>),
) -> Step {
    let text = access.text.clone();
    let fields = Fields {
        issuer: &ctx.issuer,
        sub: who.sub.as_str(),
        client: ctx.creds.id().as_str(),
        nonce: None,
        auth_time: who.auth_time,
        now: ctx.now,
        life: ctx.lifetimes.id_token(),
        access_token: &text,
        session: who.session.as_ref(),
        account,
    };
    let (rctx, rpoll) = (ctx.clone(), poll.clone());
    signed(ctx, key, fields, move |id_token| {
        let prepared = Prepared {
            access,
            refresh,
            id_token,
            groups,
        };
        Step::Load(settling(&rctx, &rpoll, &prepared, seen))
    })
}

fn refusal(
    ctx: &Ctx,
    poll: &Poll,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Next, Next> {
    let found = approved(ctx, poll, rows, e)?;
    let (code, device) = ((found.key, found.row), found.device);
    let ends = (device.client, device.expires);
    Ok(spend_refused(ctx, found.client, code, ends, e))
}

fn settling(ctx: &Ctx, poll: &Poll, prepared: &Prepared, seen: Option<Seen>) -> Load {
    let (ctx, poll, prepared) = (ctx.clone(), poll.clone(), prepared.clone());
    let mut keys = keys(&ctx, &poll);
    keys.extend(seen.map(|seen| seen.key));
    Load::new(keys, move |rows, mut e| {
        settle(&ctx, &poll, &prepared, seen, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn settle(
    ctx: &Ctx,
    poll: &Poll,
    prepared: &Prepared,
    seen: Option<Seen>,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Result<Next, Next> {
    let found = approved(ctx, poll, rows, e)?;
    let (registered, device) = (found.registered, found.device);
    if stale(registered, &found.who.sub, seen, rows)? {
        return Ok(Next::Load(first(ctx, poll)));
    }
    let session = found.who.session.as_ref();
    if !registered.admits(&prepared.groups) || registered.unmet(session).is_some() {
        return refusal(ctx, poll, rows, e);
    }
    let admitted = poll
        .resource
        .kept(device.resource.as_ref(), rows, registered, &device.scopes)
        .map_err(deny)?;
    let granted = Granted {
        key: found.key,
        row: found.row,
        who: found.who.clone(),
        scopes: &device.scopes,
        resource: device.resource.as_ref(),
        offline: device.offline,
        kept: device.expires,
        reached: None,
    };
    let client = (found.client, registered);
    give(ctx, client, granted, admitted.as_ref(), prepared, rows, e)
}
