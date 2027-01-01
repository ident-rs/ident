use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Row, Rows, Secret, Slot};

use crate::access::Issued;
use crate::alg::{KeyPurpose, PublishedKey};
use crate::authorize::commit;
use crate::client::client_key;
use crate::error::ErrorCode;
use crate::idtoken::Fields;
use crate::jwt_access::{self, Holder};
use crate::mint::{Minted, mint};
use crate::names::{ClientId, Scopes};
use crate::profile::Group;
use crate::record::{ClientRecord, Key, Record, RefreshRecord, SpentRecord, Tombstone};
use crate::resource::Named;
use crate::respond;
use crate::scope_claims::ScopeClaims;
use crate::step::{Load, Next, Outcome, Step};
use crate::subject::SubjectWait;
use crate::token::{Body, Ctx, authenticated, deny, grant_row, scope_text, signed};
use http::StatusCode;

/// Bounds the walk of a replay.
pub const MAX_ROTATIONS: u32 = 1_024;

#[derive(Clone)]
pub(crate) struct Rotation {
    pub(crate) client: ClientId,
    pub(crate) token: Option<Minted>,
    pub(crate) scope: Option<String>,
    pub(crate) resource: Named,
}

impl Rotation {
    pub(crate) fn new(client: ClientId, token: &str, scope: Option<&str>, resource: Named) -> Self {
        Self {
            client,
            token: Secret::<32>::from_b64url(token).ok().map(|secret| Minted {
                text: token.to_owned(),
                digest: secret.digest(),
            }),
            scope: scope.map(str::to_owned),
            resource,
        }
    }
}

pub(crate) type Restart = Arc<dyn Fn() -> Load + Send + Sync>;

fn keys(rq: &Rotation) -> Vec<Key> {
    let mut keys = ending(rq);
    keys.extend(rq.resource.key());
    keys
}

fn ending(rq: &Rotation) -> Vec<Key> {
    let mut keys = vec![client_key(&rq.client)];
    keys.extend(rq.token.as_ref().map(|token| Key::Refresh(token.digest)));
    keys
}

pub(crate) fn first(ctx: &Ctx, rq: &Rotation) -> Load {
    let (ctx, rq) = (ctx.clone(), rq.clone());
    Load::new(keys(&rq), move |rows, mut e| {
        attempt(&ctx, &rq, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn presented(rq: &Rotation) -> Result<&Minted, Next> {
    rq.token
        .as_ref()
        .ok_or_else(|| deny(ErrorCode::InvalidGrant))
}

fn held<'a>(
    ctx: &Ctx,
    rq: &Rotation,
    client: &ClientRecord,
    rows: &'a Rows<Key, Record>,
) -> Result<(Digest, &'a Row<Record>, &'a RefreshRecord), Next> {
    let owner = client.owner(&rq.client);
    let digest = presented(rq)?.digest;
    let row = grant_row(rows, &Key::Refresh(digest))?;
    match row.record() {
        Record::Refresh(token)
            if token.client == owner
                && token.deadline > ctx.now
                && (token.rotation < MAX_ROTATIONS || !client.rotates()) =>
        {
            Ok((digest, row, token))
        }
        Record::Tombstone(t) if *t.client() == owner && t.expires() > ctx.now.secs() => {
            Err(replay(ctx, rq, digest, row, *t))
        }
        Record::Refresh(_) | Record::Tombstone(_) => Err(deny(ErrorCode::InvalidGrant)),
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

/// RFC 6749 6.
fn narrowed(
    rq: &Rotation,
    token: &RefreshRecord,
    rows: &Rows<Key, Record>,
) -> Result<Scopes, Next> {
    let Some(text) = &rq.scope else {
        return Ok(token.scopes.clone());
    };
    let asked = Scopes::parse(text).map_err(|_| deny(ErrorCode::InvalidScope))?;
    rq.resource
        .known(rows, &asked)
        .filter(|asked| asked.has("openid") && token.scopes.covers(asked))
        .ok_or_else(|| deny(ErrorCode::InvalidScope))
}

fn entitled<'a>(
    ctx: &Ctx,
    client: &ClientId,
    rows: &'a Rows<Key, Record>,
) -> Result<(&'a Row<Record>, &'a ClientRecord), Next> {
    let (row, registered) = authenticated(ctx, client, rows)?;
    if registered.may_refresh() {
        Ok((row, registered))
    } else {
        Err(deny(ErrorCode::UnauthorizedClient))
    }
}

fn attempt(
    ctx: &Ctx,
    rq: &Rotation,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let (_, client) = entitled(ctx, &rq.client, rows)?;
    let (_, _, token) = held(ctx, rq, client, rows)?;
    if let Some(resource) = rq.resource.left_out(token.resource.as_ref()) {
        let rq = Rotation {
            resource,
            ..rq.clone()
        };
        return Ok(Next::Load(first(ctx, &rq)));
    }
    let token = token.clone();
    let scopes = narrowed(rq, &token, rows)?;
    let audience = rq
        .resource
        .kept(token.resource.as_ref(), rows, client, &scopes)
        .map_err(deny)?
        .map(|admitted| admitted.audience);
    let mut e = e;
    let access = mint(&mut e);
    let refresh = if client.rotates() {
        mint(&mut e)
    } else {
        presented(rq)?.clone()
    };
    let signing = ctx
        .keys
        .choose(KeyPurpose::IdToken, client.id_token_alg(), ctx.now)
        .ok_or_else(|| deny(ErrorCode::ServerError))?
        .clone();
    let (ctx, rq, role) = (ctx.clone(), rq.clone(), client.role_claim().cloned());
    let (sub, generation) = (token.sub.clone(), token.generation);
    let last = client.rotates().then_some(Key::Access(token.access));
    Ok(Next::Subject(SubjectWait::new(
        sub,
        move |state| match state.filter(|state| state.admits(generation)) {
            Some(state) => {
                let holder = Holder {
                    client: &rq.client,
                    owner: token.client,
                    sub: &token.sub,
                    scopes: &scopes,
                    profile: &state.profile,
                };
                let (rctx, rrq, rtoken) = (ctx.clone(), rq.clone(), token.clone());
                let account = ScopeClaims::of(&scopes, &state.profile, role.as_ref());
                let groups = state.profile.groups().to_vec();
                jwt_access::issue(&ctx, access, &holder, audience, move |access| {
                    sign(
                        &rctx,
                        &rrq,
                        &rtoken,
                        &signing,
                        (access, refresh),
                        account,
                        groups,
                    )
                })
            }
            None => Step::Load(refused(&ctx, &rq, last)),
        },
    )))
}

#[derive(Clone)]
struct Prepared {
    access: Issued,
    refresh: Digest,
    body: Vec<u8>,
    groups: Vec<Group>,
}

fn sign(
    ctx: &Ctx,
    rq: &Rotation,
    token: &RefreshRecord,
    signing: &PublishedKey,
    issued: (Issued, Minted),
    account: ScopeClaims,
    groups: Vec<Group>,
) -> Step {
    let (issued, refresh) = issued;
    let (scope, access_token) = (scope_text(issued.scopes()), issued.text.clone());
    let fields = Fields {
        issuer: &ctx.issuer,
        sub: token.sub.as_str(),
        client: rq.client.as_str(),
        nonce: None,
        auth_time: token.auth_time,
        now: ctx.now,
        life: ctx.lifetimes.id_token(),
        access_token: &access_token,
        session: token.session.as_ref(),
        account,
    };
    let (rctx, rrq, expires_in) = (ctx.clone(), rq.clone(), ctx.lifetimes.access_token());
    let rotates = rq.token.as_ref().map(|old| old.digest) != Some(refresh.digest);
    let last = rotates.then_some(Key::Access(token.access));
    signed(ctx, signing, fields, move |id_token| {
        let body = respond::serialized(&Body {
            access_token: &issued.text,
            token_type: "Bearer",
            expires_in,
            scope: &scope,
            refresh_token: Some(&refresh.text),
            id_token: &id_token,
        });
        let body = match body {
            Ok(body) => body,
            Err(failure) => return Step::Done(Outcome::Respond(failure)),
        };
        let prepared = Prepared {
            access: issued,
            refresh: refresh.digest,
            body,
            groups,
        };
        let mut keys = keys(&rrq);
        keys.extend(last);
        Step::Load(Load::new(keys, move |rows, mut e| {
            settle(&rctx, &rrq, &prepared, rows, &mut e).unwrap_or_else(|next| next)
        }))
    })
}

fn refused(ctx: &Ctx, rq: &Rotation, last: Option<Key>) -> Load {
    let (ctx, rq) = (ctx.clone(), rq.clone());
    let mut keys = ending(&rq);
    keys.extend(last);
    Load::new(keys, move |rows, mut e| {
        refusal(&ctx, &rq, rows, &mut e).unwrap_or_else(|next| next)
    })
}

fn refusal(
    ctx: &Ctx,
    rq: &Rotation,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let mut e = e;
    let (client, registered) = entitled(ctx, &rq.client, rows)?;
    let (digest, row, token) = held(ctx, rq, registered, rows)?;
    let ended = Record::Tombstone(Tombstone::new(token.client, digest, token.deadline.secs()));
    let expiry = ended.expiry();
    let builder = Effect::builder(&mut e)
        .expect(client_key(&rq.client), client)
        .update(Key::Refresh(digest), row, ended, expiry);
    let builder = match rows.get(&Key::Access(token.access)) {
        Some(_) => removing(rows, token.access, builder)?,
        None => builder,
    };
    Ok(commit(
        builder,
        Outcome::Respond(ErrorCode::InvalidGrant.response()),
    ))
}

fn settle(
    ctx: &Ctx,
    rq: &Rotation,
    prepared: &Prepared,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let mut e = e;
    let (client, registered) = entitled(ctx, &rq.client, rows)?;
    let (digest, row, token) = held(ctx, rq, registered, rows)?;
    if !registered.admits(&prepared.groups) || registered.unmet(token.session.as_ref()).is_some() {
        return refusal(ctx, rq, rows, e);
    }
    let scopes = narrowed(rq, token, rows)?;
    let admitted = rq
        .resource
        .kept(token.resource.as_ref(), rows, registered, &scopes)
        .map_err(deny)?;
    let builder = Effect::builder(&mut e).expect(client_key(&rq.client), client);
    let builder = if prepared.refresh == digest {
        builder.expect(Key::Refresh(digest), row)
    } else {
        let spent = Record::Tombstone(Tombstone::new(
            token.client,
            prepared.refresh,
            token.deadline.secs(),
        ));
        let spent_expiry = spent.expiry();
        let successor = Record::Refresh(RefreshRecord {
            rotation: token.rotation.saturating_add(1),
            access: prepared.access.digest,
            ..token.clone()
        });
        let successor_expiry = successor.expiry();
        let builder = builder
            .update(Key::Refresh(digest), row, spent, spent_expiry)
            .create(Key::Refresh(prepared.refresh), successor, successor_expiry);
        removing(rows, token.access, builder)?
    };
    let builder = prepared
        .access
        .settled(builder, admitted.as_ref())
        .map_err(deny)?;
    Ok(commit(
        builder,
        Outcome::Respond(respond::json(StatusCode::OK, prepared.body.clone())),
    ))
}

#[derive(Clone)]
struct Walk {
    ctx: Ctx,
    client: ClientId,
    owner: Digest,
    restart: Restart,
    start: (Key, Row<Record>),
    named: Digest,
    exchange: Option<Digest>,
    read: Vec<(Key, Row<Record>)>,
    hops: u32,
}

#[derive(Clone)]
enum End {
    Live(Digest, Row<Record>),
    Final(Digest, Row<Record>),
}

/// RFC 9700 4.14.2.
fn replay(
    ctx: &Ctx,
    rq: &Rotation,
    digest: Digest,
    row: &Row<Record>,
    tombstone: Tombstone,
) -> Next {
    if *tombstone.successor() == digest {
        return deny(ErrorCode::InvalidGrant);
    }
    let (rctx, rrq) = (ctx.clone(), rq.clone());
    let restart: Restart = Arc::new(move || first(&rctx, &rrq));
    walk(Walk {
        ctx: ctx.clone(),
        client: rq.client.clone(),
        owner: *tombstone.client(),
        restart,
        start: (Key::Refresh(digest), row.clone()),
        named: *tombstone.successor(),
        exchange: None,
        read: Vec::new(),
        hops: 0,
    })
}

/// RFC 6749 4.1.2.
pub(crate) fn end_family_of_code(
    ctx: &Ctx,
    (client, owner): (&ClientId, Digest),
    restart: Restart,
    code: (Key, &Row<Record>),
    named: Digest,
    access: Option<Digest>,
) -> Next {
    walk(Walk {
        ctx: ctx.clone(),
        client: client.clone(),
        owner,
        restart,
        start: (code.0, code.1.clone()),
        named,
        exchange: access,
        read: Vec::new(),
        hops: 0,
    })
}

fn walk(w: Walk) -> Next {
    if w.hops >= MAX_ROTATIONS {
        return deny(ErrorCode::ServerError);
    }
    let next = w
        .read
        .last()
        .map_or(w.named, |(key, row)| match (key, row.record()) {
            (_, Record::Tombstone(t)) => *t.successor(),
            _ => w.named,
        });
    Next::Load(Load::new(vec![Key::Refresh(next)], move |rows, _| {
        hop(&w, next, rows).unwrap_or_else(|refusal| refusal)
    }))
}

fn hop(w: &Walk, at: Digest, rows: &Rows<Key, Record>) -> Result<Next, Next> {
    let row = grant_row(rows, &Key::Refresh(at))?;
    let mut next = w.clone();
    next.hops += 1;
    Ok(match row.record() {
        Record::Tombstone(t) if *t.client() == w.owner => {
            if *t.successor() == at {
                conclude(&next, End::Final(at, row.clone()))
            } else {
                next.read.push((Key::Refresh(at), row.clone()));
                walk(next)
            }
        }
        Record::Refresh(r) if r.client == w.owner => {
            if r.deadline > w.ctx.now {
                conclude(&next, End::Live(at, row.clone()))
            } else {
                deny(ErrorCode::InvalidGrant)
            }
        }
        _ => deny(ErrorCode::ServerError),
    })
}

fn conclude(w: &Walk, end: End) -> Next {
    let (end_key, end_row) = match &end {
        End::Live(d, row) | End::Final(d, row) => (Key::Refresh(*d), row),
    };
    if let End::Final(f, _) = &end
        && w.exchange.is_none()
        && w.named == *f
    {
        return deny(ErrorCode::InvalidGrant);
    }
    let mut keys = vec![client_key(&w.client), w.start.0, end_key];
    if let Record::Refresh(r) = end_row.record() {
        keys.push(Key::Access(r.access));
    }
    if let Some(a) = w.exchange {
        keys.push(Key::Access(a));
    }
    keys.dedup();
    let w = w.clone();
    Next::Load(Load::new(keys, move |rows, mut e| {
        finish(&w, &end, rows, &mut e).unwrap_or_else(|next| next)
    }))
}

fn same(rows: &Rows<Key, Record>, key: &Key, seen: &Row<Record>) -> Result<bool, Next> {
    match rows.get(key) {
        Some(Slot::Row(row)) => Ok(row == seen),
        Some(Slot::Absent) => Ok(false),
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

pub(crate) fn removing(
    rows: &Rows<Key, Record>,
    digest: Digest,
    builder: ident_base::Builder<Key, Record>,
) -> Result<ident_base::Builder<Key, Record>, Next> {
    let key = Key::Access(digest);
    match rows.get(&key) {
        Some(Slot::Row(row)) => Ok(builder.delete(key, row)),
        Some(Slot::Absent) => Ok(builder.expect_absent(key)),
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

fn finish(
    w: &Walk,
    end: &End,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Next, Next> {
    let mut e = e;
    let (client, _) = match w.start.0 {
        Key::Refresh(_) => entitled(&w.ctx, &w.client, rows),
        _ => authenticated(&w.ctx, &w.client, rows),
    }?;
    let (end_digest, end_row) = match end {
        End::Live(d, row) | End::Final(d, row) => (*d, row),
    };
    let end_key = Key::Refresh(end_digest);
    if !same(rows, &w.start.0, &w.start.1)? || !same(rows, &end_key, end_row)? {
        return Ok(Next::Load((w.restart)()));
    }
    let (Some(Slot::Row(start)), Some(Slot::Row(last))) =
        (rows.get(&w.start.0), rows.get(&end_key))
    else {
        return Err(deny(ErrorCode::ServerError));
    };
    let mut builder = Effect::builder(&mut e).expect(client_key(&w.client), client);
    let mut wrote = false;
    let live = match end {
        End::Live(..) => match last.record() {
            Record::Refresh(r) => Some(r),
            _ => return Err(deny(ErrorCode::ServerError)),
        },
        End::Final(..) => None,
    };
    let renamed = match (start.record(), live) {
        (Record::Tombstone(t), _) => {
            Record::Tombstone(Tombstone::new(*t.client(), end_digest, t.expires()))
        }
        (Record::CodeSpent(s), _) => Record::CodeSpent(SpentRecord {
            successor: Some(end_digest),
            ..s.clone()
        }),
        _ => return Err(deny(ErrorCode::ServerError)),
    };
    let named_already = match start.record() {
        Record::Tombstone(t) => *t.successor() == end_digest,
        Record::CodeSpent(s) => s.successor == Some(end_digest),
        _ => false,
    };
    if named_already {
        builder = builder.expect(w.start.0, start);
    } else {
        let expiry = renamed.expiry();
        builder = builder.update(w.start.0, start, renamed, expiry);
        wrote = true;
    }
    match live {
        Some(r) => {
            let ended = Record::Tombstone(Tombstone::new(r.client, end_digest, r.deadline.secs()));
            let expiry = ended.expiry();
            builder = builder.update(end_key, last, ended, expiry);
            builder = removing(rows, r.access, builder)?;
            wrote = true;
        }
        None => builder = builder.expect(end_key, last),
    }
    if let Some(a) = w.exchange
        && live.is_none_or(|r| r.access != a)
    {
        wrote |= matches!(rows.get(&Key::Access(a)), Some(Slot::Row(_)));
        builder = removing(rows, a, builder)?;
    }
    if !wrote {
        return Ok(deny(ErrorCode::InvalidGrant));
    }
    Ok(commit(
        builder,
        Outcome::Respond(ErrorCode::InvalidGrant.response()),
    ))
}

#[cfg(test)]
mod tests {
    use http::header::CONTENT_TYPE;
    use http::{Method, Request};
    use ident_base::{Digest, Row, Rows, Secret, UnixTime, Version, b64url_encode};
    use ident_testkit::Same;

    use super::*;
    use crate::client::client_digest;
    use crate::fixture::{
        GENERATION, NOW, Result, Rig, active, answered, profile, resume, row, shape,
    };
    use crate::names::Subject;
    use crate::record::{AccessRecord, Refresh};

    const ID: &str = "pub";

    fn digest(n: u8) -> Digest {
        Secret::<32>::new([n; 32]).digest()
    }

    fn rig() -> Result<Rig> {
        let mut rig = Rig::new()?;
        rig.client(ID, None, Refresh::Allowed)?;
        Ok(rig)
    }

    fn owner() -> Result<Digest> {
        Ok(client_digest(&ClientId::parse(ID)?))
    }

    fn post(body: String) -> Result<Request<Vec<u8>>> {
        Ok(Request::builder()
            .method(Method::POST)
            .uri("https://op.example/token")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body.into_bytes())?)
    }

    fn rotation_request() -> Result<Request<Vec<u8>>> {
        post(format!(
            "grant_type=refresh_token&client_id={ID}&refresh_token={}",
            b64url_encode(&[9; 32])
        ))
    }

    fn code_request() -> Result<Request<Vec<u8>>> {
        post(format!(
            "grant_type=authorization_code&client_id={ID}&code={}&redirect_uri={}&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            b64url_encode(&[5; 32]),
            crate::fixture::CB
        ))
    }

    fn rows(entries: Vec<(Key, Option<Row<Record>>)>) -> Rows<Key, Record> {
        let mut rows = Rows::new();
        for (key, row) in entries {
            rows.insert(key, row);
        }
        rows
    }

    fn load_keys(step: &Step) -> Result<Vec<Key>> {
        let Step::Load(load) = step else {
            return Err(format!("not a load: {step:?}").into());
        };
        Ok(load.keys().to_vec())
    }

    fn refresh_record(client: Digest, deadline: u64) -> Result<Record> {
        Ok(Record::Refresh(RefreshRecord {
            client,
            sub: Subject::parse("alice")?,
            auth_time: NOW,
            generation: GENERATION,
            session: None,
            scopes: Scopes::parse("openid offline_access")?,
            resource: None,
            deadline: UnixTime::new(deadline),
            access: digest(6),
            rotation: 1,
        }))
    }

    fn invalid_grant() -> crate::fixture::Shape {
        shape(&ErrorCode::InvalidGrant.response())
    }

    fn first_step(rig: &Rig, held: Record) -> Result<Step> {
        let step = rig.provider.token(&rotation_request()?, NOW);
        resume(
            step,
            rows(vec![
                (client_key(&ClientId::parse(ID)?), Some(rig.client_row(ID)?)),
                (Key::Refresh(digest(9)), Some(row(held))),
            ]),
            &mut Same(7),
        )
    }

    fn walking(rig: &Rig, expires: u64) -> Result<Step> {
        first_step(
            rig,
            Record::Tombstone(Tombstone::new(owner()?, digest(8), expires)),
        )
    }

    #[test]
    fn a_token_is_rotated_before_its_deadline_and_refused_at_it() -> Result {
        let rig = rig()?;
        for (deadline, live) in [
            (NOW.secs() + 1, true),
            (NOW.secs(), false),
            (NOW.secs() - 1, false),
        ] {
            let step = first_step(&rig, refresh_record(owner()?, deadline)?)?;
            if live {
                let Step::Subject(wait) = step else {
                    return Err(format!("not a subject wait: {step:?}").into());
                };
                assert_eq!(wait.subject(), &Subject::parse("alice")?);
                assert!(matches!(wait.resume(Some(active()?)), Step::Sign(_)));
            } else {
                assert_eq!(answered(step)?, invalid_grant(), "{deadline}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_tombstone_is_replayed_before_its_expiry_and_refused_at_it() -> Result {
        let rig = rig()?;
        let step = walking(&rig, NOW.secs() + 1)?;
        assert_eq!(load_keys(&step)?, vec![Key::Refresh(digest(8))]);
        let step = walking(&rig, NOW.secs())?;
        assert_eq!(answered(step)?, invalid_grant());
        Ok(())
    }

    #[test]
    fn a_hop_reads_a_live_token_of_the_client_before_its_deadline_and_a_row_of_another_client_is_a_server_error()
    -> Result {
        let rig = rig()?;
        let hop = |held: Record| -> Result<Step> {
            let step = walking(&rig, NOW.secs() + 10)?;
            resume(
                step,
                rows(vec![(Key::Refresh(digest(8)), Some(row(held)))]),
                &mut Same(7),
            )
        };
        let step = hop(refresh_record(owner()?, NOW.secs() + 1)?)?;
        assert_eq!(
            load_keys(&step)?,
            vec![
                client_key(&ClientId::parse(ID)?),
                Key::Refresh(digest(9)),
                Key::Refresh(digest(8)),
                Key::Access(digest(6)),
            ]
        );
        let step = hop(refresh_record(owner()?, NOW.secs())?)?;
        assert_eq!(answered(step)?, invalid_grant());
        let step = hop(refresh_record(digest(3), NOW.secs() + 1)?)?;
        assert_eq!(answered(step)?, shape(&ErrorCode::ServerError.response()));
        Ok(())
    }

    fn concluding(rig: &Rig) -> Result<Step> {
        let step = walking(rig, NOW.secs() + 10)?;
        resume(
            step,
            rows(vec![(
                Key::Refresh(digest(8)),
                Some(row(refresh_record(owner()?, NOW.secs() + 10)?)),
            )]),
            &mut Same(7),
        )
    }

    #[test]
    fn a_decision_commits_on_unchanged_rows_and_restarts_when_the_start_or_the_end_changed_or_went()
    -> Result {
        let rig = rig()?;
        let id = ClientId::parse(ID)?;
        let start = Record::Tombstone(Tombstone::new(owner()?, digest(8), NOW.secs() + 10));
        let end = refresh_record(owner()?, NOW.secs() + 10)?;
        let decide = |start_version: u64, end_row: Option<Row<Record>>| -> Result<Step> {
            resume(
                concluding(&rig)?,
                rows(vec![
                    (client_key(&id), Some(rig.client_row(ID)?)),
                    (
                        Key::Refresh(digest(9)),
                        Some(Row::new(start.clone(), Version::new(start_version))),
                    ),
                    (Key::Refresh(digest(8)), end_row),
                    (Key::Access(digest(6)), None),
                ]),
                &mut Same(7),
            )
        };
        let Step::Commit(commit) = decide(1, Some(row(end.clone())))? else {
            return Err("not a commit".into());
        };
        let puts: Vec<_> = commit.effect().puts().map(|(k, _, _)| *k).collect();
        assert_eq!(puts, vec![Key::Refresh(digest(8))]);
        let restart = vec![client_key(&id), Key::Refresh(digest(9))];
        let step = decide(2, Some(row(end.clone())))?;
        assert_eq!(load_keys(&step)?, restart);
        let step = decide(1, Some(Row::new(end, Version::new(2))))?;
        assert_eq!(load_keys(&step)?, restart);
        let step = decide(1, None)?;
        assert_eq!(load_keys(&step)?, restart);
        Ok(())
    }

    #[test]
    fn a_replayed_code_whose_family_is_ended_still_deletes_the_access_token_it_issued() -> Result {
        let rig = rig()?;
        let id = ClientId::parse(ID)?;
        let code = Key::Code(digest(5));
        let spent = row(Record::CodeSpent(SpentRecord {
            client: owner()?,
            access: Some(digest(6)),
            successor: Some(digest(8)),
            expires: NOW.saturating_add(10),
        }));
        let walk = || -> Result<Step> {
            let step = rig.provider.token(&code_request()?, NOW);
            let step = resume(
                step,
                rows(vec![
                    (client_key(&id), Some(rig.client_row(ID)?)),
                    (code, Some(spent.clone())),
                ]),
                &mut Same(7),
            )?;
            resume(
                step,
                rows(vec![(
                    Key::Refresh(digest(8)),
                    Some(row(Record::Tombstone(Tombstone::new(
                        owner()?,
                        digest(8),
                        NOW.secs() + 10,
                    )))),
                )]),
                &mut Same(7),
            )
        };
        let access = row(Record::Access(AccessRecord {
            client: owner()?,
            owner: owner()?,
            sub: Subject::parse("alice")?,
            scopes: Scopes::parse("openid")?,
            profile: profile()?,
            expires: NOW.saturating_add(10),
        }));
        let decide = |held: Option<Row<Record>>| -> Result<Step> {
            resume(
                walk()?,
                rows(vec![
                    (client_key(&id), Some(rig.client_row(ID)?)),
                    (code, Some(spent.clone())),
                    (
                        Key::Refresh(digest(8)),
                        Some(row(Record::Tombstone(Tombstone::new(
                            owner()?,
                            digest(8),
                            NOW.secs() + 10,
                        )))),
                    ),
                    (Key::Access(digest(6)), held),
                ]),
                &mut Same(7),
            )
        };
        let Step::Commit(commit) = decide(Some(access))? else {
            return Err("not a commit".into());
        };
        assert_eq!(commit.effect().puts().count(), 0);
        let deletes: Vec<_> = commit.effect().deletes().copied().collect();
        assert_eq!(deletes, vec![Key::Access(digest(6))]);
        assert_eq!(answered(decide(None)?)?, invalid_grant());
        Ok(())
    }
}
