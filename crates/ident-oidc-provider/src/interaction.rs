use core::fmt;

use http::StatusCode;
use ident_base::{BrowserBinding, Digest, Entropy, Rows, Slot, UnixTime};

use crate::authorize::{
    Authn, Ctx, Entry, Freshness, OFFLINE, Seen, ask, client_row, closed, consent_key, entry,
    granted, issue, page, refuse, refuse_closed, remembered, same_session,
};
use crate::client::client_key;
use crate::device_approve;
use crate::error::Error;
use crate::error::ErrorCode;
use crate::names::{ClientId, Scopes, Subject, Ticket};
use crate::profile::{Acr, Amr, Group, Sid};
use crate::provider::Provider;
use crate::record::{ConsentRecord, Key, Reauth, Record, Request, Requested, Session, Stage};
use crate::step::{Load, Next, Outcome, Step};
use crate::subject::Generation;
use crate::token::deny;

pub struct Browser {
    binding: BrowserBinding,
    authn: Option<AuthnClaim>,
}

impl Browser {
    pub const fn new(binding: BrowserBinding, authn: Option<AuthnClaim>) -> Self {
        Self { binding, authn }
    }

    pub(crate) fn digest(&self) -> Digest {
        self.binding.digest()
    }

    pub(crate) fn authn_at(&self, now: UnixTime) -> Option<Authn> {
        self.authn
            .as_ref()
            .filter(|claim| claim.auth_time <= now)
            .map(AuthnClaim::authn)
    }
}

impl fmt::Debug for Browser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Browser")
            .field("authn", &self.authn.is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct AuthnClaim {
    sub: Subject,
    auth_time: UnixTime,
    generation: Generation,
    session: Option<Session>,
}

impl AuthnClaim {
    /// Nothing here checks a credential: the host makes one only when a check has settled.
    pub const fn new(sub: Subject, auth_time: UnixTime, generation: Generation) -> Self {
        Self {
            sub,
            auth_time,
            generation,
            session: None,
        }
    }

    pub fn with_session(mut self, sid: Sid, acr: Acr, amr: Vec<Amr>) -> Result<Self, Error> {
        self.session = Some(Session::new(sid, acr, amr)?);
        Ok(self)
    }

    pub(crate) fn authn(&self) -> Authn {
        (
            self.sub.clone(),
            self.auth_time,
            self.generation,
            self.session.clone(),
        )
    }
}

impl fmt::Debug for AuthnClaim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthnClaim")
            .field("auth_time", &self.auth_time)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct Grant {
    scopes: Scopes,
    remember: Option<UnixTime>,
    device: Option<ClientId>,
}

impl Grant {
    pub const fn new(scopes: Scopes, remember: Option<UnixTime>) -> Self {
        Self {
            scopes,
            remember,
            device: None,
        }
    }

    /// The only yes that allows a device.
    pub const fn for_device(scopes: Scopes, client: ClientId) -> Self {
        Self {
            scopes,
            remember: None,
            device: Some(client),
        }
    }

    pub(crate) const fn scopes(&self) -> &Scopes {
        &self.scopes
    }

    pub(crate) const fn device(&self) -> Option<&ClientId> {
        self.device.as_ref()
    }
}

#[non_exhaustive]
#[derive(Clone, Debug)]
pub enum Decision {
    LoggedIn(AuthnClaim),
    Consented(Grant),
    Denied,
}

impl Provider {
    /// RFC 6749 10.12.
    pub fn resume(
        &self,
        ticket: &Ticket,
        browser: &Browser,
        decision: Decision,
        now: UnixTime,
    ) -> Step {
        let ctx = self.ctx(browser, now, StatusCode::SEE_OTHER);
        let key = Key::Ticket(ticket.digest());
        Step::Load(Load::new(vec![key], move |rows, mut e| {
            next_rows(&ctx, &decision, key, rows, &mut e)
        }))
    }
}

fn next_rows(
    ctx: &Ctx,
    decision: &Decision,
    key: Key,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Next {
    let Some(Slot::Row(row)) = rows.get(&key) else {
        return page();
    };
    let Record::Ticket(ticket) = row.record() else {
        return page();
    };
    let Request {
        client, resource, ..
    } = match &ticket.request {
        Requested::Authorization(request) => request.as_ref(),
        Requested::Device(code) => {
            return device_approve::resume(ctx, decision, key, ticket, *code, e);
        }
    };
    let sub = match decision {
        Decision::LoggedIn(claim) => Some(&claim.sub),
        Decision::Consented(grant) if grant.remember.is_some() => {
            ticket.authn.as_ref().map(|(sub, ..)| sub)
        }
        Decision::Consented(_) | Decision::Denied => None,
    };
    let mut keys = vec![key, client_key(client)];
    keys.extend(sub.map(|sub| consent_key(sub, client, resource.as_ref())));
    Next::Load(load(ctx.clone(), decision.clone(), keys, None))
}

fn load(ctx: Ctx, decision: Decision, keys: Vec<Key>, groups: Option<Vec<Group>>) -> Load {
    let again = keys.clone();
    Load::new(keys, move |rows, mut e| {
        decide(&ctx, &decision, &again, groups.as_deref(), rows, &mut e)
    })
}

fn decide(
    ctx: &Ctx,
    decision: &Decision,
    keys: &[Key],
    groups: Option<&[Group]>,
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
) -> Next {
    let Some(&tkey) = keys.first() else {
        return page();
    };
    let Some(Slot::Row(trow)) = rows.get(&tkey) else {
        return page();
    };
    let Record::Ticket(ticket) = trow.record() else {
        return page();
    };
    if !ticket.binding.ct_eq(&ctx.binding) {
        return page();
    }
    let asked = ticket.authn.as_ref().map(|(sub, ..)| sub);
    let answers = !matches!(decision, Decision::LoggedIn(_));
    if ticket.stage == Stage::Consent
        && answers
        && !ticket
            .authn
            .as_ref()
            .zip(ctx.login.as_ref())
            .is_some_and(|(asked, current)| same_session(asked, current))
    {
        return page();
    }
    let Requested::Authorization(request) = &ticket.request else {
        return page();
    };
    let ckey = client_key(&request.client);
    let Some((crow, client)) = client_row(rows, &ckey) else {
        return page();
    };
    if client.owner(&request.client) != request.owner || !client.registers(&request.redirect_uri) {
        return page();
    }
    let sub = match decision {
        Decision::LoggedIn(claim) => Some(&claim.sub),
        Decision::Consented(_) | Decision::Denied => asked,
    };
    let consent = sub.and_then(|sub| {
        let key = consent_key(sub, &request.client, request.resource.as_ref());
        rows.get(&key).map(|slot| (key, slot))
    });
    let seen = Seen {
        client: (ckey, crow),
        consent,
        ticket: Some(tkey),
        resource: None,
    };
    let enters = |who: &Authn| {
        let (ctx, decision, keys) = (ctx.clone(), decision.clone(), keys.to_vec());
        entry(client, who, groups, move |groups| {
            load(ctx, decision, keys, Some(groups))
        })
    };
    match (ticket.stage, decision) {
        (_, Decision::Denied) => match ticket.authn.as_ref().map(enters) {
            None | Some(Entry::Open) => refuse(ctx, e, &seen, request, ErrorCode::AccessDenied),
            Some(Entry::Closed) => refuse_closed(ctx, e, &seen, request),
            Some(Entry::Ask(wait)) => Next::Subject(wait),
        },
        (stage, Decision::LoggedIn(claim)) => {
            let reauth = match stage {
                Stage::Login(reauth) => reauth,
                Stage::Consent => Reauth::Required,
            };
            let started = Freshness::new(reauth, ticket.issued, request.max_age)
                .holds(claim.auth_time, ctx.now);
            let named = request.hint.as_ref().is_none_or(|hint| *hint == claim.sub);
            if claim.auth_time > ctx.now || !started || !named {
                return refuse(ctx, e, &seen, request, ErrorCode::LoginRequired);
            }
            let who = claim.authn();
            if let Some(amr) = client.unmet(who.3.as_ref()) {
                return Next::Done(Outcome::NeedAmr(amr));
            }
            match enters(&who) {
                Entry::Open => {}
                Entry::Closed => return closed(ctx, e, &seen, request, who),
                Entry::Ask(wait) => return Next::Subject(wait),
            }
            let consent = seen.consent.as_ref().map(|(_, slot)| slot.clone());
            let Ok(remembered) = remembered(consent, &request.owner) else {
                return refuse(ctx, e, &seen, request, ErrorCode::ServerError);
            };
            if granted(client, remembered, &request.scopes, request.force_consent) {
                issue(ctx, e, &seen, request, &who, &request.scopes, None)
            } else {
                ask(ctx, e, &seen, request, Stage::Consent, Some(who))
            }
        }
        (Stage::Consent, Decision::Consented(grant)) if grant.device.is_none() => {
            let Some(who) = ctx.login.as_ref() else {
                return page();
            };
            if !request.scopes.covers(&grant.scopes) || !grant.scopes.has("openid") {
                return deny(ErrorCode::ServerError);
            }
            if client.unmet(who.3.as_ref()).is_some() {
                let stage = Stage::Login(Reauth::NotRequired);
                return ask(ctx, e, &seen, request, stage, None);
            }
            match enters(who) {
                Entry::Open => {}
                Entry::Closed => return refuse_closed(ctx, e, &seen, request),
                Entry::Ask(wait) => return Next::Subject(wait),
            }
            let remember = grant
                .remember
                .filter(|until| *until > ctx.now && client.confidential())
                .map(|until| ConsentRecord {
                    owner: request.owner,
                    scopes: grant.scopes.clone(),
                    offline: grant.scopes.has(OFFLINE),
                    expires: until,
                });
            issue(ctx, e, &seen, request, who, &grant.scopes, remember)
        }
        (_, Decision::Consented(_)) => page(),
    }
}

#[cfg(test)]
mod tests {
    use ident_base::{Guard, UnixTime};

    use super::{AuthnClaim, Decision, Grant};
    use crate::authorize::consent_key;
    use crate::client::client_digest;
    use crate::fixture::{NOW, Result, Rig, browser, guards, query};
    use crate::names::{ClientId, Scopes, Subject, Ticket};
    use crate::record::{ConsentPolicy, ConsentRecord, Key, Pkce, Record, Refresh};
    use crate::step::Outcome;

    fn remember(rig: &mut Rig, scopes: &str, until: u64) -> Result {
        let b = browser(Some(("alice", 1_699_999_990)))?;
        let q = query(&[("scope", scopes)]);
        let Outcome::NeedConsent(n) = rig.authorize(&q, &b)? else {
            return Err("not a consent".into());
        };
        let grant = Grant::new(Scopes::parse(scopes)?, Some(UnixTime::new(until)));
        let step = rig
            .provider
            .resume(n.ticket(), &b, Decision::Consented(grant), NOW);
        let Outcome::Respond(r) = rig.run(step)? else {
            return Err("no answer".into());
        };
        assert_eq!(r.status(), http::StatusCode::SEE_OTHER);
        Ok(())
    }

    #[test]
    fn a_remembered_consent_is_stored_for_the_subject_and_client_until_its_time() -> Result {
        let mut rig = Rig::new()?;
        rig.client(
            "c",
            Some((Pkce::Required, ConsentPolicy::Ask)),
            Refresh::Allowed,
        )?;
        let key = consent_key(&Subject::parse("alice")?, &ClientId::parse("c")?, None);
        remember(&mut rig, "openid profile", NOW.secs() + 100)?;
        assert_eq!(
            rig.rows().get(&key),
            Some(&Record::Consent(ConsentRecord {
                owner: client_digest(&ClientId::parse("c")?),
                scopes: Scopes::parse("openid profile")?,
                offline: false,
                expires: UnixTime::new(NOW.secs() + 100),
            }))
        );
        remember(&mut rig, "offline_access openid", NOW.secs() + 200)?;
        assert_eq!(
            rig.rows().get(&key),
            Some(&Record::Consent(ConsentRecord {
                owner: client_digest(&ClientId::parse("c")?),
                scopes: Scopes::parse("offline_access openid")?,
                offline: true,
                expires: UnixTime::new(NOW.secs() + 200),
            })),
            "a later consent replaces the earlier one"
        );
        Ok(())
    }

    fn ticket_key(n: &Ticket) -> Key {
        Key::Ticket(n.digest())
    }

    #[test]
    fn a_resume_guards_the_ticket_the_client_and_the_consent_it_read_or_writes() -> Result {
        let mut rig = Rig::new()?;
        rig.client(
            "c",
            Some((Pkce::Required, ConsentPolicy::Ask)),
            Refresh::Allowed,
        )?;
        let b = browser(None)?;
        let ckey = crate::client::client_key(&ClientId::parse("c")?);
        let consent = consent_key(&Subject::parse("alice")?, &ClientId::parse("c")?, None);
        let client = rig.version(ckey)?.ok_or("no client")?;
        let Outcome::NeedLogin(login) = rig.authorize(&query(&[]), &b)? else {
            return Err("not a login".into());
        };
        let claim = AuthnClaim::new(Subject::parse("alice")?, NOW, crate::fixture::GENERATION);
        let step = rig
            .provider
            .resume(login.ticket(), &b, Decision::LoggedIn(claim.clone()), NOW);
        let got = guards(&rig.commit(step)?);
        let ticket = ticket_key(login.ticket());
        assert_eq!(
            got.len(),
            4,
            "a login reads the consent of the subject who logged in, which is none, so a consent is asked: {got:?}"
        );
        assert!(got.contains(&Guard::Consume(ticket)));
        assert!(got.contains(&Guard::Unchanged(ckey, client)));
        assert!(got.contains(&Guard::Absent(consent)));
        let step = rig
            .provider
            .resume(login.ticket(), &b, Decision::LoggedIn(claim), NOW);
        let Outcome::NeedConsent(ask) = rig.run(step)? else {
            return Err("not a consent".into());
        };
        let b = browser(Some(("alice", NOW.secs())))?;
        let grant = Grant::new(Scopes::parse("openid")?, None);
        let step = rig
            .provider
            .resume(ask.ticket(), &b, Decision::Consented(grant), NOW);
        let got = guards(&rig.commit(step)?);
        assert_eq!(
            got.len(),
            3,
            "a consent that is not remembered reads no consent row: {got:?}"
        );
        assert!(got.contains(&Guard::Consume(ticket_key(ask.ticket()))));
        let grant = Grant::new(
            Scopes::parse("openid")?,
            Some(UnixTime::new(NOW.secs() + 9)),
        );
        let step = rig
            .provider
            .resume(ask.ticket(), &b, Decision::Consented(grant), NOW);
        let got = guards(&rig.commit(step)?);
        assert_eq!(
            got.len(),
            4,
            "a consent that is remembered writes its row and guards what it replaces: {got:?}"
        );
        assert!(got.contains(&Guard::Absent(consent)));
        Ok(())
    }
}
