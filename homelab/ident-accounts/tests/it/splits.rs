use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;

use ident_accounts::{
    AccountId, AuditCursor, BreachReply, Commit, Core, CredentialLabel, Delivery, Domain, Due,
    EnrolToken, Followup, Founder, FullName, Group, Groups, Identifier, Key, LinkToken, Looked,
    MAX_SESSIONS, MailTemplate, Older, PairForm, PasswordChoice, Record, Refusal, Relying, Role,
    RosterPage, SessionId, SessionToken, SetupToken, Step, Username,
};
use ident_base::{Conflict, Effect, Receipt, Rows as Loaded, Slot, Store as _, UnixTime};
use ident_factor::{OtpCode, RecoveryCode};
use ident_testkit::{MemStore, Seeded, race, seeded};
use ident_webauthn_rp::{AuthenticationResponse, CredentialId};

use crate::world;

use world::authenticator::{CREDENTIAL, assertion, registration};
use world::office::{
    ADA, BOSS, DEPUTY, END, NOBODY, Office, Person, Rows, acct, address, email_key, email_row,
    invitee, loose_row, roster_row, unfounded, username_key, username_row, with_setup,
};
use world::{
    Any, CODE, Check, NOW, OPENED, PASSWORD, TAG, at, attempts_row, digest, golden, ok, phc,
};

type Store = MemStore<Key, Record>;

type Loads<'a> = &'a mut dyn FnMut(&[Key], UnixTime) -> Option<Loaded<Key, Record>>;

trait Going {
    fn halt(self: Box<Self>, load: Loads<'_>, e: &mut Seeded) -> Option<Halt>;
}

type Op = Box<dyn Going>;

enum Halt {
    At(Box<dyn Waiting>),
    Done(String, Vec<Followup>),
}

trait Waiting {
    fn effect(&self) -> &Effect<Key, Record>;
    fn now(&self) -> UnixTime;
    fn resume(self: Box<Self>, result: Result<Receipt, Conflict<Key>>) -> Op;
}

struct Decided(Box<dyn Waiting>);

impl Borrow<Effect<Key, Record>> for Decided {
    fn borrow(&self) -> &Effect<Key, Record> {
        self.0.effect()
    }
}

impl<T: Debug + 'static> Waiting for Commit<T> {
    fn effect(&self) -> &Effect<Key, Record> {
        Self::effect(self)
    }

    fn now(&self) -> UnixTime {
        Self::now(self)
    }

    fn resume(self: Box<Self>, result: Result<Receipt, Conflict<Key>>) -> Op {
        Box::new(Self::resume(*self, result))
    }
}

impl<T: Debug + 'static> Going for Step<T> {
    fn halt(self: Box<Self>, load: Loads<'_>, e: &mut Seeded) -> Option<Halt> {
        let mut step = *self;
        loop {
            step = match step {
                Self::Load(wait) => {
                    let rows = load(wait.keys(), wait.now())?;
                    wait.resume(rows, e)
                }
                Self::Fetch(fetch) => fetch.resume(BreachReply::Range(world::RANGE.as_bytes()), e),
                Self::Hash(wait) => {
                    let tag = ident_base::Secret::new(TAG);
                    wait.resume(ident_accounts::HashReply::Tag(tag), e)
                }
                Self::Commit(commit) => return Some(Halt::At(Box::new(commit))),
                Self::Done(outcome) => {
                    let (verdict, followups, _) = outcome.into_parts();
                    return Some(Halt::Done(format!("{verdict:?}"), followups));
                }
                _ => return None,
            };
        }
    }
}

struct Stage {
    o: Office,
    setup: Option<SetupToken>,
    link: Option<LinkToken>,
    enrol: Option<EnrolToken>,
    code: Option<RecoveryCode>,
    due: Option<Due>,
    challenge: [u8; 32],
}

fn nothing(_: &mut Stage) -> Check {
    Ok(())
}

fn begin<T: Debug + 'static>(step: Step<T>) -> Any<Op> {
    Ok(Box::new(step))
}

impl Stage {
    fn new() -> Any<Self> {
        Ok(Self {
            o: Office::new()?,
            setup: None,
            link: None,
            enrol: None,
            code: None,
            due: None,
            challenge: [0; 32],
        })
    }

    fn enrol(&self) -> Any<&EnrolToken> {
        Ok(self.enrol.as_ref().ok_or("no enrolment")?)
    }

    fn play<T: 'static>(&mut self, step: Step<Result<T, Refusal>>) -> Any<T> {
        ok(self.o.w.drive(step)?.0.into_parts().0)
    }

    fn admin_link(&mut self) -> Check {
        let step = self.o.w.core.admin_link(&self.o.boss, &acct(ADA)?, at(NOW));
        self.link = Some(self.play(step)?);
        Ok(())
    }

    fn device_link(&mut self) -> Check {
        let step = self.o.w.core.device_link(&self.o.ada, at(NOW));
        self.link = Some(self.play(step)?);
        Ok(())
    }

    fn invited(&mut self) -> Check {
        let grace = invitee("grace", "grace", Role::Member)?;
        let account = acct(NOBODY)?;
        let step = (self.o.w.core).invite(&self.o.boss, &account, grace, Delivery::Copy, at(NOW));
        let invited = self.play(step)?;
        self.keep(invited.link())
    }

    fn mailed(&mut self) -> Check {
        let step = self.o.w.core.recover_by_email(&address("ada")?, at(NOW));
        let (outcome, _) = self.o.w.drive(step)?;
        let [Followup::Mail(mail)] = outcome.followups() else {
            return Err("no mail".into());
        };
        self.keep(mail.link())
    }

    fn keep(&mut self, link: Option<&LinkToken>) -> Check {
        let link = link.ok_or("no link")?.display().to_string();
        self.link = Some(LinkToken::parse(&link)?);
        Ok(())
    }

    fn coded(&mut self) -> Check {
        let step = self.o.w.core.codes_renew(&self.o.ada, at(NOW));
        self.code = self.play(step)?.into_iter().next();
        Ok(())
    }

    fn opened<T: 'static>(
        &mut self,
        step: Step<Result<T, Refusal>>,
        token: fn(&T) -> &EnrolToken,
    ) -> Check {
        let text = token(&self.play(step)?).display().to_string();
        self.enrol = Some(EnrolToken::parse(&text)?);
        Ok(())
    }

    fn by_session(&mut self) -> Check {
        let step = (self.o.w.core).enrol_open(&self.o.ada, &self.o.w.browser, at(NOW));
        self.opened(step, |enrolment| enrolment.token())
    }

    fn by_setup(&mut self) -> Check {
        self.unfounded()?;
        let step = self.setup()?;
        self.opened(step, |enrolment| enrolment.token())
    }

    fn by_link(&mut self, link: fn(&mut Self) -> Check) -> Check {
        link(self)?;
        let link = self.link.as_ref().ok_or("no link")?;
        let step = self.o.w.core.redeem(link, &self.o.w.browser, at(NOW));
        self.opened(step, |enrolment| enrolment.token())
    }

    fn by_code(&mut self) -> Check {
        self.coded()?;
        let step = self.recover("ada")?;
        self.opened(step, |enrolment| enrolment.token())
    }

    fn unfounded(&mut self) -> Check {
        let (w, token) = unfounded()?;
        (self.o.w, self.setup) = (w, Some(token));
        Ok(())
    }

    fn relinked(&mut self) -> Check {
        self.by_setup()?;
        let token = SetupToken::generate(&mut seeded(31));
        self.o.w.core = with_setup(&token)?;
        self.setup = Some(token);
        Ok(())
    }

    fn setup(&self) -> Any<Step<Result<ident_accounts::Enrolment, Refusal>>> {
        let founder = Founder::new(
            Username::parse("eve")?,
            address("eve")?,
            FullName::parse("Eve")?,
        );
        let (w, token) = (&self.o.w, self.setup.as_ref().ok_or("no token")?);
        Ok(w.core.setup(token, founder, &w.browser, at(NOW)))
    }

    fn recover(&self, who: &str) -> Any<Step<Result<ident_accounts::Enrolment, Refusal>>> {
        let code = self.code.as_ref().ok_or("no code")?.display().to_string();
        let (w, code) = (&self.o.w, RecoveryCode::parse(&code)?);
        let who = Identifier::parse(who)?;
        Ok(w.core.recover_with_code(&who, code, &w.browser, at(NOW)))
    }

    fn offered(&mut self) -> Check {
        let step = self.pair_start()?;
        self.play(step).map(drop)
    }

    fn pair_start(&self) -> Any<Step<Result<ident_accounts::TotpOffer, Refusal>>> {
        let (w, choice) = (&self.o.w, PasswordChoice::new(PASSWORD)?);
        Ok((w.core).enrol_pair_start(self.enrol()?, choice, &w.browser, at(NOW)))
    }

    fn pair_finish(&self, code: &str) -> Any<Op> {
        let (w, code) = (&self.o.w, OtpCode::parse(code)?);
        begin((w.core).enrol_pair_finish(self.enrol()?, code, Older::Removed, &w.browser, at(NOW)))
    }

    fn registering(&mut self) -> Check {
        let w = &self.o.w;
        let step = (w.core).enrol_passkey_start(self.enrol()?, &w.browser, at(NOW));
        self.play(step)?;
        self.challenge = self.o.w.e.last;
        Ok(())
    }

    fn passkey_finish(&self) -> Any<Step<Result<ident_accounts::Enrolled, Refusal>>> {
        let (w, label) = (&self.o.w, CredentialLabel::parse("Phone")?);
        let response = registration(&self.challenge)?;
        Ok((w.core).enrol_passkey_finish(
            self.enrol()?,
            response,
            label,
            Older::Removed,
            &w.browser,
            at(NOW),
        ))
    }

    fn keyed(&mut self) -> Check {
        self.by_session()?;
        self.registering()?;
        let step = self.passkey_finish()?;
        self.play(step).map(drop)
    }

    fn challenged(&mut self) -> Check {
        self.keyed()?;
        let step = self.o.w.core.passkey_start(&self.o.w.browser, at(NOW));
        self.play(step)?;
        self.challenge = self.o.w.e.last;
        Ok(())
    }

    fn login(&self, who: &str, code: &str) -> Any<Op> {
        let form = PairForm::new(who, PASSWORD, code)?;
        begin(
            self.o
                .w
                .core
                .login_pair(&form, &self.o.w.browser, None, at(NOW)),
        )
    }

    fn answer(&self, id: u8) -> Any<AuthenticationResponse> {
        assertion(&self.challenge, &acct(id)?)
    }

    fn retiring(&mut self) -> Check {
        let w = &mut self.o.w;
        let row = world::pair_row(&phc(&[0x11; 16]), 1, &golden("retiring_pair")?, 7);
        w.set(w.pair_key(), &row)
    }

    fn disabled(&mut self) -> Check {
        let step = self.o.w.core.disable(&self.o.boss, &acct(ADA)?, at(NOW));
        self.play(step)
    }

    fn held(&mut self) -> Check {
        let held = Person {
            standing: 3,
            ..Person::new("ada", 0)
        };
        self.o.w.person(ADA, &held)
    }

    fn keyed_twice(&mut self) -> Check {
        self.keyed()?;
        let key = Key::PasskeysOf(acct(ADA)?);
        let mut row = self.o.w.row(&key).ok_or("no list")?;
        *row.get_mut(2).ok_or("no count")? += 1;
        row.extend([&[0, 1, 0xbb, 0, 1, b'k'][..], &NOW.to_be_bytes()].concat());
        self.o.w.set(key, &row)
    }

    fn tried(&mut self) -> Check {
        self.challenged()?;
        let w = &mut self.o.w;
        w.set(w.attempts_key(), &attempts_row(3, OPENED))
    }

    fn stepped(&mut self) -> Check {
        self.keyed()?;
        let form = PairForm::new("ada", PASSWORD, CODE)?;
        let step = self
            .o
            .w
            .core
            .login_pair(&form, &self.o.w.browser, None, at(NOW));
        self.play(step).map(drop)
    }

    fn paged(&mut self) -> Check {
        let mut full = vec![(acct(BOSS)?, "boss"), (acct(DEPUTY)?, "deputy")];
        for id in (100..).take(ident_accounts::ROSTER_PAGE - full.len()) {
            full.push((acct(id)?, "other"));
        }
        let w = &mut self.o.w;
        w.set(Key::Roster(0), &roster_row(&full)?)?;
        w.set(Key::Roster(1), &roster_row(&[(acct(ADA)?, "ada")])?)
    }

    fn ending(&mut self) -> Check {
        let step = (self.o.w.core).set_end(&self.o.boss, &acct(ADA)?, None, Some(at(END)), at(NOW));
        self.play(step)?;
        self.due = Some(self.play(Core::due(at(END)))?);
        Ok(())
    }

    fn crowded(&mut self) -> Check {
        let w = &mut self.o.w;
        let mut listed = vec![1, 3, u8::try_from(MAX_SESSIONS)?];
        for id in (100..).take(MAX_SESSIONS) {
            let time = (OPENED + u64::from(id) - 100).to_be_bytes();
            let row = [&[1, 2][..], &[id; 16], &[0], &time, &time, &time].concat();
            let row = [&row[..], &5_u64.to_be_bytes()].concat();
            w.set(Key::Session(acct(ADA)?, digest(id)), &row)?;
            listed.extend([&[id; 16], &digest(id).as_bytes()[..], &time].concat());
        }
        w.set(Key::Sessions(acct(ADA)?), &listed)
    }

    fn by_passkey(&mut self) -> Check {
        self.challenged()?;
        let answer = self.answer(ADA)?;
        let w = &self.o.w;
        let step = w.core.login_passkey(answer, &w.browser, None, at(NOW));
        self.play(step).map(drop)
    }

    fn settle(&self) -> Any<Op> {
        let due = self.due.clone().ok_or("nothing due")?;
        let looked = vec![Looked::failed(acct(ADA)?, at(END))];
        begin(Core::settle_due(due, looked, at(END)))
    }

    fn cut_short(&mut self) -> Check {
        let (w, account) = (&mut self.o.w, acct(NOBODY)?);
        w.set(username_key("grace"), &username_row(&account)?)?;
        w.set(email_key("grace"), &email_row(&account)?)?;
        w.set(Key::Loose(account), &loose_row(0, "grace", &["grace"])?)
    }

    fn step_up(&self, token: &SessionToken, code: &str) -> Any<Op> {
        let form = PairForm::new("ada", PASSWORD, code)?;
        begin(self.o.w.core.step_up_pair(token, &form, at(NOW)))
    }
}

type Case = (
    &'static str,
    &'static str,
    usize,
    &'static str,
    fn(&mut Stage) -> Check,
    fn(&Stage) -> Any<Op>,
);

const WRONG: &str = "000000";
const LATER: u64 = OPENED + ident_accounts::SESSION_TOUCH_SECS + 1;

macro_rules! cases {
    ($($op:ident $way:literal $commits:literal $starts:literal $prepare:expr => |$s:ident| $call:expr;)*) => {
        &[$((stringify!($op), $way, $commits, $starts, $prepare, |$s| $call)),*]
    };
}

#[rustfmt::skip]
const CASES: &[Case] = cases! {
    visit "touched" 1 "Session" nothing => |s| begin(s.o.w.core.visit(&s.o.ada, at(LATER)));
    logout "live" 2 "Ok" nothing => |s| begin(s.o.w.core.logout(&s.o.ada, at(NOW)));
    session_replaced "live" 2 "Ok" nothing => |s| begin(s.o.w.core.session_replaced(&s.o.ada, at(NOW)));
    sessions "live" 0 "Ok" nothing => |s| begin(s.o.w.core.sessions(&s.o.ada, at(NOW)));
    sessions_end "live" 2 "Ok" nothing => |s| begin(s.o.w.core.sessions_end(&s.o.ada, at(NOW)));
    session_revoke "own" 2 "Ok" nothing => |s| begin(s.o.w.core.session_revoke(&s.o.ada, &SessionId::parse(&ident_base::b64url_encode(&[ADA; 16]))?, at(NOW)));
    overview "live" 0 "Ok" nothing => |s| begin(s.o.w.core.overview(&s.o.ada, at(NOW)));
    subject "found" 0 "Some" nothing => |s| begin(s.o.w.core.subject(&acct(ADA)?, None, at(NOW)));
    witness "fresh" 1 "Ok" nothing => |s| begin(s.o.w.core.witness(&s.o.ada, &Relying::parse("rp-1")?, at(NOW)));
    reseal "of the retiring key" 1 "Ok" Stage::retiring => |s| begin(s.o.w.core.reseal(&s.o.w.account, at(NOW)));
    login_pair "right" 2 "Ok" nothing => |s| s.login("ada", CODE);
    login_pair "one more than may be" 3 "Ok" Stage::crowded => |s| s.login("ada", CODE);
    login_pair "wrong code" 1 "Err(Rejected)" nothing => |s| s.login("ada", WRONG);
    login_pair "throttled" 1 "Err(Rejected)" |s| s.o.w.set(s.o.w.attempts_key(), &attempts_row(20, NOW)) => |s| s.login("ada", CODE);
    login_pair "nobody" 1 "Err(Rejected)" nothing => |s| s.login("bob", CODE);
    step_up_pair "right" 2 "Ok" nothing => |s| s.step_up(&s.o.ada, CODE);
    step_up_pair "wrong code" 1 "Err(Rejected)" nothing => |s| s.step_up(&s.o.ada, WRONG);
    step_up_pair "another's session" 1 "Err(Rejected)" nothing => |s| s.step_up(&s.o.boss, CODE);
    passkey_start "any" 1 "Ok" nothing => |s| begin(s.o.w.core.passkey_start(&s.o.w.browser, at(NOW)));
    login_passkey "right" 2 "Ok" Stage::challenged => |s| begin(s.o.w.core.login_passkey(s.answer(ADA)?, &s.o.w.browser, None, at(NOW)));
    login_passkey "after failed attempts" 2 "Ok" Stage::tried => |s| begin(s.o.w.core.login_passkey(s.answer(ADA)?, &s.o.w.browser, None, at(NOW)));
    login_passkey "another's handle" 1 "Err(Rejected)" Stage::challenged => |s| begin(s.o.w.core.login_passkey(s.answer(NOBODY)?, &s.o.w.browser, None, at(NOW)));
    step_up_passkey "right" 2 "Ok" Stage::challenged => |s| begin(s.o.w.core.step_up_passkey(&s.o.ada, s.answer(ADA)?, &s.o.w.browser, at(NOW)));
    step_up_passkey "after failed attempts" 2 "Ok" Stage::tried => |s| begin(s.o.w.core.step_up_passkey(&s.o.ada, s.answer(ADA)?, &s.o.w.browser, at(NOW)));
    step_up_passkey "another's session" 1 "Err(Rejected)" Stage::challenged => |s| begin(s.o.w.core.step_up_passkey(&s.o.boss, s.answer(ADA)?, &s.o.w.browser, at(NOW)));
    setup "first" 2 "Ok" Stage::unfounded => |s| begin(s.setup()?);
    setup "over a founder who never finished" 3 "Ok" Stage::relinked => |s| begin(s.setup()?);
    redeem "admin link" 1 "Ok" Stage::admin_link => |s| begin(s.o.w.core.redeem(s.link.as_ref().ok_or("no link")?, &s.o.w.browser, at(NOW)));
    enrol_open "fresh" 1 "Ok" nothing => |s| begin(s.o.w.core.enrol_open(&s.o.ada, &s.o.w.browser, at(NOW)));
    device_link "fresh" 1 "Ok" nothing => |s| begin(s.o.w.core.device_link(&s.o.ada, at(NOW)));
    enrol_pair_start "of a session" 1 "Ok" Stage::by_session => |s| begin(s.pair_start()?);
    enrol_pair_start "of a code" 1 "Ok" Stage::by_code => |s| begin(s.pair_start()?);
    enrol_pair_start "of a device link" 0 "Err(Forbidden)" |s| s.by_link(Stage::device_link) => |s| begin(s.pair_start()?);
    enrol_pair_finish "of a session" 1 "Ok" |s| s.by_session().and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of a code" 2 "Ok" |s| s.by_code().and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of an invite" 1 "Ok" |s| s.by_link(Stage::invited).and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of an admin link" 2 "Ok" |s| s.by_link(Stage::admin_link).and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "in place of a passkey" 3 "Ok" |s| s.keyed().and_then(|()| s.by_link(Stage::admin_link)).and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of an email link" 2 "Ok" |s| s.by_link(Stage::mailed).and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of the setup" 1 "Ok" |s| s.by_setup().and_then(|()| s.offered()) => |s| s.pair_finish(CODE);
    enrol_pair_finish "of a device link" 0 "Err(Rejected)" |s| s.by_link(Stage::device_link) => |s| s.pair_finish(CODE);
    enrol_pair_finish "wrong code" 0 "Err(Rejected)" |s| s.by_session().and_then(|()| s.offered()) => |s| s.pair_finish(WRONG);
    enrol_passkey_start "of a session" 1 "Ok" Stage::by_session => |s| begin(s.o.w.core.enrol_passkey_start(s.enrol()?, &s.o.w.browser, at(NOW)));
    enrol_passkey_finish "of a session" 2 "Ok" |s| s.by_session().and_then(|()| s.registering()) => |s| begin(s.passkey_finish()?);
    enrol_passkey_finish "of an email link" 3 "Ok" |s| s.by_link(Stage::mailed).and_then(|()| s.registering()) => |s| begin(s.passkey_finish()?);
    enrol_passkey_finish "of an admin link" 3 "Ok" |s| s.by_link(Stage::admin_link).and_then(|()| s.registering()) => |s| begin(s.passkey_finish()?);
    enrol_passkey_finish "of a device link" 2 "Ok" |s| s.by_link(Stage::device_link).and_then(|()| s.registering()) => |s| begin(s.passkey_finish()?);
    rename "a member" 1 "Ok" nothing => |s| begin(s.o.w.core.rename(&s.o.ada, FullName::parse("Ada L")?, at(NOW)));
    passkey_rename "held" 1 "Ok" Stage::keyed => |s| begin(s.o.w.core.passkey_rename(&s.o.ada, &CredentialId::from_bytes(CREDENTIAL)?, CredentialLabel::parse("Key")?, at(NOW)));
    passkey_remove "held" 2 "Ok" Stage::keyed => |s| begin(s.o.w.core.passkey_remove(&s.o.ada, &CredentialId::from_bytes(CREDENTIAL)?, at(NOW)));
    passkey_remove "that logged in" 3 "Ok" Stage::by_passkey => |s| begin(s.o.w.core.passkey_remove(&s.o.ada, &CredentialId::from_bytes(CREDENTIAL)?, at(NOW)));
    pair_remove "beside a passkey" 1 "Ok" Stage::keyed => |s| begin(s.o.w.core.pair_remove(&s.o.ada, at(NOW)));
    pair_remove "that logged in" 2 "Ok" Stage::stepped => |s| begin(s.o.w.core.pair_remove(&s.o.ada, at(NOW)));
    codes_renew "first" 1 "Ok" nothing => |s| begin(s.o.w.core.codes_renew(&s.o.ada, at(NOW)));
    codes_renew "again" 1 "Ok" Stage::coded => |s| begin(s.o.w.core.codes_renew(&s.o.ada, at(NOW)));
    recover_with_code "right" 1 "Ok" Stage::coded => |s| begin(s.recover("ada")?);
    recover_with_code "nobody" 1 "Err(Rejected)" Stage::coded => |s| begin(s.recover("bob")?);
    recover_by_email "a member" 3 "Accepted" nothing => |s| begin(s.o.w.core.recover_by_email(&address("ada")?, at(NOW)));
    recover_by_email "an admin" 0 "Accepted" nothing => |s| begin(s.o.w.core.recover_by_email(&address("boss")?, at(NOW)));
    operator_link "an admin" 1 "Ok" nothing => |s| begin(s.o.w.core.operator_link(&acct(DEPUTY)?, at(NOW)));
    invite "copied" 3 "Ok" nothing => |s| begin(s.o.w.core.invite(&s.o.boss, &acct(NOBODY)?, invitee("grace", "grace", Role::Member)?, Delivery::Copy, at(NOW)));
    invite "mailed" 4 "Ok" nothing => |s| begin(s.o.w.core.invite(&s.o.boss, &acct(NOBODY)?, invitee("grace", "grace", Role::Member)?, Delivery::Mail, at(NOW)));
    invite "with an end" 4 "Ok" nothing => |s| begin(s.o.w.core.invite(&s.o.boss, &acct(NOBODY)?, invitee("grace", "grace", Role::Member)?.until(at(END)).ok_or("an admin")?, Delivery::Copy, at(NOW)));
    invite "a name that is taken" 1 "Err(Taken)" nothing => |s| begin(s.o.w.core.invite(&s.o.boss, &acct(NOBODY)?, invitee("ada", "grace", Role::Member)?, Delivery::Copy, at(NOW)));
    invite "beside a full page" 3 "Ok" Stage::paged => |s| begin(s.o.w.core.invite(&s.o.boss, &acct(NOBODY)?, invitee("grace", "grace", Role::Member)?, Delivery::Copy, at(NOW)));
    admin_link "a member" 1 "Ok" nothing => |s| begin(s.o.w.core.admin_link(&s.o.boss, &acct(ADA)?, at(NOW)));
    disable "a member" 2 "Ok" nothing => |s| begin(s.o.w.core.disable(&s.o.boss, &acct(ADA)?, at(NOW)));
    disable "an admin beside two" 4 "Ok" |s| s.o.w.person(ADA, &Person::new("ada", 1)) => |s| begin(s.o.w.core.disable(&s.o.boss, &acct(DEPUTY)?, at(NOW)));
    disable "oneself" 4 "Ok" nothing => |s| begin(s.o.w.core.disable(&s.o.boss, &acct(BOSS)?, at(NOW)));
    enable "disabled" 1 "Ok" Stage::disabled => |s| begin(s.o.w.core.enable(&s.o.boss, &acct(ADA)?, at(NOW)));
    open "held" 1 "Ok" Stage::held => |s| begin(s.o.w.core.open(&s.o.boss, &acct(ADA)?, at(NOW)));
    delete "a member" 4 "Ok" Stage::keyed_twice => |s| begin(s.o.w.core.delete(&s.o.boss, &acct(ADA)?, at(NOW)));
    delete "an admin" 4 "Ok" nothing => |s| begin(s.o.w.core.delete(&s.o.boss, &acct(DEPUTY)?, at(NOW)));
    delete "a member on the second page" 3 "Ok" Stage::paged => |s| begin(s.o.w.core.delete(&s.o.boss, &acct(ADA)?, at(NOW)));
    delete "an invite cut short" 3 "Ok" Stage::cut_short => |s| begin(s.o.w.core.delete(&s.o.boss, &acct(NOBODY)?, at(NOW)));
    set_groups "a member" 1 "Ok" nothing => |s| begin(s.o.w.core.set_groups(&s.o.boss, &acct(ADA)?, Groups::new(Vec::new())?, Groups::new(vec![Group::parse("staff")?])?, at(NOW)));
    set_groups "one group fewer" 2 "Ok" |s| s.o.w.person(ADA, &Person { groups: &["staff"], ..Person::new("ada", 0) }) => |s| begin(s.o.w.core.set_groups(&s.o.boss, &acct(ADA)?, Groups::new(vec![Group::parse("staff")?])?, Groups::new(Vec::new())?, at(NOW)));
    change_email "free" 6 "Ok" nothing => |s| begin(s.o.w.core.change_email(&s.o.boss, &acct(ADA)?, address("ada")?, address("lovelace")?, true, at(NOW)));
    change_email "taken" 2 "Err(Taken)" nothing => |s| begin(s.o.w.core.change_email(&s.o.boss, &acct(ADA)?, address("ada")?, address("deputy")?, true, at(NOW)));
    user_sessions_end "a member" 2 "Ok" nothing => |s| begin(s.o.w.core.user_sessions_end(&s.o.boss, &acct(ADA)?, at(NOW)));
    set_end "a member" 2 "Ok" nothing => |s| begin(s.o.w.core.set_end(&s.o.boss, &acct(ADA)?, None, Some(at(END)), at(NOW)));
    set_end "that is past" 3 "Ok" nothing => |s| begin(s.o.w.core.set_end(&s.o.boss, &acct(ADA)?, None, Some(at(OPENED)), at(NOW)));
    set_end "taken away" 1 "Ok" Stage::ending => |s| begin(s.o.w.core.set_end(&s.o.boss, &acct(ADA)?, Some(at(END)), None, at(NOW)));
    due "a member" 0 "Ok" Stage::ending => |_s| begin(Core::due(at(END)));
    look_at "one whose end has come" 1 "Ok" Stage::ending => |_s| begin(Core::look_at(&acct(ADA)?, at(END + 300)));
    look_at "one whose end has just come" 1 "Ok" Stage::ending => |_s| begin(Core::look_at(&acct(ADA)?, at(END + 299)));
    look_at "one whose end is near" 1 "Ok" Stage::ending => |_s| begin(Core::look_at(&acct(ADA)?, at(NOW)));
    look_at "one whose end is far" 1 "Ok" Stage::ending => |_s| begin(Core::look_at(&acct(ADA)?, at(END - ident_accounts::LAST_DAY_NOTICE_SECS - 1)));
    settle_due "a member" 1 "Ok" Stage::ending => |s| s.settle();
    set_role "of a member" 2 "Ok" nothing => |s| begin(s.o.w.core.set_role(&s.o.boss, &acct(ADA)?, Role::Member, Role::Admin, at(NOW)));
    set_role "of an admin beside two" 3 "Ok" |s| s.o.w.person(ADA, &Person::new("ada", 1)) => |s| begin(s.o.w.core.set_role(&s.o.boss, &acct(DEPUTY)?, Role::Admin, Role::Member, at(NOW)));
    set_role "of oneself" 3 "Ok" nothing => |s| begin(s.o.w.core.set_role(&s.o.boss, &acct(BOSS)?, Role::Admin, Role::Member, at(NOW)));
    change_name "a member" 1 "Ok" nothing => |s| begin(s.o.w.core.change_name(&s.o.boss, &acct(ADA)?, FullName::parse("ada")?, FullName::parse("Ada L")?, at(NOW)));
    vouch "a member" 1 "Ok" |s| s.o.w.person(ADA, &Person { proof: 1, ..Person::new("ada", 0) }) => |s| begin(s.o.w.core.vouch(&s.o.boss, &acct(ADA)?, address("ada")?, at(NOW)));
    users "a page" 0 "Ok" nothing => |s| begin(s.o.w.core.users(&s.o.boss, RosterPage::first(), at(NOW)));
    roster "a page" 0 "Ok" nothing => |_s| begin(Core::roster(RosterPage::first(), at(NOW)));
    user "a member" 0 "Ok" nothing => |s| begin(s.o.w.core.user(&s.o.boss, &acct(ADA)?, at(NOW)));
    user_sessions "a member" 0 "Ok" nothing => |s| begin(s.o.w.core.user_sessions(&s.o.boss, &acct(ADA)?, at(NOW)));
    audit "a member" 0 "Ok" Stage::coded => |s| begin(s.o.w.core.audit(&s.o.boss, &acct(ADA)?, AuditCursor::newest(), at(NOW)));
};

type Call = fn(&Stage) -> Any<Op>;

/// The first `aside` loads are answered from a copy: a load that leads to another load decides no
/// effect.
fn halt(op: Op, store: &mut Store, seed: u64, aside: usize) -> Any<(Halt, Vec<Vec<Key>>)> {
    let mut read = Vec::new();
    let load = &mut |keys: &[Key], now| {
        read.push(keys.to_vec());
        if read.len() <= aside {
            return store.clone().load(keys, now).ok();
        }
        store.load(keys, now).ok()
    };
    let halt = op.halt(load, &mut seeded(seed));
    Ok((halt.ok_or("a wait nobody answers")?, read))
}

fn after(call: Call, s: &Stage, store: &mut Store, seed: u64, commits: u64) -> Any<Op> {
    let mut op = call(s)?;
    for commit in 0..commits {
        let (Halt::At(held), _) = halt(op, store, seed + commit, 0)? else {
            return Err("it ended before".into());
        };
        let applied = ok(store.apply(held.effect(), held.now()))?;
        op = held.resume(Ok(ok(applied)?));
    }
    Ok(op)
}

fn each(test: fn(&Case) -> Any<BTreeSet<String>>) -> Any<BTreeSet<String>> {
    std::thread::scope(|scope| {
        let runs: Vec<_> = CASES
            .iter()
            .map(|case| {
                let name = format!("{} {}", case.0, case.1);
                let run = move || test(case).map_err(|e| format!("{} {}: {e}", case.0, case.1));
                std::thread::Builder::new()
                    .name(name)
                    .spawn_scoped(scope, run)
            })
            .collect();
        let (mut found, mut failed) = (BTreeSet::new(), Vec::new());
        for run in runs {
            match run?.join() {
                Ok(Ok(some)) => found.extend(some),
                Ok(Err(e)) => failed.push(e),
                Err(_) => failed.push("a case panicked, on the thread of its name".into()),
            }
        }
        if failed.is_empty() {
            return Ok(found);
        }
        Err(failed.join("\n").into())
    })
}

fn kind(key: &Key) -> String {
    let text = format!("{key:?}");
    text.split('(').next().unwrap_or_default().to_owned()
}

/// An `AuditHead` always outlives its `Audit` rows, so it is never the row that is gone.
fn varied(store: &Store, key: &Key, now: UnixTime) -> Any<Vec<Store>> {
    let rows = ok(store.clone().load(std::slice::from_ref(key), now))?;
    let Some(Slot::Row(seen)) = rows.get(key) else {
        return Ok(Vec::new());
    };
    let mut effects = vec![Effect::deleted(&mut seeded(90), key.clone(), seen)];
    if matches!(key, Key::Identity(_)) {
        let mut row = seen.record().encode();
        let standing = row.len() - 11;
        *row.get_mut(standing).ok_or("no standing")? = 2;
        let disabled = Record::decode(&row)?;
        let e = &mut seeded(91);
        effects.push(Effect::updated(e, key.clone(), seen, disabled, None));
    }
    let varied = effects.iter().map(|effect| {
        let mut store = store.clone();
        ok(ok(store.apply(effect, now))?)?;
        Ok(store)
    });
    varied.collect()
}

fn guards_what_it_reads(&(op, _, commits, _, prepare, call): &Case) -> Any<BTreeSet<String>> {
    let mut stage = Stage::new()?;
    prepare(&mut stage)?;
    let (s, start) = (&stage, &stage.o.w.store);
    let mut led = BTreeSet::new();
    for commit in 0..u64::try_from(commits)? {
        let mut state = start.clone();
        let next = after(call, s, &mut state, 1, commit)?;
        let (Halt::At(held), read) = halt(next, &mut state.clone(), 50, 0)? else {
            return Err(format!("no commit {commit}").into());
        };
        let decide = |seed| {
            move |store: &mut Store, _: &mut Seeded| {
                let again = || after(call, s, &mut start.clone(), 1, commit).ok();
                let (_, read) = halt(again()?, &mut store.clone(), seed, 0).ok()?;
                match halt(again()?, store, seed, read.len().saturating_sub(1)).ok()? {
                    (Halt::At(held), _) => Some(Decided(held)),
                    (Halt::Done(..), _) => None,
                }
            }
        };
        let (one, two) = (decide(50), decide(51));
        let mut states = vec![state.clone()];
        for key in read.iter().flatten() {
            if !matches!(key, Key::AuditHead(_)) {
                states.extend(varied(&state, key, held.now())?);
            }
        }
        for state in &states {
            race(state, &[&one, &two], held.now());
        }
        led.extend(read.into_iter().rev().skip(1).flatten());
        for guard in held.effect().guards() {
            led.remove(*guard.key());
        }
    }
    let boss = Domain::Account(acct(BOSS)?);
    let named = |key: &Key| {
        if key.domain() == boss {
            return format!("{op} who acts");
        }
        format!("{op} {}", kind(key))
    };
    Ok(led.iter().map(named).collect())
}

/// The rows that an effect does not guard. One is added only if the operation does nothing wrong
/// when that row changes under it.
const LEADS: [&str; 31] = [
    "admin_link who acts",
    "change_email Email",
    "change_email Identity",
    "change_email who acts",
    "change_name who acts",
    "delete Roster",
    "delete who acts",
    "disable Identity",
    "disable Roster",
    "disable who acts",
    "enable who acts",
    "enrol_passkey_start Codes",
    "enrol_passkey_start Enrolment",
    "enrol_passkey_start Identity",
    "enrol_passkey_start PasskeysOf",
    "enrol_passkey_start Session",
    "enrol_passkey_start Sessions",
    "invite Roster",
    "invite who acts",
    "login_pair Username",
    "open who acts",
    "recover_by_email Email",
    "recover_with_code Username",
    "set_end who acts",
    "set_groups who acts",
    "set_role Identity",
    "set_role Roster",
    "set_role who acts",
    "step_up_pair Username",
    "user_sessions_end who acts",
    "vouch who acts",
];

#[test]
fn read_set() -> Check {
    assert_eq!(each(guards_what_it_reads)?, LEADS.map(str::to_owned).into());
    Ok(())
}

fn whole(
    call: Call,
    s: &Stage,
    store: &mut Store,
    seed: u64,
) -> Any<(usize, String, Vec<Followup>)> {
    let mut op = call(s)?;
    for commits in 0..32 {
        match halt(op, store, seed + u64::try_from(commits)?, 0)?.0 {
            Halt::At(held) => {
                let applied = ok(store.apply(held.effect(), held.now()))?;
                op = held.resume(applied);
            }
            Halt::Done(answer, left) => return Ok((commits, answer, left)),
        }
    }
    Err("no end".into())
}

const BY_PAIR: &str = "a session by the pair, for a step that is recorded";
const BY_PASSKEY: &str = "a session by a passkey, for a ceremony and its settled proof";
const CREDENTIAL_OF: &str = "a credential, for an enrolment";
const LINKED: &str = "a credential of a link's enrolment, for the link";
const RESERVED: &str = "a passkey, for its reservation";
const BY_CODE: &str = "an enrolment by a recovery code, for the code";
const FOUNDED: &str = "an enrolment by the setup token, for the founding";
const MAILED: &str = "an invite or a recovery mail, for the count of the day";
const RECOVERY: &str = "a recovery mail, for the count of the account";
const SENTENCES: [&str; 9] = [
    BY_PAIR,
    BY_PASSKEY,
    CREDENTIAL_OF,
    LINKED,
    RESERVED,
    BY_CODE,
    FOUNDED,
    MAILED,
    RECOVERY,
];

#[derive(Default)]
struct Ledger(BTreeMap<(&'static str, Option<AccountId>), (usize, usize)>);

impl Ledger {
    fn made(&mut self, sentence: &'static str, account: Option<&AccountId>, count: usize) {
        self.0.entry((sentence, account.cloned())).or_default().0 += count;
    }

    fn paid(&mut self, sentence: &'static str, account: Option<&AccountId>, count: usize) {
        self.0.entry((sentence, account.cloned())).or_default().1 += count;
    }
}

fn listed(row: Option<&Vec<u8>>) -> Any<BTreeSet<Vec<u8>>> {
    let (mut ids, mut rest) = (BTreeSet::new(), row.map_or(&[][..], Vec::as_slice));
    rest = rest.get(3..).unwrap_or_default();
    while !rest.is_empty() {
        let (id, more) = prefixed(rest)?;
        ids.insert(id.to_vec());
        rest = prefixed(more)?.1.get(8..).ok_or("no time")?;
    }
    Ok(ids)
}

fn prefixed(bytes: &[u8]) -> Any<(&[u8], &[u8])> {
    let (length, rest) = bytes.split_first_chunk().ok_or("no length")?;
    let field = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)));
    Ok(field.ok_or("a short field")?)
}

fn hash(row: Option<&Vec<u8>>) -> Any<Option<&[u8]>> {
    let fields = row.and_then(|row| row.get(2..));
    fields.map(|fields| Ok(prefixed(fields)?.0)).transpose()
}

fn count(row: Option<&Vec<u8>>) -> Any<usize> {
    let sent = row.and_then(|row| row.last_chunk()).copied();
    Ok(usize::try_from(u32::from_be_bytes(
        sent.unwrap_or_default(),
    ))?)
}

fn judge(before: &Rows, after: &Rows, sent: &[Followup]) -> Any<BTreeSet<&'static str>> {
    let mut ledger = Ledger::default();
    let ceremony = |key: &&Key| matches!(key, Key::Passkey(ident_webauthn_rp::Key::Ceremony(_)));
    let left = after.keys().filter(ceremony).count();
    let consumed = before.keys().filter(ceremony).count() > left;
    for (key, row) in before.iter().filter(|(key, _)| !after.contains_key(key)) {
        match key {
            Key::Enrolment(account, _) => ledger.paid(CREDENTIAL_OF, Some(account), 1),
            Key::Link(account, _) => ledger.paid(LINKED, Some(account), 1),
            Key::Factor(account, ident_factor::Key::Recovery(_)) => {
                ledger.paid(BY_CODE, Some(account), 1);
            }
            _ => assert!(!row.is_empty()),
        }
    }
    for (key, row) in after
        .iter()
        .filter(|(key, row)| before.get(key) != Some(row))
    {
        let old = before.get(key);
        match key {
            Key::Session(account, _) if old.is_none() => {
                match row.get(18).map(|byte| byte & 0x7f) {
                    Some(0) => ledger.made(BY_PASSKEY, None, 1),
                    Some(1) => ledger.made(BY_PAIR, Some(account), 1),
                    _ => return Err("a session of no method".into()),
                }
            }
            Key::Passkey(ident_webauthn_rp::Key::Credential(_)) if old.is_some() => {
                ledger.paid(BY_PASSKEY, None, usize::from(consumed));
            }
            Key::Factor(account, ident_factor::Key::TotpStep) => {
                ledger.paid(BY_PAIR, Some(account), 1);
            }
            Key::Enrolment(account, _) if old.is_none() => match row.get(34) {
                Some(0) => ledger.made(FOUNDED, None, 1),
                Some(2) => ledger.made(BY_CODE, Some(account), 1),
                _ => {}
            },
            Key::Founded => ledger.paid(FOUNDED, None, 1),
            Key::PasskeysOf(account) => {
                for id in listed(Some(row))?.difference(&listed(old)?) {
                    let id = CredentialId::from_bytes(id)?;
                    let reservation = Key::Passkey(ident_webauthn_rp::Key::Credential(id));
                    ledger.made(RESERVED, None, 1);
                    ledger.paid(
                        RESERVED,
                        None,
                        usize::from(after.contains_key(&reservation)),
                    );
                    credential(&mut ledger, account, before);
                }
            }
            Key::Pair(account) if hash(Some(row))? != hash(old)? => {
                credential(&mut ledger, account, before);
            }
            Key::MailDay(_) => ledger.paid(MAILED, None, count(Some(row))? - count(old)?),
            Key::MailGate(account) => {
                ledger.paid(RECOVERY, Some(account), count(Some(row))? - count(old)?);
            }
            _ => {}
        }
    }
    for left in sent {
        let Followup::Mail(mail) = left else { continue };
        if matches!(
            mail.template(),
            MailTemplate::Invite | MailTemplate::Recovery
        ) {
            ledger.made(MAILED, None, 1);
        }
        if mail.template() == MailTemplate::Recovery {
            ledger.made(RECOVERY, Some(mail.account()), 1);
        }
    }
    for ((sentence, _), (made, paid)) in &ledger.0 {
        if made > paid {
            return Err(format!("{sentence}: {made} made, {paid} paid").into());
        }
    }
    let made = ledger.0.into_iter().filter(|(_, (made, _))| *made > 0);
    Ok(made.map(|((sentence, _), _)| sentence).collect())
}

fn credential(ledger: &mut Ledger, account: &AccountId, before: &Rows) {
    ledger.made(CREDENTIAL_OF, Some(account), 1);
    let linked = before.iter().any(|(key, row)| {
        matches!(key, Key::Enrolment(of, _) if of == account)
            && matches!(row.get(34), Some(1 | 3 | 4 | 6))
    });
    ledger.made(LINKED, Some(account), usize::from(linked));
}

fn fails_closed(&(_, _, commits, starts, prepare, call): &Case) -> Any<BTreeSet<String>> {
    let mut stage = Stage::new()?;
    prepare(&mut stage)?;
    let s = &stage;
    let rows = |store: &Store| -> Rows {
        let rows = store.contents(at(NOW)).into_iter();
        rows.map(|(key, record)| (key, record.encode())).collect()
    };
    let before = rows(&s.o.w.store);
    let mut made = BTreeSet::new();
    let mut judged = |store: &Store, sent: &[Followup], when: &str| -> Check {
        let judged = judge(&before, &rows(store), sent);
        made.extend(judged.map_err(|e| format!("{when}: {e}"))?);
        Ok(())
    };

    let mut store = s.o.w.store.clone();
    let (applied, answer, mut sent) = whole(call, s, &mut store, 1)?;
    judged(&store, &sent, "at its end")?;
    sent.extend(whole(call, s, &mut store, 100)?.2);
    judged(&store, &sent, "at its end and again")?;

    for commit in 1..=u64::try_from(commits)? {
        let mut store = s.o.w.store.clone();
        drop(after(call, s, &mut store, 1, commit)?);
        judged(&store, &[], &format!("cut after commit {commit}"))?;
        let (_, _, sent) = whole(call, s, &mut store, 100)?;
        judged(
            &store,
            &sent,
            &format!("cut after commit {commit} and again"),
        )?;
    }
    assert_eq!(applied, commits, "commits, and it answers {answer}");
    assert!(answer.starts_with(starts), "it answers {answer}");
    Ok(made.into_iter().map(str::to_owned).collect())
}

#[test]
fn every_prefix_is_fail_closed() -> Check {
    let made = each(fails_closed)?;
    assert_eq!(made, SENTENCES.map(str::to_owned).into());
    Ok(())
}

fn untold(store: &Store, when: &str) -> Any<BTreeSet<String>> {
    let rows = store.contents(at(NOW));
    let mut named = BTreeSet::new();
    for (key, record) in &rows {
        let Key::Untold(account) = key else { continue };
        let entry = ident_base::b64url_decode(&account.to_string())?;
        let on_list = rows.iter().any(|(key, record)| {
            matches!(key, Key::Due(_)) && record.encode().windows(16).any(|id| id == entry)
        });
        assert!(on_list, "{when}: no sweep would find {account:?}");
        named.insert(match record.encode()[..] {
            [1, 26, 1, _, 0] => "all".to_owned(),
            [1, 26, 0, 1, 0] => "groups".to_owned(),
            [1, 26, 0, 0, 1, id, ..] => format!("session {id}"),
            _ => return Err("another row".into()),
        });
    }
    Ok(named)
}

fn tells(&(op, way, commits, _, prepare, call): &Case) -> Any<BTreeSet<String>> {
    let mut stage = Stage::new()?;
    prepare(&mut stage)?;
    for id in [ADA, BOSS, DEPUTY] {
        let key = Key::Untold(acct(id)?);
        if stage.o.w.row(&key).is_some() {
            stage.o.w.forget(key)?;
        }
    }
    let s = &stage;
    for commit in 1..=u64::try_from(commits)? {
        let mut store = s.o.w.store.clone();
        drop(after(call, s, &mut store, 1, commit)?);
        untold(&store, &format!("cut after commit {commit}"))?;
    }
    let mut store = s.o.w.store.clone();
    whole(call, s, &mut store, 1)?;
    let named = untold(&store, "at its end")?.into_iter();
    Ok(named.map(|lost| format!("{op} {way}: {lost}")).collect())
}

const TELLS: [&str; 26] = [
    "change_email free: all",
    "delete a member on the second page: all",
    "delete a member: all",
    "delete an admin: all",
    "delete an invite cut short: all",
    "disable a member: all",
    "disable an admin beside two: all",
    "disable oneself: all",
    "enrol_pair_finish in place of a passkey: all",
    "enrol_pair_finish of a code: all",
    "enrol_pair_finish of an admin link: all",
    "enrol_pair_finish of an email link: all",
    "enrol_passkey_finish of an admin link: all",
    "enrol_passkey_finish of an email link: all",
    "login_pair one more than may be: session 100",
    "logout live: session 9",
    "look_at one whose end has come: all",
    "pair_remove that logged in: session 40",
    "passkey_remove that logged in: session 42",
    "session_replaced live: session 9",
    "session_revoke own: session 9",
    "sessions_end live: all",
    "set_end that is past: all",
    "set_groups one group fewer: groups",
    "set_role of a member: all",
    "user_sessions_end a member: all",
];

#[test]
fn what_a_person_loses_is_noted_where_a_sweep_finds_it() -> Check {
    assert_eq!(each(tells)?, TELLS.map(str::to_owned).into());
    Ok(())
}
