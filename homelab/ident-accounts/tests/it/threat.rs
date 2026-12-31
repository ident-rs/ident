use ident_accounts::{
    Cause, CredentialLabel, Email, EnrolToken, Followup, Founder, FullName, Key, Older,
    PasswordChoice, Refusal, Step, Username,
};
use ident_base::{Entropy, Store as _};
use ident_factor::{OtpCode, RecoveryCode};
use ident_testkit::{Seeded, seeded};

use crate::world;

use world::authenticator::registration;
use world::office::unfounded;
use world::{Any, CODE, Check, NOW, PASSWORD, TOTP_KEY, World, at, ok, peppered, phc};

const CHALLENGE: [u8; 32] = [0x42; 32];

struct Challenge(Seeded);

impl Entropy for Challenge {
    fn fill(&mut self, dest: &mut [u8]) {
        if dest.len() == CHALLENGE.len() {
            dest.copy_from_slice(&CHALLENGE);
        } else if dest.len() == TOTP_KEY.len() {
            dest.copy_from_slice(TOTP_KEY);
        } else {
            self.0.fill(dest);
        }
    }
}

struct Ran<T> {
    verdict: T,
    mail: Vec<Followup>,
    applied: usize,
    guarding: usize,
}

fn run<T: 'static>(w: &mut World, mut step: Step<T>, e: &mut Challenge) -> Any<Ran<T>> {
    let session = |key: &Key| matches!(key, Key::Session(..));
    let (mut applied, mut guarding) = (0, 0);
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = ok(w.store.load(load.keys(), load.now()))?;
                load.resume(rows, e)
            }
            Step::Commit(commit) => {
                let effect = commit.effect();
                assert_eq!(effect.puts().filter(|(key, ..)| session(key)).count(), 0);
                assert_eq!(effect.deletes().filter(|key| session(key)).count(), 0);
                applied += 1;
                guarding += usize::from(effect.guards().any(|guard| session(guard.key())));
                let result = ok(w.store.apply(effect, commit.now()))?;
                commit.resume(result)
            }
            Step::Fetch(fetch) => {
                let body = w.breach.clone().ok_or("no range")?;
                fetch.resume(ident_accounts::BreachReply::Range(&body), e)
            }
            Step::Hash(wait) => {
                let reply = (w.hashed)(wait.request());
                wait.resume(reply, e)
            }
            Step::Done(outcome) => {
                let (verdict, mail, _) = outcome.into_parts();
                return Ok(Ran {
                    verdict,
                    mail,
                    applied,
                    guarding,
                });
            }
            _ => return Err("another step".into()),
        };
    }
}

fn done<T: 'static>(
    w: &mut World,
    step: Step<Result<T, Refusal>>,
    e: &mut Challenge,
    (applied, guarding): (usize, usize),
) -> Any<T> {
    let ran = run(w, step, e)?;
    let verdict = ok(ran.verdict)?;
    assert_eq!((ran.applied, ran.guarding), (applied, guarding));
    Ok(verdict)
}

fn by_passkey(
    w: &mut World,
    enrol: &EnrolToken,
    e: &mut Challenge,
    held: usize,
) -> Any<Vec<String>> {
    let step = w.core.enrol_passkey_start(enrol, &w.browser, at(NOW));
    done(w, step, e, (1, 0))?;
    let label = CredentialLabel::parse("Phone")?;
    let step = w.core.enrol_passkey_finish(
        enrol,
        registration(&CHALLENGE)?,
        label,
        Older::Removed,
        &w.browser,
        at(NOW),
    );
    let enrolled = done(w, step, e, (2, held))?;
    let codes = enrolled.codes().unwrap_or_default().iter();
    Ok(codes.map(|code| code.display().to_string()).collect())
}

fn by_pair(w: &mut World, enrol: &EnrolToken, e: &mut Challenge, held: usize) -> Any<Vec<String>> {
    paired(w, enrol, e, (1, held))
}

fn recovered(w: &mut World, enrol: &EnrolToken, e: &mut Challenge) -> Any<Vec<String>> {
    let older = w.row(&Key::PasskeysOf(enrol.account().clone())).is_some();
    paired(w, enrol, e, (2 + usize::from(older), 0))
}

fn paired(
    w: &mut World,
    enrol: &EnrolToken,
    e: &mut Challenge,
    (applied, held): (usize, usize),
) -> Any<Vec<String>> {
    let choice = PasswordChoice::new(PASSWORD)?;
    let step = w.core.enrol_pair_start(enrol, choice, &w.browser, at(NOW));
    done(w, step, e, (1, held))?;
    let code = OtpCode::parse(CODE)?;
    let step = w
        .core
        .enrol_pair_finish(enrol, code, Older::Removed, &w.browser, at(NOW));
    let enrolled = done(w, step, e, (applied, held))?;
    let codes = enrolled.codes().unwrap_or_default().iter();
    Ok(codes.map(|code| code.display().to_string()).collect())
}

type Complete = fn(&mut World, &EnrolToken, &mut Challenge, usize) -> Any<Vec<String>>;

#[test]
fn no_session_without_a_login() -> Check {
    let ways: [Complete; 2] = [by_passkey, by_pair];
    let e = &mut Challenge(seeded(1));
    for complete in ways {
        let (mut w, token) = unfounded()?;
        let founder = Founder::new(
            Username::parse("eve")?,
            Email::parse("eve@example.org")?,
            FullName::parse("Eve")?,
        );
        let step = w.core.setup(&token, founder, &w.browser, at(NOW));
        let founded = done(&mut w, step, e, (2, 0))?;
        assert_eq!(founded.cause(), Cause::Setup);
        let codes = complete(&mut w, founded.token(), e, 0)?;
        assert_eq!(codes.len(), 10);

        let code = RecoveryCode::parse(codes.first().ok_or("no code")?)?;
        let who = ident_accounts::Identifier::parse("eve")?;
        let step = w.core.recover_with_code(&who, code, &w.browser, at(NOW));
        let recovery = done(&mut w, step, e, (1, 0))?;
        assert_eq!(recovery.cause(), Cause::RecoveryCode);
        recovered(&mut w, recovery.token(), e)?;
        assert_eq!(w.sessions(), 0);

        let mut w = World::paired(peppered(&[1])?, &phc(&[0x11; 16]))?;
        let session = w.session()?;
        let step = w.core.enrol_open(&session, &w.browser, at(NOW));
        let reopened = done(&mut w, step, e, (1, 1))?;
        assert_eq!(reopened.cause(), Cause::Session);
        complete(&mut w, reopened.token(), e, 1)?;

        w.addressed()?;
        let email = Email::parse("ada@example.org")?;
        let step = w.core.recover_by_email(&email, at(NOW));
        let ran = run(&mut w, step, e)?;
        assert_eq!((ran.applied, ran.guarding), (3, 0));
        let [Followup::Mail(mail)] = &ran.mail[..] else {
            return Err("no mail".into());
        };
        let link = mail.link().ok_or("no link")?;
        let step = w.core.redeem(link, &w.browser, at(NOW));
        let redeemed = done(&mut w, step, e, (1, 0))?;
        assert_eq!(redeemed.cause(), Cause::EmailLink);
        recovered(&mut w, redeemed.token(), e)?;
        assert_eq!(w.sessions(), 1);
    }
    Ok(())
}
