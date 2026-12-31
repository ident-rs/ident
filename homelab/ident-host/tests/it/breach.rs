use crate::common;

use common::passkey::{core, founder, run};
use common::{Check, Mem, T0, at, block_on, ok};
use ident_accounts::{BrowserToken, Core, EnrolToken, PasswordChoice, Refusal};
use ident_host::{Halt, MAX_RANGE_BYTES, OutboundError, operate};
use ident_testkit::seeded;

/// Its SHA-1 is `ABF7A` and then `REST`, as `sha1sum` prints it.
const PASSWORD: &str = "correct horse battery staple";
const REST: &str = "AD6438836DBE526AA231ABDE2D0EEF74D42";
const OTHER: &str = "0018A45C4D1DEF81644B54AB7F969B88D65";

struct Open {
    mem: Mem,
    core: Core,
    browser: BrowserToken,
    enrol: EnrolToken,
}

type Ended = (Result<Option<Refusal>, Halt>, usize);

impl Open {
    fn new() -> Result<Self, String> {
        let (mem, (core, setup)) = (Mem::new(), core()?);
        let browser = BrowserToken::generate(&mut seeded(3));
        let step = core.setup(&setup, founder("ada")?, &browser, at(T0));
        let opened = ok(run(&mem, step, &mut seeded(5))?)?;
        let enrol = ok(EnrolToken::parse(&opened.token().display().to_string()))?;
        mem.forget();
        Ok(Self {
            mem,
            core,
            browser,
            enrol,
        })
    }

    fn start(
        &self,
        corpus: Result<Vec<u8>, OutboundError>,
    ) -> Result<(Ended, Vec<String>), String> {
        *self.mem.corpus.borrow_mut() = corpus;
        let choice = ok(PasswordChoice::new(PASSWORD))?;
        let step = self
            .core
            .enrol_pair_start(&self.enrol, choice, &self.browser, at(T0));
        let ended = block_on(operate(&self.mem, step, at(T0), &mut seeded(8)))?;
        assert!(self.mem.calls().iter().all(|(_, kind)| *kind == "load"));
        let hashes = self.mem.hasher.asked.take().len();
        Ok(((ended.map(Result::err), hashes), self.mem.ranges.take()))
    }
}

fn clear(len: usize) -> Vec<u8> {
    format!("{OTHER}:{}", "1".repeat(len - OTHER.len() - 1)).into_bytes()
}

#[test]
fn the_range_fetch_is_https_and_sends_only_the_range() -> Check {
    let open = Open::new()?;
    let listed = format!("{OTHER}:4\r\n{REST}:7\r\n").into_bytes();
    let asked = vec!["ABF7A".to_owned()];
    assert_eq!(
        open.start(Ok(listed))?,
        ((Ok(Some(Refusal::Breached)), 0), asked.clone())
    );
    let taken = (Ok(Some(Refusal::Unavailable)), 1);
    assert_eq!(open.start(Ok(clear(40)))?, (taken, asked));
    Ok(())
}

#[test]
fn a_range_of_the_length_and_form_of_the_public_service_is_read() -> Check {
    let open = Open::new()?;
    let body = |count: &str| {
        let lines = (0..2_500_u32).map(|n| match n {
            1_700 => format!("{REST}:{count}"),
            _ if n % 3 == 0 => format!("{n:035X}:0"),
            _ => format!("{n:035X}:{}", 123_456_789 >> (n % 27)),
        });
        lines.collect::<Vec<_>>().join("\r\n").into_bytes()
    };
    assert!(body("0").len() > 100_000);
    for (count, ended) in [
        ("52256179", (Ok(Some(Refusal::Breached)), 0)),
        ("0", (Ok(Some(Refusal::Unavailable)), 1)),
    ] {
        assert_eq!(open.start(Ok(body(count)))?.0, ended, "{count}");
    }
    Ok(())
}

#[test]
fn every_failed_fetch_answers_unavailable() -> Check {
    let open = Open::new()?;
    let refused = Ok(Some(Refusal::Unavailable));
    let (unread, taken) = ((refused, 0), (refused, 1));
    for (answer, ended) in [
        (Err(OutboundError::Unavailable), unread),
        (Ok(Vec::new()), unread),
        (Ok(b"<html></html>".to_vec()), unread),
        (Ok(clear(MAX_RANGE_BYTES + 1)), unread),
        (Ok(clear(MAX_RANGE_BYTES)), taken),
    ] {
        let of = answer.as_ref().map(Vec::len).map_err(|error| *error);
        let (got, asked) = open.start(answer)?;
        assert_eq!((got, asked.len()), (ended, 1), "{of:?}");
    }
    assert_eq!(MAX_RANGE_BYTES, 262_144);
    Ok(())
}
