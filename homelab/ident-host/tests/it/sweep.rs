use crate::common;

use common::member::{Member, mail_of};
use common::passkey::run;
use common::ring::{full, seeded_ring};
use common::{Check, Script, T0, at, block_on, deployed, ok};
use ident_accounts::{LAST_DAY_SETTLE_SECS, MailTemplate};
use ident_host::{Fault, Halt, Object, RpcError, Sweep, run_sweep};
use ident_testkit::seeded;

const END: u64 = T0 + 1_000_000;
const COME: u64 = END + LAST_DAY_SETTLE_SECS;
const NEAR: u64 = END - 604_800;

const fn one(told: usize, ended: usize, failed: usize) -> Sweep {
    Sweep {
        looked: 1,
        told,
        ended,
        purged: 0,
        failed,
    }
}

#[test]
fn a_sweep_reads_one_object_until_an_end_comes() -> Check {
    let member = Member::new()?;
    let (mem, core) = (member.mem(), &member.site.rig.core);
    seeded_ring(mem, &full()?)?;
    let set = core.set_end(
        member.site.first.token(),
        &member.account,
        None,
        Some(at(END)),
        mem.clock(),
    );
    ok(run(mem, set, &mut seeded(800))?)?;
    let sweep = |now: u64| {
        mem.forget();
        mem.seed.set(now);
        block_on(run_sweep(mem, Some(&deployed()?), at(now)))
    };

    assert_eq!(sweep(NEAR - 1)?, Ok(Sweep::default()));
    let calls = [(Object::Directory, "load"), (Object::Provider, "load")];
    assert_eq!(mem.calls(), calls);
    assert_eq!(sweep(NEAR)?, Ok(one(1, 0, 0)));
    let to = (
        MailTemplate::LastDay,
        "bob@example.org".to_owned(),
        member.account.to_string(),
        "bob".to_owned(),
        None,
    );
    assert_eq!(mail_of(mem)?, [to]);
    assert_eq!(mem.post.end.get(), Some(END));
    assert_eq!(sweep(NEAR)?, Ok(Sweep::default()));
    assert_eq!(sweep(COME - 1)?, Ok(Sweep::default()));

    mem.script(1, Script::Fail(RpcError::Frame));
    assert_eq!(sweep(COME)?, Ok(one(0, 0, 1)));
    mem.stuck.borrow_mut().clear();
    assert_eq!(sweep(COME + 3_599)?, Ok(Sweep::default()));
    mem.script(13, Script::Fail(RpcError::Frame));
    assert_eq!(
        sweep(COME + 3_600)?,
        Err(Halt::Failed(Fault::Frame)),
        "{:?}",
        mem.calls()
    );
    mem.stuck.borrow_mut().clear();
    assert_eq!(sweep(COME + 7_200)?, Ok(one(0, 0, 0)));
    assert_eq!(sweep(COME + 7_200)?, Ok(Sweep::default()));
    Ok(())
}
