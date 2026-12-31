use crate::common;

use common::member::{Member, mail_of, run_later};
use common::site::json;
use common::{Check, shape};
use ident_accounts::RECOVERY_MAIL_PER_DAY;

const BOB: &str = "bob@example.org";

#[test]
fn recover_by_email_takes_alike_for_known_and_unknown() -> Check {
    let nothing: fn(&Member) -> Check = |_| Ok(());
    let full: fn(&Member) -> Check = |member| {
        for n in 0..RECOVERY_MAIL_PER_DAY {
            member.ask(BOB, 730 + u64::from(n))?;
            run_later(member.mem())?;
        }
        let sent = mail_of(member.mem())?.len();
        assert_eq!(Ok(sent), usize::try_from(RECOVERY_MAIL_PER_DAY));
        Ok(())
    };
    let mut want = json("{}".to_owned());
    want.0 = 202;
    for (what, email, ready, mails) in [
        ("known", BOB, nothing, 1),
        ("unknown", "eve@example.org", nothing, 0),
        ("an admin's", "ada@example.org", nothing, 0),
        ("disabled", BOB, |member| member.disable(740), 0),
        ("capped", BOB, full, 0),
    ] {
        let member = Member::new()?;
        let mem = member.mem();
        ready(&member)?;
        mem.forget();
        mem.events.take();
        mem.counted.take();
        mem.asked.take();
        let draws = mem.draws.get();
        let got = member.ask(email, 750)?;
        assert_eq!(shape(&got), want, "{what}");
        assert_eq!(mem.calls(), Vec::new(), "{what}");
        assert_eq!(mem.draws.get(), draws, "{what}");
        assert_eq!(mem.post.sent.borrow().len(), 0, "{what}");
        assert_eq!(mem.asked.borrow().len(), 1, "{what}");
        let lines: Vec<String> = mem.events.borrow().iter().map(|one| one.line()).collect();
        let line = r#"{"route":"POST /api/v1/recover/email","status":202,"problem":null}"#;
        assert_eq!(lines, [line], "{what}");

        assert_eq!(run_later(mem)?, 1, "{what}");
        assert!(!mem.calls().is_empty(), "{what}");
        assert_eq!(mail_of(mem)?.len(), mails, "{what}");
    }
    Ok(())
}
