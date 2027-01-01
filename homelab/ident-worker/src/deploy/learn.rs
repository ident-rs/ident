use ident_base::Secret;
use ident_host::{Command, DEPLOY_KEY, Order, Reply};

use super::MAIN;
use super::cloudflare::Account;
use super::cloudflare::api::Failed;
use super::operate::{PAUSE, Queues};
use super::restore::drawn;
use crate::entropy::source;
use crate::machine::Machine;
use crate::operator::QUESTION_KEY;

/// A secret of `ident`, which an update keeps. Without `IDENT_`, as `QUESTION_KEY`.
pub(super) const ADMINISTERED: &str = "HAS_ADMINISTRATOR";

/// For the new version to take the place of the one before, which drops the question.
const PATIENCE: u64 = 90;
const AGAIN: u64 = 10;

/// Whether there is an administrator, as the deployment itself says. Only a clear yes is noted there.
pub(super) fn learn(machine: &mut impl Machine, account: &Account) -> Option<bool> {
    machine.say("Asking the deployment whether there is an administrator ...");
    let (key, text) = drawn();
    account
        .put_secret(machine, MAIN, QUESTION_KEY, &text)
        .ok()?;
    let said = asked(machine, account, &key);
    let mut changes = vec![(QUESTION_KEY.to_owned(), None)];
    if said == Some(true) {
        changes.push((ADMINISTERED.to_owned(), Some("yes".to_owned())));
    }
    let changes = changes.iter().map(|(name, text)| (name, text.as_ref()));
    // after a failure the next update asks again, under another key
    let _ = account.change_secrets(machine, MAIN, changes);
    said
}

fn asked(machine: &mut impl Machine, account: &Account, key: &Secret<32>) -> Option<bool> {
    let queues = Queues::open(machine, account).ok()?;
    let mut e = source();
    let command = Command::new(Order::Administrator, &mut e);
    let begun = machine.now();
    let sealed = command.seal(DEPLOY_KEY, key, begun, &mut e)?;
    let end = begun.secs() + PATIENCE;
    let mut next = begun.secs();
    loop {
        let now = machine.now().secs();
        if now > end {
            return None;
        }
        if now >= next {
            next = now + AGAIN;
            // it is answered once, however often it is sent
            let pushed = account.push(machine, &queues.commands, &sealed);
            if matches!(pushed, Err(Failed::Refused { .. })) {
                return None;
            }
        }
        match queues.look(machine, account, &command, key) {
            Ok(Some(Reply::Administrator(is))) => return Some(is),
            Ok(Some(_)) => return None,
            Ok(None) | Err(_) => machine.wait(PAUSE),
        }
    }
}
