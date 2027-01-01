use std::io;

use super::cloudflare::Account;
use super::cloudflare::api::quoted;
use super::restore::CHANGED;
use super::{MAIN, released};
use crate::config::Variable;
use crate::machine::Machine;

/// Until then the version before can still answer.
const SETTLE: u64 = 10;
const PAUSE: u64 = 5;
const PATIENCE: u64 = 90;

/// What the deployment says at `/health`.
pub(super) enum Health {
    Ready,
    NotReady,
    /// Nothing of ours came back, for this reason.
    Silent(String),
}

impl Health {
    pub(super) fn of(machine: &mut impl Machine, host: &str) -> io::Result<Self> {
        let how = format!(
            "url = {}\nsilent\nshow-error\ngloboff\nproto = \"=https\"\nmax-time = 15\n",
            quoted(&format!("https://{host}/health"))
        );
        let answer = machine.curl(&how)?;
        Ok(match answer.out.trim_ascii_end() {
            b"ready" if answer.ok => Self::Ready,
            b"not ready" if answer.ok => Self::NotReady,
            _ if answer.ok => Self::Silent("something else answers there".to_owned()),
            _ => Self::Silent(answer.err.trim().to_owned()),
        })
    }
}

/// An update that is in place.
pub(super) struct Updated<'a> {
    pub(super) host: &'a str,
    /// What the deployment said before it.
    pub(super) before: Option<Health>,
    /// The commit that ran before it, and its own.
    pub(super) was: Option<&'a str>,
    pub(super) own: Option<&'a str>,
}

impl Updated<'_> {
    /// Says what runs now, once the deployment answers, and otherwise what helps.
    pub(super) fn seen(
        &self,
        machine: &mut impl Machine,
        account: &Account,
    ) -> Result<String, String> {
        machine.say("Asking the deployment whether it answers ...");
        let begun = machine.now().secs();
        machine.wait(SETTLE);
        let why = loop {
            let why = match (Health::of(machine, self.host), &self.before) {
                (Ok(Health::Ready), _) => {
                    let runs = self.runs(machine, account);
                    return Ok(format!("It answers and is ready. {runs}"));
                }
                (Ok(Health::NotReady), Some(Health::NotReady)) => {
                    let runs = self.runs(machine, account);
                    return Ok(format!(
                        "It answers that it is not ready, as it did before the update: a new deployment says so until its first signing keys are made. {runs}"
                    ));
                }
                (Ok(Health::NotReady), _) => "it says that it is not ready".to_owned(),
                (Ok(Health::Silent(why)), _) => why,
                (Err(e), _) => break format!("curl does not start: {e}"),
            };
            if machine.now().secs() >= begun + PATIENCE {
                break why;
            }
            machine.wait(PAUSE);
        };
        let host = self.host;
        let before = match self.before {
            Some(Health::Silent(_)) => {
                " It did not answer this computer before the update either, so the cause may be older, or here."
            }
            _ => "",
        };
        Err(format!(
            "The update is in place, and the deployment does not say that it is well. https://{host}/health: {why}.{before}

Open https://{host}/ in a browser. If you can sign in there, keep the update. If not:

{}

The log in the dashboard, under Workers, {MAIN}, Observability, says what is wrong.",
            self.back(machine)
        ))
    }

    fn runs(&self, machine: &mut impl Machine, account: &Account) -> String {
        let now = account.deployed(machine).ok();
        let now = now.and_then(|mut all| all.remove(Variable::Commit.name()));
        match (now.as_deref(), self.own, self.was) {
            (Some(now), own, Some(was)) if own != Some(now) && was == now => {
                format!("Cloudflare still names commit {now}, which ran before.")
            }
            (Some(now), own, _) if own != Some(now) => {
                format!("Commit {now} runs: another run has deployed it since.")
            }
            (Some(now), _, Some(was)) if was != now => {
                format!("Commit {now} runs now, and {was} ran before.")
            }
            (Some(now), ..) => format!("Commit {now} runs."),
            (None, ..) => "Cloudflare does not say which commit runs.".to_owned(),
        }
    }

    /// The way back to the version before.
    fn back(&self, machine: &mut impl Machine) -> String {
        let Some(was) = self.was else {
            return "The deployment did not name the commit that ran before. If you know which it was, deploy that one again.".to_owned();
        };
        let same = self.own == Some(was);
        let clean = was.strip_suffix(CHANGED).filter(|_| !same);
        let (to, back) = if same {
            (
                format!(
                    "This run brought no new commit: {was} ran before it too. If an earlier run brought it, go back to the commit before: the plan of that run says \"now ... runs\"."
                ),
                "THAT_COMMIT",
            )
        } else {
            let was = clean.unwrap_or(was);
            (format!("Go back to commit {was}, which ran before."), was)
        };
        let changes = clean.map_or("", |_| {
            "\nIt ran with changes that are in no commit: put them back first, if you have them."
        });
        let way = if matches!(released(machine), Ok(None)) {
            format!(
                "    git checkout {back}
    ident cloudflare deploy
For a commit before 0.1.2 the second line is `just deploy`, which needs Wrangler."
            )
        } else {
            format!(
                "Unpack the release whose file COMMIT says {back}, and in its folder worker:
    ./ident cloudflare deploy
For a release before 0.1.2 that is `./ident deploy`, which needs Wrangler."
            )
        };
        format!(
            "{to} Accounts, keys and settings stay.
{way}{changes}"
        )
    }
}
