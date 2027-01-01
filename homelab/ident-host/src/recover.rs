use http::{Response, StatusCode};
use ident_accounts::{Accepted, AccountId, Core, Email, Step};
use ident_base::UnixTime;

use crate::groups::{Most, follow};
use crate::logouts::hand_on;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::run;
use crate::setup::opened;
use crate::start::{browser, offered};
use crate::{Asked, Counter, Deployment, Halt, ProblemType, Shell, api, boot, rpc};

#[must_use]
pub struct Later(Work);

enum Work {
    Recover(Step<Accepted>, UnixTime),
    HandOn(AccountId),
    FirstKeys,
    Regroup,
}

impl Later {
    pub(crate) const fn hand_on(account: AccountId) -> Self {
        Self(Work::HandOn(account))
    }

    pub(crate) const fn first_keys() -> Self {
        Self(Work::FirstKeys)
    }

    pub(crate) const fn regroup() -> Self {
        Self(Work::Regroup)
    }

    pub async fn run<S: Shell>(self, shell: &S, deployment: &Deployment) {
        let (step, now) = match self.0 {
            Work::Recover(step, now) => (step, now),
            Work::HandOn(account) => {
                let (now, e) = (shell.now(), &mut shell.entropy());
                let _: Result<(), Halt> = hand_on(shell, deployment, &account, now, e).await;
                return;
            }
            Work::Regroup => {
                let _: Result<bool, Halt> = follow(shell, Most::ALONE).await;
                return;
            }
            Work::FirstKeys => {
                let declared = Asked::of(deployment.clients.pairs().collect());
                return boot::begin(shell, declared, shell.now()).await;
            }
        };
        let ended = rpc::operate(shell, step, now, &mut shell.entropy()).await;
        match ended {
            Ok(_) => {}
            Err(Halt::Unsent) => shell.count(Counter::FollowupUnqueued),
            Err(Halt::Undecided | Halt::Failed(_)) => shell.count(Counter::FollowupUndecided),
        }
    }
}

pub(crate) async fn by_code<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((who, code)) = body::<api::RecoverCode>(posted).and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let (browser, fresh) = browser(posted.request(), &mut e);
    let step = core.recover_with_code(&who, code, &browser, now);
    match run(shell, step, now, &mut e).await {
        Ok(enrolment) => opened(&enrolment, fresh.then_some(&browser)),
        Err(answer) => answer,
    }
}

pub(crate) fn by_email<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let read = body::<api::RecoverEmail>(posted);
    let Some(email) = read.and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    shell.after(later(core, &email, shell.now()));
    let mut response = offered(Some(b"{}".to_vec()), None);
    *response.status_mut() = StatusCode::ACCEPTED;
    response
}

fn later(core: &Core, email: &Email, now: UnixTime) -> Later {
    Later(Work::Recover(core.recover_by_email(email, now), now))
}
