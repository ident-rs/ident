use http::Uri;
use ident_accounts::{AccountId, Core, Regroup};
use ident_base::{Entropy as _, UnixTime};
use ident_oidc_provider::{
    Delivery, Ended, Group, LogoutNotice, LogoutRequest, Outcome, Provider, Step, Subject,
};
use zeroize::Zeroizing;

use crate::client::hold;
use crate::sealed;
use crate::serve::provider;
use crate::token::signature;
use crate::untold::{self, Why};
use crate::{
    Counter, Deployment, Halt, Outbound as _, Outbox as _, OutboxError, Ring, SecretKind,
    SecretSource as _, Shell, groups, rpc,
};

pub const LOGOUT_AAD_LABEL: &[u8] = b"logout-notice/v1";

/// How long a notice is tried, within the day that Cloudflare Queues keeps a message.
pub const LOGOUT_SECS: u64 = 72_000;

/// The same where the person can sign in again, for a late try would end that too.
pub const LOGOUT_AGAIN_SECS: u64 = 3_600;

const FIRST_WAIT_SECS: u32 = 30;

const LONGEST_WAIT_SECS: u32 = 10_800;

const UNWRITTEN_WAIT_SECS: u32 = 900;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignIn {
    Open,
    /// They cannot, at least to the application.
    Shut,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tried {
    Done,
    Again(u32),
}

struct Queued {
    notice: LogoutNotice,
    after: SignIn,
    at: u64,
}

const FORMAT: u8 = 2;

impl Queued {
    fn write(&self) -> Zeroizing<Vec<u8>> {
        let flags = [FORMAT, u8::from(self.after == SignIn::Open)];
        Zeroizing::new([&flags[..], &self.notice.encode()].concat())
    }

    fn read(bytes: &[u8], at: u64) -> Option<Self> {
        let ([format, open], notice) = bytes.split_first_chunk()?;
        if *format != FORMAT || *open > 1 {
            return None;
        }
        Some(Self {
            notice: LogoutNotice::decode(notice).ok()?,
            after: if *open == 1 {
                SignIn::Open
            } else {
                SignIn::Shut
            },
            at,
        })
    }

    const fn until(&self) -> u64 {
        let within = match (self.notice.session(), self.after) {
            (None, SignIn::Open) => LOGOUT_AGAIN_SECS,
            _ => LOGOUT_SECS,
        };
        self.at.saturating_add(within)
    }
}

pub(crate) fn wait(attempts: u32) -> u32 {
    let doubled = 2_u32.saturating_pow(attempts.saturating_sub(1));
    FIRST_WAIT_SECS
        .saturating_mul(doubled)
        .min(LONGEST_WAIT_SECS)
}

fn own(uri: &str, issuer: &str) -> bool {
    let host = |text: &str| {
        let uri = text.parse::<Uri>().ok()?;
        let host = uri.host()?.to_ascii_lowercase();
        Some(host.strip_suffix('.').unwrap_or(&host).to_owned())
    };
    match (host(uri), host(issuer)) {
        (Some(there), Some(here)) => there == here,
        _ => true,
    }
}

/// Call it once the change is written, or a person gets in on what was true before.
pub async fn tell_applications<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
    ended: Ended,
    after: SignIn,
) -> Result<usize, Halt> {
    let e = &mut shell.entropy();
    tell(shell, deployment, account, (ended, after), e).await
}

async fn tell<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
    (ended, after): (Ended, SignIn),
    e: &mut S::Entropy,
) -> Result<usize, Halt> {
    let (ring, provider) = provider(shell, deployment).await.ok_or(Halt::Undecided)?;
    hold(shell, &ring, &provider, &deployment.clients)
        .await
        .ok_or(Halt::Undecided)?;
    let notices = told(shell, &provider, account, ended, e).await?;
    let count = notices.len();
    let sealed = seal(shell, notices, after, e).await;
    let sealed = sealed.map_err(|_| Halt::Unsent)?;
    if !sealed.is_empty() {
        let taken = shell.outbox().tell(sealed).await;
        taken.map_err(|_| Halt::Unsent)?;
    }
    Ok(count)
}

pub(crate) async fn hand_on<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<(), Halt> {
    let untold = rpc::operate(shell, Core::untold(account, now), now, e).await?;
    let Some(untold) = untold.map_err(|_| Halt::Undecided)? else {
        return Ok(());
    };
    let regroup = groups::regroup(shell).await.map_err(|_| Halt::Undecided)?;
    for ended in untold.ended() {
        let after = match ended {
            Ended::Groups(_) => SignIn::Shut,
            _ if untold.open() => SignIn::Open,
            _ => SignIn::Shut,
        };
        tell(
            shell,
            deployment,
            account,
            (told_as(ended, regroup.as_ref())?, after),
            e,
        )
        .await?;
    }
    let told = rpc::operate(shell, Core::told(untold, now), now, e).await?;
    told.map_err(|_| Halt::Undecided)
}

fn told_as(ended: &Ended, regroup: Option<&Regroup>) -> Result<Ended, Halt> {
    let (Ended::Groups(groups), Some(regroup)) = (ended, regroup) else {
        return Ok(ended.clone());
    };
    let to = regroup.to().map(|to| Group::parse(to.as_str()));
    let to = to.transpose().map_err(|_| Halt::Undecided)?;
    let now = groups.iter().filter_map(|group| {
        if group.as_str() == regroup.from().as_str() {
            to.clone()
        } else {
            Some(group.clone())
        }
    });
    Ok(Ended::Groups(now.collect()))
}

pub(crate) async fn forgotten<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
) -> Result<(), Halt> {
    let now = shell.now();
    if let Ok(None) = Ring::read(shell, now).await {
        return Ok(());
    }
    forgotten_with_ring(shell, deployment, account, now).await
}

pub(crate) async fn forgotten_with_ring<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
    now: UnixTime,
) -> Result<(), Halt> {
    let e = &mut shell.entropy();
    hand_on(shell, deployment, account, now, e).await?;
    let (_, provider) = provider(shell, deployment).await.ok_or(Halt::Undecided)?;
    match run(
        shell,
        provider.forget_reached(&subject(account)?, now),
        now,
        e,
    )
    .await?
    {
        Outcome::Forgotten => Ok(()),
        _ => Err(Halt::Undecided),
    }
}

fn subject(account: &AccountId) -> Result<Subject, Halt> {
    Subject::parse(&account.to_string()).map_err(|_| Halt::Undecided)
}

async fn told<S: Shell>(
    shell: &S,
    provider: &Provider,
    account: &AccountId,
    ended: Ended,
    e: &mut S::Entropy,
) -> Result<Vec<LogoutNotice>, Halt> {
    let now = shell.now();
    match run(
        shell,
        provider.signed_out(&subject(account)?, ended, now),
        now,
        e,
    )
    .await?
    {
        Outcome::LogoutNotices(notices) => Ok(notices),
        _ => Err(Halt::Undecided),
    }
}

async fn run<S: Shell>(
    shell: &S,
    mut step: Step,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Outcome, Halt> {
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = rpc::provider_load(shell, load.keys(), now).await?;
                load.resume(rows, e)
            }
            Step::Commit(commit) => {
                let result = rpc::provider_apply(shell, commit.effect(), now).await?;
                commit.resume(result)
            }
            Step::Done(outcome) => return Ok(outcome),
            _ => return Err(Halt::Undecided),
        };
    }
}

async fn seal<S: Shell>(
    shell: &S,
    notices: Vec<LogoutNotice>,
    after: SignIn,
    e: &mut S::Entropy,
) -> Result<Vec<Vec<u8>>, OutboxError> {
    let secrets = shell.secrets();
    let version = secrets
        .versions(SecretKind::Kek)
        .and_then(|held| SecretKind::Kek.current(&held))
        .map_err(|_| OutboxError::Unavailable)?;
    let key = secrets
        .queue(version)
        .await
        .map_err(|_| OutboxError::Unavailable)?
        .ok_or(OutboxError::KekMissing)?;
    let at = shell.now().secs();
    notices
        .into_iter()
        .map(|notice| {
            let queued = Queued { notice, after, at };
            let mut nonce = [0; 12];
            e.fill(&mut nonce);
            sealed::seal(
                &key,
                LOGOUT_AAD_LABEL,
                (version, at),
                nonce,
                &queued.write(),
            )
            .ok_or(OutboxError::Unavailable)
        })
        .collect()
}

async fn open<S: Shell>(shell: &S, sealed: &[u8]) -> Result<Queued, OutboxError> {
    let parts = sealed::parts(sealed).ok_or(OutboxError::Unopenable)?;
    let key = shell
        .secrets()
        .queue(parts.version())
        .await
        .map_err(|_| OutboxError::Unavailable)?
        .ok_or(OutboxError::KekMissing)?;
    let plain = sealed::open(&key, LOGOUT_AAD_LABEL, &parts).ok_or(OutboxError::Unopenable)?;
    Queued::read(&plain, parts.at()).ok_or(OutboxError::Unopenable)
}

/// `attempts` counts from 1.
pub async fn run_notice<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    sealed: &[u8],
    attempts: u32,
) -> Tried {
    let queued = match open(shell, sealed).await {
        Ok(queued) => queued,
        Err(OutboxError::Unavailable) => return Tried::Again(wait(attempts)),
        Err(_) => return lost(shell, Counter::LogoutUnopenable),
    };
    let now = shell.now().secs();
    let delivery = if now > queued.until() {
        Delivery::Again
    } else {
        attempt(shell, deployment, &queued.notice).await
    };
    match delivery {
        Delivery::Told => Tried::Done,
        Delivery::Refused if queued.notice.is_spare() => Tried::Done,
        Delivery::Refused => ended(shell, &queued.notice, Why::Refused).await,
        _ => {
            let wait = wait(attempts);
            if now.saturating_add(u64::from(wait)) <= queued.until() {
                return Tried::Again(wait);
            }
            ended(shell, &queued.notice, Why::Unreached).await
        }
    }
}

fn lost<S: Shell>(shell: &S, counter: Counter) -> Tried {
    shell.count(counter);
    Tried::Done
}

async fn ended<S: Shell>(shell: &S, notice: &LogoutNotice, why: Why) -> Tried {
    let kept = match AccountId::parse(notice.subject().as_str()) {
        Ok(account) => untold::keep(shell, notice.client(), &account, why).await,
        Err(_) => None,
    };
    if kept.is_none() {
        return Tried::Again(UNWRITTEN_WAIT_SECS);
    }
    lost(
        shell,
        match why {
            Why::Refused => Counter::LogoutRefused,
            Why::Unreached => Counter::LogoutUnreached,
        },
    )
}

async fn attempt<S: Shell>(shell: &S, deployment: &Deployment, notice: &LogoutNotice) -> Delivery {
    if own(notice.uri(), deployment.issuer()) {
        return Delivery::Again;
    }
    let Some((ring, provider)) = provider(shell, deployment).await else {
        return Delivery::Again;
    };
    match request(shell, &ring, &provider, notice, shell.now()).await {
        Some(request) => Delivery::of(shell.outbound().tell(&request).await),
        None => Delivery::Again,
    }
}

async fn request<S: Shell>(
    shell: &S,
    ring: &Ring,
    provider: &Provider,
    notice: &LogoutNotice,
    now: UnixTime,
) -> Option<LogoutRequest> {
    let mut e = shell.entropy();
    let mut step = provider.logout_request(notice, now, &mut e);
    loop {
        step = match step {
            Step::Sign(request) => {
                let signature = signature(shell, ring, &request, &mut e).await?;
                request.resume(&signature)
            }
            Step::Done(Outcome::LogoutRequest(request)) => return Some(request),
            _ => return None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::{own, wait};

    #[test]
    fn the_tries_are_further_apart_each_time_and_at_most_three_hours() {
        let waits: Vec<u32> = (1..=12).map(wait).collect();
        assert_eq!(
            waits,
            [
                30, 60, 120, 240, 480, 960, 1_920, 3_840, 7_680, 10_800, 10_800, 10_800
            ]
        );
        assert_eq!(wait(0), 30);
        assert_eq!(wait(u32::MAX), 10_800);
    }

    #[test]
    fn an_address_of_the_deployment_itself_is_known_in_each_spelling() {
        let issuer = "https://id.example.org/base";
        for uri in [
            "https://id.example.org/bye",
            "https://ID.Example.org/bye",
            "https://id.example.org:8443/bye",
            "https://id.example.org.",
        ] {
            assert!(own(uri, issuer), "{uri}");
        }
        for uri in [
            "https://app.example.org/bye",
            "https://example.org/bye",
            "https://id.example.org.evil.example/",
            "https://app.example.org/?at=https://id.example.org",
        ] {
            assert!(!own(uri, issuer), "{uri}");
        }
    }
}
