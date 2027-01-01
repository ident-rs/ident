use ident_accounts::{
    AccountId, Core, EMAIL_LINK_SECS, Email, Followup, LinkToken, Mail, MailTemplate, Refusal,
    Username,
};
use ident_base::{Entropy as _, UnixTime, b64url_encode};
use zeroize::Zeroizing;

use crate::logouts::{forgotten, wait};
use crate::sealed::{self, Plain};
use crate::{Counter, Deployment, SecretKind, SecretSource as _, Shell, rpc};

pub struct QueuedFollowup(Work);

enum Work {
    Mail(QueuedMail),
    Purge(AccountId),
}

pub const QUEUE_AAD_LABEL: &[u8] = b"ident/v1/followup";

pub const FOLLOWUP_MAX_AGE_SECS: u64 = 86_400;

pub struct QueuedMail {
    template: MailTemplate,
    to: Email,
    account: AccountId,
    username: Username,
    link: Option<Zeroizing<String>>,
    end: Option<UnixTime>,
    queued: UnixTime,
}

pub trait Outbox {
    fn send(&self, sealed: Vec<u8>) -> impl Future<Output = Result<(), OutboxError>>;
    /// Queues each notice alone, where no followup waits behind it. `Ok` says that all were taken.
    fn tell(&self, notices: Vec<Vec<u8>>) -> impl Future<Output = Result<(), OutboxError>>;
}

pub trait Mailer {
    /// `Refused` ends the mail, and any other error has it tried again.
    fn send(&self, mail: &QueuedMail) -> impl Future<Output = Result<(), OutboxError>>;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboxError {
    Unavailable,
    Refused,
    Expired,
    KekMissing,
    Unopenable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Notices {
    Queued,
    Lost,
}

const fn tag(template: MailTemplate) -> Option<u8> {
    match template {
        MailTemplate::Invite => Some(1),
        MailTemplate::Recovery => Some(2),
        MailTemplate::Notice => Some(3),
        MailTemplate::EmailChanged => Some(4),
        MailTemplate::NewBrowser => Some(5),
        MailTemplate::LastDay => Some(6),
        MailTemplate::DeviceAdded => Some(7),
        _ => None,
    }
}

const fn template(tag: u8) -> Option<MailTemplate> {
    match tag {
        1 => Some(MailTemplate::Invite),
        2 => Some(MailTemplate::Recovery),
        3 => Some(MailTemplate::Notice),
        4 => Some(MailTemplate::EmailChanged),
        5 => Some(MailTemplate::NewBrowser),
        6 => Some(MailTemplate::LastDay),
        7 => Some(MailTemplate::DeviceAdded),
        _ => None,
    }
}

pub(crate) fn mailed(link: &LinkToken) -> Zeroizing<String> {
    Zeroizing::new(format!("/link#{}", link.display()))
}

fn account(bytes: &[u8; 16]) -> Option<AccountId> {
    AccountId::parse(&b64url_encode(bytes)).ok()
}

impl QueuedMail {
    pub fn new(mail: &Mail, now: UnixTime) -> Self {
        Self {
            template: mail.template(),
            to: mail.to().clone(),
            account: mail.account().clone(),
            username: mail.username().clone(),
            link: mail.link().map(mailed),
            end: mail.end(),
            queued: now,
        }
    }

    pub const fn template(&self) -> MailTemplate {
        self.template
    }

    pub const fn to(&self) -> &Email {
        &self.to
    }

    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    /// When the mail was queued, before the answer of the request it tells of.
    pub const fn queued(&self) -> UnixTime {
        self.queued
    }

    pub const fn end(&self) -> Option<UnixTime> {
        self.end
    }

    fn link_ended(&self, now: UnixTime) -> bool {
        self.template == MailTemplate::Recovery
            && now >= self.queued.saturating_add(EMAIL_LINK_SECS)
    }

    /// `/link#<token>`, to follow the deployment's origin.
    pub fn link(&self) -> Option<&str> {
        self.link.as_ref().map(|link| link.as_str())
    }
}

impl QueuedFollowup {
    /// Nothing for a kind that this crate does not know.
    pub fn new(followup: &Followup, now: UnixTime) -> Option<Self> {
        match followup {
            Followup::Mail(mail) => {
                tag(mail.template())?;
                Some(Self(Work::Mail(QueuedMail::new(mail, now))))
            }
            Followup::Purge(account) => Some(Self(Work::Purge(account.clone()))),
            _ => None,
        }
    }

    fn write(&self) -> Option<Zeroizing<Vec<u8>>> {
        sealed::write(match &self.0 {
            Work::Mail(mail) => Plain::Mail {
                template: tag(mail.template)?,
                account: mail.account.as_bytes(),
                username: mail.username.as_str(),
                to: mail.to.as_str(),
                link: mail.link(),
                end: mail.end.map(UnixTime::secs),
            },
            Work::Purge(account) => Plain::Purge {
                account: account.as_bytes(),
            },
        })
    }

    fn read(bytes: &[u8], queued: UnixTime) -> Option<Self> {
        Some(Self(match sealed::read(bytes)? {
            Plain::Mail {
                template: tag, end, ..
            } if (template(tag)? == MailTemplate::LastDay) != end.is_some() => return None,
            Plain::Mail {
                template: tag,
                account: id,
                username,
                to,
                link,
                end,
            } => Work::Mail(QueuedMail {
                template: template(tag)?,
                to: Email::parse(to).ok()?,
                account: account(id)?,
                username: Username::parse(username).ok()?,
                link: link.map(|link| Zeroizing::new(link.to_owned())),
                end: end.map(UnixTime::new),
                queued,
            }),
            Plain::Purge { account: id } => Work::Purge(account(id)?),
        }))
    }

    pub async fn seal(&self, shell: &impl Shell) -> Result<Vec<u8>, OutboxError> {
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
        let mut nonce = [0; 12];
        shell.entropy().fill(&mut nonce);
        self.write()
            .and_then(|plain| {
                let of = (version, shell.now().secs());
                sealed::seal(&key, QUEUE_AAD_LABEL, of, nonce, &plain)
            })
            .ok_or(OutboxError::Unavailable)
    }

    pub async fn open(sealed: &[u8], shell: &impl Shell) -> Result<Self, OutboxError> {
        let sealed = sealed::parts(sealed).ok_or(OutboxError::Unopenable)?;
        let key = shell
            .secrets()
            .queue(sealed.version())
            .await
            .map_err(|_| OutboxError::Unavailable)?
            .ok_or(OutboxError::KekMissing)?;
        let plain = sealed::open(&key, QUEUE_AAD_LABEL, &sealed).ok_or(OutboxError::Unopenable)?;
        if sealed::expired(sealed.at(), shell.now().secs()) {
            return Err(OutboxError::Expired);
        }
        Self::read(&plain, UnixTime::new(sealed.at())).ok_or(OutboxError::Unopenable)
    }
}

pub async fn queue_followups<S: Shell>(
    shell: &S,
    followups: &[Followup],
) -> Result<Notices, OutboxError> {
    let mut answer = Ok(());
    let mut notices = Notices::Queued;
    for followup in followups {
        match queue(shell, followup).await {
            Err(_) if is_notice(followup) => {
                shell.count(Counter::FollowupUnqueued);
                notices = Notices::Lost;
            }
            queued => answer = answer.and(queued),
        }
    }
    answer.map(|()| notices)
}

const fn is_notice(followup: &Followup) -> bool {
    matches!(followup, Followup::Mail(mail) if mail.template().is_notice())
}

async fn queue<S: Shell>(shell: &S, followup: &Followup) -> Result<(), OutboxError> {
    let queued = QueuedFollowup::new(followup, shell.now()).ok_or(OutboxError::Unavailable)?;
    let sealed = queued.seal(shell).await?;
    shell.outbox().send(sealed).await
}

/// Carries out one delivery: `Ok` acknowledges it, and an error has it delivered again.
pub async fn run_followup<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    sealed: &[u8],
) -> Result<(), OutboxError> {
    match QueuedFollowup::open(sealed, shell).await {
        Ok(QueuedFollowup(Work::Mail(mail))) => deliver(shell, &mail).await,
        Ok(QueuedFollowup(Work::Purge(account))) => {
            forgotten(shell, deployment, &account)
                .await
                .map_err(|_| OutboxError::Unavailable)?;
            let purged = rpc::purge(shell, &account).await;
            purged.map_err(|_| OutboxError::Unavailable)
        }
        Err(OutboxError::Expired) => {
            shell.count(Counter::FollowupExpired);
            Ok(())
        }
        Err(OutboxError::KekMissing | OutboxError::Unopenable) => {
            shell.count(Counter::FollowupUnopenable);
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// The seconds until a followup that failed is tried again, or nothing if it would be past its age by then.
///
/// `attempts` counts from 1.
pub fn followup_wait(sealed: &[u8], attempts: u32, now: UnixTime) -> Option<u32> {
    let wait = wait(attempts);
    let next = now.saturating_add(u64::from(wait)).secs();
    let past = sealed::parts(sealed).is_some_and(|sealed| sealed::expired(sealed.at(), next));
    (!past).then_some(wait)
}

async fn deliver<S: Shell>(shell: &S, mail: &QueuedMail) -> Result<(), OutboxError> {
    let (now, mut e) = (shell.now(), shell.entropy());
    if mail.link_ended(now) {
        shell.count(Counter::LinkEnded);
        return Ok(());
    }
    let notice = mail.template.is_notice();
    if notice {
        match rpc::operate(shell, Core::count_notice(now), now, &mut e).await {
            Ok(Ok(())) => {}
            Ok(Err(Refusal::Full)) => {
                shell.count(Counter::NoticeCapped);
                return Ok(());
            }
            Ok(Err(_)) | Err(_) => return Err(OutboxError::Unavailable),
        }
    }
    let Err(error) = shell.mailer().send(mail).await else {
        return Ok(());
    };
    if notice {
        let later = shell.now();
        let _: Result<_, rpc::Halt> =
            rpc::operate(shell, Core::uncount_notice(now, later), later, &mut e).await;
    }
    if error == OutboxError::Refused {
        shell.count(Counter::MailRefused);
        return Ok(());
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use ident_accounts::{AccountId, LinkToken, MailTemplate};

    use super::{mailed, tag, template};

    #[test]
    fn a_link_is_mailed_with_its_token_in_the_fragment() -> Result<(), String> {
        let id = AccountId::generate(&mut ident_testkit::seeded(3));
        let text = format!("{id}.{}", ident_base::b64url_encode(&[0xab; 32]));
        let link = LinkToken::parse(&text).map_err(|_| "the token is not well formed")?;
        assert_eq!(mailed(&link).as_str(), format!("/link#{text}"));
        Ok(())
    }

    #[test]
    fn each_template_has_a_tag_of_its_own() {
        for (kind, byte) in [
            (MailTemplate::Invite, 1),
            (MailTemplate::Recovery, 2),
            (MailTemplate::Notice, 3),
            (MailTemplate::EmailChanged, 4),
            (MailTemplate::NewBrowser, 5),
            (MailTemplate::LastDay, 6),
            (MailTemplate::DeviceAdded, 7),
        ] {
            assert_eq!(tag(kind), Some(byte));
            assert_eq!(template(byte), Some(kind));
        }
        assert_eq!(template(0), None);
        assert_eq!(template(8), None);
    }
}
