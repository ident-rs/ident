use ident_accounts::{
    AccountId, Core, EMAIL_LINK_SECS, Email, Followup, LinkToken, Mail, MailTemplate, Refusal,
    Username,
};
use ident_base::{Effect, Entropy as _, Row, Slot, UnixTime, b64url_encode};
use zeroize::Zeroizing;

use crate::logouts::{forgotten, forgotten_with_ring, wait};
use crate::sealed::{self, Plain};
use crate::{
    Counter, Deployment, Object, ProviderKey, RingKey, SecretKind, SecretSource as _, Shell, rpc,
};

pub struct QueuedFollowup(Work);

enum Work {
    Mail(QueuedMail),
    Purge(AccountId),
}

pub const QUEUE_AAD_LABEL: &[u8] = b"ident/v1/followup";

pub const FOLLOWUP_MAX_AGE_SECS: u64 = 86_400;

const PURGE_FORMAT: u8 = 0x01;
const PURGE_ATTEMPTS: u8 = 5;
const MAX_PURGES: usize = 1_024;
const SWEEP_PURGES: usize = 16;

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
        let mut e = shell.entropy();
        self.seal_with(shell, &mut e).await
    }

    async fn seal_with<S: Shell>(
        &self,
        shell: &S,
        e: &mut S::Entropy,
    ) -> Result<Vec<u8>, OutboxError> {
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
        e.fill(&mut nonce);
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
        let mut e = shell.entropy();
        if let Followup::Purge(account) = followup {
            let recorded = record_purge(shell, account, &mut e).await;
            answer = answer.and(recorded);
        }
        match queue(shell, followup, &mut e).await {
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

async fn queue<S: Shell>(
    shell: &S,
    followup: &Followup,
    e: &mut S::Entropy,
) -> Result<(), OutboxError> {
    let queued = QueuedFollowup::new(followup, shell.now()).ok_or(OutboxError::Unavailable)?;
    let sealed = queued.seal_with(shell, e).await?;
    shell.outbox().send(sealed).await
}

fn write_purges(all: &[AccountId]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + all.len() * 16);
    out.push(PURGE_FORMAT);
    for id in all {
        out.extend_from_slice(id.as_bytes());
    }
    out
}

fn read_purges(bytes: &[u8]) -> Option<Vec<AccountId>> {
    let (&PURGE_FORMAT, rest) = bytes.split_first()? else {
        return None;
    };
    let (chunks, tail) = rest.as_chunks::<16>();
    if !tail.is_empty() || chunks.len() > MAX_PURGES {
        return None;
    }
    let mut all = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let id = account(chunk)?;
        if all.last().is_some_and(|last| *last >= id) {
            return None;
        }
        all.push(id);
    }
    Some(all)
}

pub(crate) fn is_purges(bytes: &[u8]) -> bool {
    read_purges(bytes).is_some_and(|all| write_purges(&all) == bytes)
}

pub(crate) fn strip_purges(
    bytes: &[u8],
    live: &std::collections::BTreeSet<&AccountId>,
) -> Option<Vec<u8>> {
    let mut all = read_purges(bytes)?;
    all.retain(|id| !live.contains(id));
    (!all.is_empty()).then(|| write_purges(&all))
}

pub(crate) fn read_pending_purges(
    slot: Option<Slot<'_, Vec<u8>>>,
) -> Result<Vec<AccountId>, OutboxError> {
    match slot {
        Some(Slot::Absent) => Ok(Vec::new()),
        Some(Slot::Row(row)) => read_purges(row.record()).ok_or(OutboxError::Unavailable),
        _ => Err(OutboxError::Unavailable),
    }
}

async fn held_purges<S: Shell>(
    shell: &S,
) -> Result<(Option<Row<()>>, Vec<AccountId>), OutboxError> {
    let keys = [ProviderKey::Purges];
    let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, shell.now())
        .await
        .map_err(|_| OutboxError::Unavailable)?;
    match rows.get(&ProviderKey::Purges) {
        Some(Slot::Absent) => Ok((None, Vec::new())),
        Some(Slot::Row(row)) => {
            let all = read_purges(row.record()).ok_or(OutboxError::Unavailable)?;
            Ok((Some(Row::new((), row.version())), all))
        }
        _ => Err(OutboxError::Unavailable),
    }
}

async fn record_purge<S: Shell>(
    shell: &S,
    account: &AccountId,
    e: &mut S::Entropy,
) -> Result<(), OutboxError> {
    let now = shell.now();
    for _ in 0..PURGE_ATTEMPTS {
        let (row, mut all) = held_purges(shell).await?;
        let Err(at) = all.binary_search(account) else {
            return Ok(());
        };
        if all.len() >= MAX_PURGES {
            return Err(OutboxError::Unavailable);
        }
        all.insert(at, account.clone());
        let record = write_purges(&all);
        let builder = Effect::builder(e);
        let effect = match &row {
            Some(row) => builder.update(ProviderKey::Purges, row, record, None),
            None => builder.create(ProviderKey::Purges, record, None),
        };
        let effect = effect.build().map_err(|_| OutboxError::Unavailable)?;
        match rpc::apply(shell, &Object::Provider, &effect, now).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(_) => return Err(OutboxError::Unavailable),
        }
    }
    Err(OutboxError::Unavailable)
}

async fn clear_purges<S: Shell>(shell: &S, done: &[AccountId]) -> Result<(), OutboxError> {
    let (now, mut e) = (shell.now(), shell.entropy());
    for _ in 0..PURGE_ATTEMPTS {
        let (Some(row), mut all) = held_purges(shell).await? else {
            return Ok(());
        };
        let before = all.len();
        all.retain(|id| !done.contains(id));
        if all.len() == before {
            return Ok(());
        }
        let builder = Effect::builder(&mut e);
        let effect = if all.is_empty() {
            builder.delete(ProviderKey::Purges, &row)
        } else {
            builder.update(ProviderKey::Purges, &row, write_purges(&all), None)
        };
        let effect = effect.build().map_err(|_| OutboxError::Unavailable)?;
        match rpc::apply(shell, &Object::Provider, &effect, now).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(_) => return Err(OutboxError::Unavailable),
        }
    }
    Err(OutboxError::Unavailable)
}

async fn purge_one<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    account: &AccountId,
) -> Result<(), OutboxError> {
    forgotten(shell, deployment, account)
        .await
        .map_err(|_| OutboxError::Unavailable)?;
    let purged = rpc::purge(shell, account).await;
    purged.map_err(|_| OutboxError::Unavailable)
}

/// Carries out pending purges whose queue delivery was lost or never queued.
pub(crate) async fn sweep_purges<S: Shell>(
    shell: &S,
    deployment: Option<&Deployment>,
    pending: Vec<AccountId>,
) -> (usize, usize) {
    let mut done = Vec::new();
    let mut failed = 0;
    for account in pending.into_iter().take(SWEEP_PURGES) {
        let ok = match deployment {
            Some(deployment) => purge_one(shell, deployment, &account).await.ok().is_some(),
            None => false,
        };
        if ok {
            done.push(account);
        } else {
            failed += 1;
        }
    }
    let purged = done.len();
    if !done.is_empty() && clear_purges(shell, &done).await.ok().is_none() {
        failed += 1;
    }
    (purged, failed)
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
            let now = shell.now();
            let keys = [ProviderKey::Ring(RingKey::Head), ProviderKey::Purges];
            let (has_ring, pending) =
                match rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, now)
                    .await
                {
                    Ok(rows) => {
                        let has_ring = !matches!(
                            rows.get(&ProviderKey::Ring(RingKey::Head)),
                            Some(Slot::Absent)
                        );
                        let pending = read_pending_purges(rows.get(&ProviderKey::Purges))
                            .is_ok_and(|all| all.contains(&account));
                        (has_ring, pending)
                    }
                    Err(_) => (true, true),
                };
            if has_ring {
                forgotten_with_ring(shell, deployment, &account, now)
                    .await
                    .map_err(|_| OutboxError::Unavailable)?;
            }
            rpc::purge(shell, &account)
                .await
                .map_err(|_| OutboxError::Unavailable)?;
            if pending {
                let _ = clear_purges(shell, core::slice::from_ref(&account)).await;
            }
            Ok(())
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
    use ident_base::{Codec as _, MAX_RECORD_BYTES, b64url_encode};

    use super::{MAX_PURGES, is_purges, mailed, read_purges, tag, template, write_purges};
    use crate::ProviderKey;

    fn acct(byte: u8) -> Result<AccountId, String> {
        AccountId::parse(&b64url_encode(&[byte; 16])).map_err(|e| format!("{e:?}"))
    }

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

    #[test]
    fn pending_purges_row_is_sorted_bounded_and_uses_command_key_encoding() -> Result<(), String> {
        let key = ProviderKey::Purges;
        assert_eq!(key.encode(), [&[0x0d][..], b"ident/purges/all"].concat());
        assert_eq!(ProviderKey::decode(&key.encode()), Some(key));
        assert!(ProviderKey::Purges.lasting());

        let (a, b) = (acct(1)?, acct(2)?);
        let row = write_purges(&[a.clone(), b.clone()]);
        assert_eq!(row.len(), 1 + 32);
        assert_eq!(read_purges(&row), Some(vec![a.clone(), b.clone()]));
        assert!(is_purges(&row));
        assert!(is_purges(&[1]));
        assert_eq!(read_purges(&write_purges(&[b, a])), None, "unsorted");
        assert_eq!(
            read_purges(&write_purges(&[acct(1)?, acct(1)?])),
            None,
            "dup"
        );
        assert_eq!(read_purges(&[]), None);
        assert_eq!(read_purges(&[2]), None);
        assert_eq!(read_purges(&[1, 0]), None);

        let full: Vec<AccountId> = (0..MAX_PURGES)
            .map(|n| {
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&u64::try_from(n).unwrap_or(0).to_be_bytes());
                AccountId::parse(&b64url_encode(&bytes)).map_err(|e| format!("{e:?}"))
            })
            .collect::<Result<_, _>>()?;
        let encoded = write_purges(&full);
        assert!(encoded.len() <= MAX_RECORD_BYTES);
        assert!(is_purges(&encoded));

        let mut over = full;
        over.push(acct(255)?);
        assert_eq!(read_purges(&write_purges(&over)), None);
        Ok(())
    }
}
