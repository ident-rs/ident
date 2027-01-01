use http::Response;
use ident_accounts::{AccountId, Core, Domain, Outcome as Finished, SessionToken, Step, Visit};
use ident_base::{
    After, Codec, Conflict, Effect, ErrorKind, Load, Outcome, PURGE_FRAME, Page, Receipt, Rows,
    ServeError, Slot, StoreKey, UnixTime, page_answer, purged_answer,
};
use ident_oidc_provider::{Admission, Key, Record};

use crate::authorize::unavailable;
use crate::breach;
use crate::followup::{Notices, queue_followups};
use crate::hasher;
use crate::problem::refused;
use crate::resend::{Lost, RESENDS, resend};
use crate::settle::{Reply, Settled, settle};
use crate::{
    Cause, Counter, Fault, Hasher, Later, Mint, Object, ObjectRpc, Outbound, ProblemType,
    ProviderKey, RowRpc, RpcError, Shell,
};

pub(crate) type Failed = ServeError<RpcError>;

fn failed(error: RpcError) -> Failed {
    match error {
        RpcError::Frame => ServeError::Frame(ErrorKind::Malformed.into()),
        RpcError::Store => ServeError::Store(RpcError::Store),
        _ => ServeError::Reply(ErrorKind::Malformed.into()),
    }
}

pub(crate) fn unread() -> Failed {
    ServeError::Reply(ErrorKind::Malformed.into())
}

fn unsettled(settled: &Settled) -> Failed {
    match settled {
        Settled::Foreign => ServeError::Reply(ErrorKind::WrongReceipt.into()),
        _ => unread(),
    }
}

fn lost(failed: &Failed) -> Lost {
    match failed {
        ServeError::Store(_) | ServeError::Reply(_) => Lost::Unknown,
        _ => Lost::Refused,
    }
}

const fn fault(failed: &Failed) -> Fault {
    match failed {
        ServeError::Store(_) => Fault::Store,
        ServeError::Reply(_) => Fault::Reply,
        _ => Fault::Frame,
    }
}

pub(crate) fn lost_to(failed: &Failed) -> Response<Vec<u8>> {
    Halt::Failed(fault(failed)).answer()
}

pub(crate) async fn load<S: Shell, K: StoreKey + Codec, R: Codec>(
    shell: &S,
    object: &Object,
    keys: &[K],
    now: UnixTime,
) -> Result<Rows<K, R>, Failed> {
    let load = Load::new(keys, now).map_err(ServeError::Frame)?;
    let frame = load.to_frame().map_err(ServeError::Frame)?;
    resent(async || read(shell, object, &load, frame.clone()).await).await
}

async fn resent<T>(send: impl AsyncFn() -> Result<T, Failed>) -> Result<T, Failed> {
    let mut left = RESENDS;
    loop {
        let failed = match send().await {
            Ok(answer) => return Ok(answer),
            Err(failed) => failed,
        };
        match resend(lost(&failed), left) {
            Some(fewer) => left = fewer,
            None => return Err(failed),
        }
    }
}

pub async fn rows<L: RowRpc, K: StoreKey + Codec>(
    rpc: &L,
    object: &Object,
    after: Option<K>,
    now: UnixTime,
) -> Result<Page<K>, Halt> {
    let after = After::new(after, now);
    let frame = after.to_frame().map_err(ServeError::Frame)?;
    let page = resent(async || {
        let reply = rpc.list(object, frame.clone()).await.map_err(failed)?;
        page_answer(&after, &reply).map_err(ServeError::Reply)
    });
    Ok(page.await?)
}

async fn read<S: Shell, K: StoreKey + Codec, R: Codec>(
    shell: &S,
    object: &Object,
    load: &Load<K>,
    frame: Vec<u8>,
) -> Result<Rows<K, R>, Failed> {
    let reply = shell.rpc().load(object, frame).await.map_err(failed)?;
    let rows = Rows::<K, R>::from_frame(&reply).map_err(ServeError::Reply)?;
    if rows.keys().eq(load.keys()) {
        Ok(rows)
    } else {
        Err(unread())
    }
}

pub(crate) async fn apply<S: Shell, K: StoreKey + Codec, R: Codec>(
    shell: &S,
    object: &Object,
    effect: &Effect<K, R>,
    now: UnixTime,
) -> Result<Result<Receipt, Conflict<K>>, Failed> {
    let frame = effect.to_frame(now).map_err(ServeError::Frame)?;
    resent(async || write(shell, object, effect, frame.clone()).await).await
}

async fn write<S: Shell, K: StoreKey + Codec, R: Codec>(
    shell: &S,
    object: &Object,
    effect: &Effect<K, R>,
    frame: Vec<u8>,
) -> Result<Result<Receipt, Conflict<K>>, Failed> {
    let reply = shell.rpc().apply(object, frame).await.map_err(failed)?;
    let (seen, conflict) = match Outcome::<K>::from_frame(&reply) {
        Ok(Outcome::Applied(id)) => (Reply::Applied(*id.as_bytes()), None),
        Ok(Outcome::Conflict(conflict)) => {
            let unguarded = conflict
                .failures()
                .iter()
                .filter(|(key, _)| !effect.guards().any(|guard| *guard.key() == key))
                .count();
            (Reply::Conflict { unguarded }, Some(conflict))
        }
        _ => (Reply::Unreadable, None),
    };
    match (settle(*effect.id().as_bytes(), seen), conflict) {
        (Settled::Mint, _) => Ok(Ok(shell.mint().receipt(effect))),
        (Settled::Again, Some(conflict)) => Ok(Err(conflict)),
        (settled, _) => Err(unsettled(&settled)),
    }
}

fn account_object(domain: &Domain) -> Option<Object> {
    match domain {
        Domain::Account(id) => Some(Object::Account(id.clone())),
        _ => None,
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Halt {
    Undecided,
    Failed(Fault),
    /// It is done, but a followup was not queued.
    Unsent,
}

impl From<Failed> for Halt {
    fn from(failed: Failed) -> Self {
        Self::Failed(fault(&failed))
    }
}

impl Halt {
    pub(crate) fn answer(self) -> Response<Vec<u8>> {
        match self {
            Self::Undecided => unavailable(),
            Self::Failed(fault) => {
                let mut response = unavailable();
                response.extensions_mut().insert(Cause::Store(fault));
                response
            }
            Self::Unsent => refused(ProblemType::Unavailable),
        }
    }
}

async fn finished<S: Shell, T>(shell: &S, outcome: Finished<T>) -> Result<(T, Notices), Halt> {
    let (verdict, followups, signals) = outcome.into_parts();
    for counter in signals.iter().filter_map(Counter::of) {
        shell.count(counter);
    }
    match queue_followups(shell, &followups).await {
        Ok(notices) => Ok((verdict, notices)),
        Err(_) => Err(Halt::Unsent),
    }
}

pub(crate) async fn purge<S: Shell>(shell: &S, account: &AccountId) -> Result<(), Failed> {
    let object = Object::Account(account.clone());
    let reply = shell.rpc().purge(&object, PURGE_FRAME.to_vec()).await;
    purged(&reply.map_err(failed)?)
}

fn purged(reply: &[u8]) -> Result<(), Failed> {
    purged_answer(reply).map_err(ServeError::Reply)
}

fn object(domain: &Domain) -> Option<Object> {
    match domain {
        Domain::Passkeys => Some(Object::Passkeys),
        Domain::Directory => Some(Object::Directory),
        Domain::Provider => Some(Object::Provider),
        other => account_object(other),
    }
}

pub async fn operate<S: Shell, T: 'static>(
    shell: &S,
    step: Step<T>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<T, Halt> {
    let (verdict, _) = noticed(shell, step, now, e).await?;
    Ok(verdict)
}

pub(crate) async fn noticed<S: Shell, T: 'static>(
    shell: &S,
    step: Step<T>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<(T, Notices), Halt> {
    let mut lost = None;
    let ended = carried(shell, step, now, e, &mut lost).await;
    if let Some(account) = lost {
        shell.after(Later::hand_on(account));
    }
    ended
}

pub(crate) async fn carried<S: Shell, T: 'static>(
    shell: &S,
    step: Step<T>,
    now: UnixTime,
    e: &mut S::Entropy,
    lost: &mut Option<AccountId>,
) -> Result<(T, Notices), Halt> {
    let mut step = step;
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = match object(load.domain()).ok_or_else(unread)? {
                    Object::Provider => provider_load(shell, load.keys(), now).await,
                    object => self::load(shell, &object, load.keys(), now).await,
                };
                match rows {
                    Ok(rows) => load.resume(rows, e),
                    Err(failed) => Step::Done(load.failed().ok_or(failed)?),
                }
            }
            Step::Commit(commit) => {
                let loser = commit.loser().cloned();
                let result = match object(commit.domain()).ok_or_else(unread)? {
                    Object::Provider => provider_apply(shell, commit.effect(), now).await,
                    object => apply(shell, &object, commit.effect(), now).await,
                };
                if let (Ok(Ok(_)), Some(account)) = (&result, loser) {
                    *lost = Some(account);
                }
                match result {
                    Ok(result) => commit.resume(result),
                    Err(failed) => Step::Done(commit.failed().ok_or(failed)?),
                }
            }
            Step::Fetch(fetch) => {
                let answer = shell.outbound().range(fetch.range()).await;
                fetch.resume(breach::reply(&answer), e)
            }
            Step::Hash(wait) => {
                let answer = shell.hasher().hash(wait.request().encode()).await;
                wait.resume(hasher::reply(answer), e)
            }
            Step::Done(outcome) => return finished(shell, outcome).await,
            _ => return Err(unread().into()),
        };
    }
}

pub(crate) async fn visit<S: Shell>(
    shell: &S,
    core: &Core,
    token: &SessionToken,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Visit, Halt> {
    let mut step = core.visit(token, now);
    loop {
        step = match step {
            Step::Load(load) => {
                let object = account_object(load.domain()).ok_or_else(unread)?;
                let rows = self::load::<S, ident_accounts::Key, ident_accounts::Record>(
                    shell,
                    &object,
                    load.keys(),
                    now,
                )
                .await?;
                load.resume(rows, e)
            }
            Step::Commit(commit) => {
                let object = account_object(commit.domain()).ok_or_else(unread)?;
                let result = apply(shell, &object, commit.effect(), now).await?;
                commit.resume(result)
            }
            Step::Done(outcome) => return Ok(finished(shell, outcome).await?.0),
            _ => return Err(unread().into()),
        };
    }
}

pub(crate) trait Held: StoreKey + Codec + Clone {
    type Record: Codec + Clone;

    fn wrap(self) -> ProviderKey;

    fn of(held: &ProviderKey) -> Option<&Self>;
}

impl Held for Key {
    type Record = Record;

    fn wrap(self) -> ProviderKey {
        ProviderKey::Provider(self)
    }

    fn of(held: &ProviderKey) -> Option<&Self> {
        match held {
            ProviderKey::Provider(key) => Some(key),
            _ => None,
        }
    }
}

impl Held for ident_accounts::Key {
    type Record = ident_accounts::Record;

    fn wrap(self) -> ProviderKey {
        ProviderKey::Core(self)
    }

    fn of(held: &ProviderKey) -> Option<&Self> {
        match held {
            ProviderKey::Core(key) => Some(key),
            _ => None,
        }
    }
}

pub(crate) async fn provider_load<S: Shell, K: Held>(
    shell: &S,
    keys: &[K],
    now: UnixTime,
) -> Result<Rows<K, K::Record>, Failed> {
    let wrapped: Vec<ProviderKey> = keys.iter().cloned().map(K::wrap).collect();
    let rows = load::<S, ProviderKey, K::Record>(shell, &Object::Provider, &wrapped, now).await?;
    let mut out = Rows::new();
    for (key, wrapped) in keys.iter().zip(&wrapped) {
        match rows.get(wrapped) {
            Some(Slot::Row(row)) => out.insert(key.clone(), Some(row.clone())),
            Some(Slot::Absent) => out.insert(key.clone(), None),
            Some(Slot::Corrupt) => out.corrupt(key.clone()),
            _ => return Err(unread()),
        };
    }
    Ok(out)
}

/// For the steps that let somebody in. An older release could write a client that is open to
/// everybody: nobody enters by it, and it is still told of a sign-out.
pub(crate) async fn entry_load<S: Shell>(
    shell: &S,
    keys: &[Key],
    now: UnixTime,
) -> Result<Rows<Key, Record>, Failed> {
    let mut rows = provider_load(shell, keys, now).await?;
    for key in keys {
        let open = matches!(
            rows.get(key),
            Some(Slot::Row(row)) if matches!(row.record(), Record::Client(client) if *client.admission() == Admission::EVERYBODY)
        );
        if open {
            rows.corrupt(*key);
        }
    }
    Ok(rows)
}

pub(crate) async fn provider_apply<S: Shell, K: Held>(
    shell: &S,
    effect: &Effect<K, K::Record>,
    now: UnixTime,
) -> Result<Result<Receipt, Conflict<K>>, Failed> {
    let lifted = effect
        .clone()
        .lift(K::wrap, |record| record)
        .map_err(ServeError::Frame)?;
    match apply(shell, &Object::Provider, &lifted, now).await? {
        Ok(receipt) => Ok(Ok(receipt)),
        Err(conflict) => unwrap_conflict(&conflict).map(Err),
    }
}

fn unwrap_conflict<K: Held>(conflict: &Conflict<ProviderKey>) -> Result<Conflict<K>, Failed> {
    let mut out: Option<Conflict<K>> = None;
    for (key, failure) in conflict.failures() {
        let key = K::of(key).ok_or_else(unread)?.clone();
        match out.as_mut() {
            Some(into) => {
                into.push(key, *failure);
            }
            None => out = Some(Conflict::new(key, *failure)),
        }
    }
    out.ok_or_else(unread)
}

#[cfg(test)]
mod tests {
    use ident_accounts::{AccountId, Domain};
    use ident_base::{ErrorKind, ServeError};

    use super::object;
    use super::{Halt, account_object, failed, lost, purged, unsettled};
    use crate::resend::Lost;
    use crate::settle::Settled;
    use crate::{Fault, Object, RpcError};

    #[test]
    fn each_failure_of_the_round_trip_keeps_its_own_class() {
        assert!(matches!(failed(RpcError::Frame), ServeError::Frame(_)));
        assert!(matches!(
            failed(RpcError::Store),
            ServeError::Store(RpcError::Store)
        ));
        assert!(matches!(failed(RpcError::Transport), ServeError::Reply(_)));
    }

    #[test]
    fn only_a_refused_frame_is_never_sent_again() {
        assert!(matches!(lost(&failed(RpcError::Frame)), Lost::Refused));
        assert!(matches!(lost(&failed(RpcError::Store)), Lost::Unknown));
        assert!(matches!(lost(&failed(RpcError::Transport)), Lost::Unknown));
        assert!(matches!(lost(&unsettled(&Settled::Foreign)), Lost::Unknown));
        assert!(matches!(lost(&unsettled(&Settled::Refuse)), Lost::Unknown));
    }

    #[test]
    fn a_reply_of_another_effects_id_is_a_wrong_receipt() {
        assert!(matches!(
            unsettled(&Settled::Foreign),
            ServeError::Reply(error) if error.kind() == ErrorKind::WrongReceipt
        ));
        for other in [Settled::Refuse, Settled::Again, Settled::Mint] {
            assert!(matches!(
                unsettled(&other),
                ServeError::Reply(error) if error.kind() == ErrorKind::Malformed
            ));
        }
    }

    #[test]
    fn only_an_accounts_domain_names_an_object() {
        let id = AccountId::generate(&mut ident_testkit::seeded(7));
        assert!(matches!(
            account_object(&Domain::Account(id.clone())),
            Some(Object::Account(named)) if named == id
        ));
        assert!(account_object(&Domain::Passkeys).is_none());
        assert!(account_object(&Domain::Directory).is_none());
        assert!(account_object(&Domain::Provider).is_none());
    }

    #[test]
    fn every_domain_of_core_names_its_object() {
        let id = AccountId::generate(&mut ident_testkit::seeded(9));
        assert!(matches!(object(&Domain::Passkeys), Some(Object::Passkeys)));
        assert!(matches!(
            object(&Domain::Account(id.clone())),
            Some(Object::Account(named)) if named == id
        ));
        assert!(matches!(
            object(&Domain::Directory),
            Some(Object::Directory)
        ));
        assert!(matches!(object(&Domain::Provider), Some(Object::Provider)));
    }

    #[test]
    fn only_the_purged_frame_answers_a_purge() {
        assert!(matches!(purged(&[1, 6]), Ok(())));
        for reply in [&[][..], &[1], &[1, 5], &[1, 6, 0]] {
            assert!(
                matches!(purged(reply), Err(ServeError::Reply(error)) if error.kind() == ErrorKind::Malformed),
                "{reply:?}"
            );
        }
    }

    #[test]
    fn an_operation_that_halts_answers_as_it_halted() {
        let undecided = Halt::from(failed(RpcError::Store));
        assert_eq!(undecided, Halt::Failed(Fault::Store));
        let bare = undecided.answer();
        assert_eq!((bare.status().as_u16(), bare.body().len()), (503, 0));
        let unsent = Halt::Unsent.answer();
        assert_eq!(unsent.status().as_u16(), 503);
        assert_eq!(
            unsent.body().as_slice(),
            br#"{"type":"https://ident.rs/problem/unavailable","title":"Temporarily unavailable","status":503}"#
        );
    }
}
