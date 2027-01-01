use ident_base::{Codec, Effect, Entropy as _, Row, Secret, Slot, StoreKey, UnixTime};
use ident_oidc_provider::Ended;

use super::file::{Cut, Line};
use super::plan::{Batch, RestoreId, RestoreNote, RestoreStage, batches};
use crate::{
    BackupStore, Deployment, Object, ProviderKey, RowRpc, SecretsError, Shell, SignIn,
    StorageError, audit, rows, rpc, sealed, tell_applications,
};

pub const RESTORE_LEASE_SECS: u64 = 300;

/// Below the 1,000 calls that Cloudflare lets one invocation make.
const CALLS: u32 = 800;
const TELLING: u32 = 10;
const SAVED: u32 = 100;

const FORMAT: u8 = 1;
const DONE: u8 = 1;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreError {
    Secrets(SecretsError),
    Storage,
    Object,
    Busy,
}

impl From<SecretsError> for RestoreError {
    fn from(error: SecretsError) -> Self {
        Self::Secrets(error)
    }
}

impl From<StorageError> for RestoreError {
    fn from(_: StorageError) -> Self {
        Self::Storage
    }
}

enum Stop {
    Said(RestoreStage),
    Failed(RestoreError),
    Ended(RestoreError),
}

impl<E: Into<RestoreError>> From<E> for Stop {
    fn from(error: E) -> Self {
        Self::Failed(error.into())
    }
}

type Go<T> = Result<T, Stop>;

const fn lost() -> Stop {
    Stop::Failed(RestoreError::Object)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    id: RestoreId,
    done: bool,
    piece: u32,
    batch: u32,
    of: u32,
    untold: u32,
    until: u64,
}

impl State {
    fn write(&self) -> Vec<u8> {
        let mut out = vec![FORMAT, u8::from(self.done)];
        out.extend_from_slice(self.id.as_bytes());
        for number in [self.piece, self.batch, self.of, self.untold] {
            out.extend_from_slice(&number.to_be_bytes());
        }
        out.extend_from_slice(&self.until.to_be_bytes());
        out
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let mut cut = Cut(bytes);
        let (format, done) = (cut.byte()?, cut.byte()?);
        let state = Self {
            id: RestoreId::from_bytes(cut.array()?),
            done: done == DONE,
            piece: cut.number()?,
            batch: cut.number()?,
            of: cut.number()?,
            untold: cut.number()?,
            until: u64::from_be_bytes(cut.array()?),
        };
        (format == FORMAT && state.write() == bytes).then_some(state)
    }

    const fn under(&self) -> RestoreStage {
        RestoreStage::Under {
            done: self.piece,
            of: self.of,
        }
    }
}

async fn state<S: Shell>(shell: &S) -> Result<Option<(State, Row<()>)>, RestoreError> {
    let keys = [ProviderKey::Restore];
    let held =
        rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, shell.now()).await;
    match held.map_err(|_| RestoreError::Object)?.get(&keys[0]) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => {
            let state = State::read(row.record()).ok_or(RestoreError::Object)?;
            Ok(Some((state, Row::new((), row.version()))))
        }
        _ => Err(RestoreError::Object),
    }
}

async fn save<S: Shell>(
    shell: &S,
    seen: Option<&Row<()>>,
    next: &State,
) -> Result<Row<()>, RestoreError> {
    let mut e = shell.entropy();
    let (key, record) = (ProviderKey::Restore, next.write());
    let effect = match seen {
        Some(seen) => Effect::updated(&mut e, key, seen, record, None),
        None => Effect::created(&mut e, key, record, None),
    };
    let applied = rpc::apply(shell, &Object::Provider, &effect, shell.now()).await;
    applied
        .map_err(|_| RestoreError::Object)?
        .map_err(|_| RestoreError::Busy)?;
    match state(shell).await? {
        Some((held, row)) if held == *next => Ok(row),
        _ => Err(RestoreError::Busy),
    }
}

/// Until this holds a shell answers 503, takes no message and does no other scheduled work.
pub async fn is_restored<S: Shell>(shell: &S, id: &RestoreId) -> Result<bool, RestoreError> {
    let held = state(shell).await?;
    Ok(held.is_some_and(|(state, _)| state.id == *id && state.done))
}

pub struct RestoreKeys {
    /// Opens the pieces, until all are stored.
    pub pieces: Option<Secret<32>>,
    pub note: Secret<32>,
}

/// For a scheduled event to call until it is `Done`.
pub async fn run_restore<S: Shell<Rpc: RowRpc>, B: BackupStore>(
    shell: &S,
    deployment: &Deployment,
    store: &B,
    id: &RestoreId,
    keys: &RestoreKeys,
) -> Result<RestoreStage, RestoreError> {
    let held = state(shell).await?;
    let over = held
        .as_ref()
        .is_some_and(|(state, _)| state.id == *id && state.done);
    let run = Run {
        shell,
        deployment,
        store,
        id,
        keys,
        now: shell.now(),
    };
    let stage = match run.go(held).await {
        Ok(stage) | Err(Stop::Said(stage)) => stage,
        Err(Stop::Ended(error)) => return Err(error),
        Err(Stop::Failed(error)) => {
            if error == RestoreError::Object {
                let _ = run.note(RestoreStage::Unanswered).await;
            }
            return Err(error);
        }
    };
    if over || !matches!(stage, RestoreStage::Done { .. }) {
        run.note(stage).await?;
    }
    Ok(stage)
}

struct Run<'a, S, B> {
    shell: &'a S,
    deployment: &'a Deployment,
    store: &'a B,
    id: &'a RestoreId,
    keys: &'a RestoreKeys,
    now: UnixTime,
}

impl<S: Shell<Rpc: RowRpc>, B: BackupStore> Run<'_, S, B> {
    async fn go(&self, held: Option<(State, Row<()>)>) -> Go<RestoreStage> {
        let until = self.now.secs().saturating_add(RESTORE_LEASE_SECS);
        let (mut state, seen) = match held {
            None => {
                self.empty().await?;
                let first = State {
                    id: *self.id,
                    done: false,
                    piece: 0,
                    batch: 0,
                    of: 0,
                    untold: 0,
                    until,
                };
                (first, None)
            }
            Some((state, _)) if state.id != *self.id => {
                return Err(Stop::Said(RestoreStage::Occupied));
            }
            Some((state, _)) if state.done => {
                return Ok(RestoreStage::Done {
                    untold: state.untold,
                });
            }
            Some((state, _)) if state.until > self.now.secs() => {
                return Err(RestoreError::Busy.into());
            }
            Some((state, row)) => (State { until, ..state }, Some(row)),
        };
        let mut row = save(self.shell, seen.as_ref(), &state).await?;
        let ended = self.pieces(&mut state, &mut row).await;
        state.until = 0;
        if matches!(ended, Ok(())) && state.piece == state.of {
            let stage = RestoreStage::Done {
                untold: state.untold,
            };
            let ready = match self.dropped().await {
                Ok(()) => self.note(stage).await,
                lost => lost,
            };
            state.done = matches!(ready, Ok(()));
            let saved = save(self.shell, Some(&row), &state).await;
            ready?;
            saved.map_err(Stop::Ended)?;
            return Ok(stage);
        }
        save(self.shell, Some(&row), &state).await?;
        ended.map(|()| state.under())
    }

    async fn pieces(&self, state: &mut State, row: &mut Row<()>) -> Go<()> {
        let (mut calls, mut saved) = (0, 0);
        while state.of == 0 || state.piece < state.of {
            let (of, batches) = self.piece(state.piece).await?;
            if of <= state.piece || (state.of != 0 && state.of != of) {
                return Err(Stop::Said(RestoreStage::Piece));
            }
            state.of = of;
            let at = usize::try_from(state.batch).unwrap_or(usize::MAX);
            for batch in batches.into_iter().skip(at) {
                if calls >= CALLS {
                    return Ok(());
                }
                calls += match batch {
                    Batch::Rows(Object::Provider, lines) => {
                        self.stored::<ProviderKey>(&Object::Provider, lines).await?
                    }
                    Batch::Rows(object, lines) => {
                        self.stored::<ident_accounts::Key>(&object, lines).await?
                    }
                    Batch::Tell(account, after) => {
                        let (told, tries) = self.told(&account, after).await;
                        state.untold = state.untold.saturating_add(u32::from(!told));
                        tries * TELLING
                    }
                    Batch::Made(made) => {
                        let id = self.id.to_string();
                        let stored = audit::restored(self.shell, &id, made).await;
                        stored.map_err(|_| lost())?;
                        4
                    }
                };
                state.batch = state.batch.saturating_add(1);
                if calls >= saved + SAVED {
                    *row = save(self.shell, Some(row), state).await?;
                    saved = calls;
                }
            }
            (state.piece, state.batch) = (state.piece.saturating_add(1), 0);
            *row = save(self.shell, Some(row), state).await?;
        }
        Ok(())
    }

    async fn told(&self, account: &ident_accounts::AccountId, after: SignIn) -> (bool, u32) {
        for tries in 1..=2 {
            let all = Ended::All;
            let told = tell_applications(self.shell, self.deployment, account, all, after).await;
            if told.ok().is_some() {
                return (true, tries);
            }
        }
        (false, 2)
    }

    async fn dropped(&self) -> Result<(), RestoreError> {
        let note = self.id.note();
        for name in self.store.names(&self.id.prefix()).await? {
            if name != note {
                self.store.delete(&name).await?;
            }
        }
        Ok(())
    }

    async fn empty(&self) -> Go<()> {
        let rpc = self.shell.rpc();
        for object in [Object::Directory, Object::Passkeys] {
            let page = rows::<_, ident_accounts::Key>(rpc, &object, None, self.now).await;
            if !page.map_err(|_| lost())?.rows().is_empty() {
                return Err(Stop::Said(RestoreStage::Occupied));
            }
        }
        let page = rows::<_, ProviderKey>(rpc, &Object::Provider, None, self.now).await;
        if !page.map_err(|_| lost())?.rows().is_empty() {
            return Err(Stop::Said(RestoreStage::Occupied));
        }
        Ok(())
    }

    async fn piece(&self, number: u32) -> Go<(u32, Vec<Batch>)> {
        let key = self.keys.pieces.as_ref().ok_or(SecretsError::Missing)?;
        let name = self.id.piece(number);
        let bytes = self.store.get(&name).await?;
        let none = || Stop::Said(RestoreStage::Piece);
        let bytes = bytes.ok_or_else(none)?;
        let parts = sealed::parts(&bytes).ok_or_else(none)?;
        let clear = sealed::open(key, &RestoreId::label(&name), &parts);
        batches(&clear.ok_or_else(none)?).ok_or_else(none)
    }

    async fn stored<K: StoreKey + Codec + Clone>(
        &self,
        object: &Object,
        lines: Vec<Line>,
    ) -> Go<u32> {
        let live = |line: &Line| line.expiry.is_none_or(|expiry| expiry > self.now);
        let mut read = Vec::new();
        for line in lines.into_iter().filter(live) {
            let key = K::decode(&line.key).ok_or(Stop::Said(RestoreStage::Piece))?;
            read.push((key, line));
        }
        if read.is_empty() {
            return Ok(0);
        }
        let mut e = self.shell.entropy();
        let effect = read
            .iter()
            .fold(Effect::builder(&mut e), |builder, (key, line)| {
                builder.create(key.clone(), line.record.clone(), line.expiry)
            })
            .build();
        let effect = effect.map_err(|_| Stop::Said(RestoreStage::Piece))?;
        let applied = rpc::apply(self.shell, object, &effect, self.now).await;
        if applied.map_err(|_| lost())?.ok().is_some() {
            return Ok(1);
        }
        let keys: Vec<K> = read.iter().map(|(key, _)| key.clone()).collect();
        let held = rpc::load::<S, K, Vec<u8>>(self.shell, object, &keys, self.now).await;
        let held = held.map_err(|_| lost())?;
        let same = read.iter().all(|(key, line)| {
            matches!(held.get(key), Some(Slot::Row(row)) if *row.record() == line.record)
        });
        if same {
            Ok(2)
        } else {
            Err(Stop::Said(RestoreStage::Differs))
        }
    }

    async fn note(&self, stage: RestoreStage) -> Result<(), RestoreError> {
        let mut nonce = [0; 12];
        self.shell.entropy().fill(&mut nonce);
        let note = RestoreNote {
            stage,
            at: self.now,
        };
        let sealed = note.seal(self.id, &self.keys.note, nonce);
        let sealed = sealed.ok_or(SecretsError::Runtime)?;
        Ok(self.store.put(&self.id.note(), &sealed).await?)
    }
}
