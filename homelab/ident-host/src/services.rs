use std::collections::BTreeSet;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use http::header::CONTENT_TYPE;
use http::{HeaderValue, Request, Response, StatusCode};
use ident_accounts::{AccountView, Core, Groups, PairState, Regroup, Role, SessionToken};
use ident_base::{
    Builder, Effect, Entropy, MAX_RECORD_BYTES, Row, Rows, Slot, UnixTime, b64url_decode,
    b64url_encode,
};
use sha2::{Digest as _, Sha256};

use crate::api::Texts;
use crate::audit::{self, Act, Acting, Change, Deed, On, settled};
use crate::authorize::{bare, unavailable};
use crate::groups::Use;
use crate::logo::{MAX_LOGO, is_logo};
use crate::operator::waiting;
use crate::pair::body;
use crate::picture::{Kind, MAX_PARTS, MAX_PICTURE, MAX_PICTURES, PART, judged};
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::asked;
use crate::start::offered;
use crate::{
    Deployment, LastBackup, Object, ProblemType, ProviderKey, SecretKind, Shell, api, groups,
    layer, messages, rpc,
};

const MAX_SERVICES: usize = 64;

pub(crate) const ATTEMPTS: u8 = 3;

const ROW_FORMAT: u8 = 0x01;
const WITH_LOGO: u8 = 0x02;
const WITH_PICTURES: u8 = 0x03;
const ENTRY: usize = 22;

pub(crate) type Id = [u8; 16];
type Mark = [u8; 16];
pub(crate) type Answer<T> = Result<T, Response<Vec<u8>>>;
pub(crate) type Held = Rows<ProviderKey, Vec<u8>>;

struct Index {
    row: Option<Row<()>>,
    ids: Vec<Id>,
    texts: Texts,
}

impl Index {
    fn version(&self) -> Option<u64> {
        self.row.as_ref().map(|row| row.version().get())
    }
}

fn index_row(ids: &[Id], texts: &Texts) -> Option<Vec<u8>> {
    let mut out = vec![ROW_FORMAT, u8::try_from(ids.len()).ok()?];
    out.extend(ids.iter().flatten());
    if !texts.is_empty() {
        out.extend(serde_json::to_vec(texts).ok()?);
    }
    Some(out)
}

fn listed(bytes: &[u8]) -> Option<(Vec<Id>, Texts)> {
    let ([_, count], rest) = bytes.split_first_chunk()?;
    let (ids, json) = rest.split_at_checked(usize::from(*count) * 16)?;
    let ids: Vec<Id> = ids
        .chunks(16)
        .map(|id| id.try_into().ok())
        .collect::<Option<_>>()?;
    let texts = match json {
        [] => Texts::default(),
        json => serde_json::from_slice(json).ok()?,
    };
    let twice = |(at, id)| ids.iter().skip(at + 1).any(|other| other == id);
    let whole = ids.len() <= MAX_SERVICES
        && !ids.iter().enumerate().any(twice)
        && texts.fits()
        && index_row(&ids, &texts)? == bytes;
    whole.then_some((ids, texts))
}

pub(crate) fn is_index(bytes: &[u8]) -> bool {
    listed(bytes).is_some()
}

pub(crate) fn is_service(bytes: &[u8]) -> bool {
    read(bytes).is_some()
}

/// The services in no group of which an administrator said that nobody shall see them.
#[derive(Default)]
struct Hidden<'a> {
    ids: BTreeSet<Id>,
    row: Option<&'a Row<Vec<u8>>>,
}

fn hidden_row(ids: &BTreeSet<Id>) -> Vec<u8> {
    [ROW_FORMAT]
        .into_iter()
        .chain(ids.iter().flatten().copied())
        .collect()
}

fn hidden(bytes: &[u8]) -> Option<BTreeSet<Id>> {
    let ids = bytes.strip_prefix(&[ROW_FORMAT])?.chunks(16);
    let ids: BTreeSet<Id> = ids.map(|id| id.try_into().ok()).collect::<Option<_>>()?;
    (ids.len() <= MAX_SERVICES && hidden_row(&ids) == bytes).then_some(ids)
}

pub(crate) fn is_hidden(bytes: &[u8]) -> bool {
    hidden(bytes).is_some()
}

impl<'a> Hidden<'a> {
    fn of(rows: &'a Held) -> Answer<Self> {
        let server = || refused(ProblemType::Server);
        match rows.get(&ProviderKey::Hidden) {
            Some(Slot::Absent) => Ok(Self::default()),
            Some(Slot::Row(row)) => Ok(Self {
                ids: hidden(row.record()).ok_or_else(server)?,
                row: Some(row),
            }),
            _ => Err(server()),
        }
    }

    /// The row is always guarded, so that no word is lost or kept beside another change.
    fn written(
        &self,
        builder: Builder<ProviderKey, Vec<u8>>,
        id: Id,
        hide: bool,
    ) -> Builder<ProviderKey, Vec<u8>> {
        let key = ProviderKey::Hidden;
        let mut ids = self.ids.clone();
        let changed = if hide {
            ids.insert(id)
        } else {
            ids.remove(&id)
        };
        match self.row {
            Some(seen) if changed => builder.update(key, seen, hidden_row(&ids), None),
            Some(seen) => builder.expect(key, seen),
            None if changed => builder.create(key, hidden_row(&ids), None),
            None => builder.expect_absent(key),
        }
    }
}

pub(crate) fn is_logo_row(bytes: &[u8]) -> bool {
    bytes.strip_prefix(&[ROW_FORMAT]).is_some_and(is_logo)
}

pub(crate) fn is_part(bytes: &[u8]) -> bool {
    matches!(bytes.strip_prefix(&[ROW_FORMAT]), Some([_, ..]))
}

fn have_room(texts: &Texts) -> bool {
    let room = 2 + 16 * MAX_SERVICES;
    serde_json::to_vec(texts).is_ok_and(|json| json.len() + room <= MAX_RECORD_BYTES)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Picture {
    mark: Mark,
    kind: Kind,
    width: u16,
    height: u16,
    parts: u8,
}

impl Picture {
    fn entry(&self) -> Vec<u8> {
        let kind = match self.kind {
            Kind::Png => 1,
            Kind::Jpeg => 2,
        };
        let mut out = self.mark.to_vec();
        out.push(kind);
        out.extend(self.width.to_be_bytes());
        out.extend(self.height.to_be_bytes());
        out.push(self.parts);
        out
    }

    fn read(entry: &[u8; ENTRY]) -> Option<Self> {
        let (mark, rest) = entry.split_first_chunk()?;
        let [kind, w1, w0, h1, h0, parts] = rest else {
            return None;
        };
        Some(Self {
            mark: *mark,
            kind: match kind {
                1 => Kind::Png,
                2 => Kind::Jpeg,
                _ => return None,
            },
            width: u16::from_be_bytes([*w1, *w0]),
            height: u16::from_be_bytes([*h1, *h0]),
            parts: *parts,
        })
    }

    fn keys(&self, id: Id) -> impl Iterator<Item = ProviderKey> {
        let mark = self.mark;
        (0..self.parts).map(move |part| ProviderKey::Picture(id, mark, part))
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Kept {
    service: api::Service,
    logo: Option<Mark>,
    pictures: Vec<Picture>,
}

impl Kept {
    fn logo(&self) -> Option<String> {
        self.logo.as_ref().map(|mark| b64url_encode(mark))
    }

    fn pictures(&self) -> Vec<api::Picture> {
        let shown = |picture: &Picture| api::Picture {
            id: b64url_encode(&picture.mark),
            width: picture.width,
            height: picture.height,
        };
        self.pictures.iter().map(shown).collect()
    }

    fn has_room(&self) -> bool {
        let room = 1 + 16 + 2 + MAX_PICTURES * ENTRY;
        serde_json::to_vec(&self.service).is_ok_and(|json| json.len() + room <= MAX_RECORD_BYTES)
    }

    fn row(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        if !self.pictures.is_empty() {
            out.extend([WITH_PICTURES, u8::try_from(self.pictures.len()).ok()?]);
            out.extend(self.pictures.iter().flat_map(Picture::entry));
        }
        match &self.logo {
            Some(mark) => {
                out.push(WITH_LOGO);
                out.extend(mark);
            }
            None => out.push(ROW_FORMAT),
        }
        out.extend(serde_json::to_vec(&self.service).ok()?);
        Some(out)
    }
}

fn read(bytes: &[u8]) -> Option<Kept> {
    let (pictures, rest) = match bytes {
        [WITH_PICTURES, count, rest @ ..] => {
            let (entries, rest) = rest.split_at_checked(usize::from(*count) * ENTRY)?;
            let entries = entries.chunks(ENTRY).map(|entry| entry.try_into().ok());
            let read = entries.map(|entry| Picture::read(entry?));
            (read.collect::<Option<Vec<_>>>()?, rest)
        }
        _ => (Vec::new(), bytes),
    };
    let (logo, json) = match rest.split_first()? {
        (&WITH_LOGO, rest) => {
            let (mark, json) = rest.split_first_chunk()?;
            (Some(*mark), json)
        }
        (_, json) => (None, json),
    };
    let kept = Kept {
        service: serde_json::from_slice(json).ok()?,
        logo,
        pictures,
    };
    let whole = kept.service.fits()
        && kept.pictures.len() <= MAX_PICTURES
        && kept.pictures.iter().all(|one| one.parts <= MAX_PARTS)
        && kept.row()? == bytes;
    whole.then_some(kept)
}

pub(crate) fn is_id(text: &str) -> bool {
    named(text).is_some()
}

fn named(text: &str) -> Option<Id> {
    b64url_decode(text).ok()?.try_into().ok()
}

pub(crate) fn target(request: &Request<Vec<u8>>) -> Answer<Id> {
    let path = request.uri().path();
    let last = path
        .strip_suffix("/logo")
        .or_else(|| path.strip_suffix("/picture"))
        .or_else(|| path.strip_suffix("/nobody"))
        .unwrap_or(path)
        .rsplit('/')
        .next();
    last.and_then(named)
        .ok_or_else(|| refused(ProblemType::Malformed))
}

pub(crate) async fn load<S: Shell>(shell: &S, keys: &[ProviderKey]) -> Answer<Held> {
    rpc::load(shell, &Object::Provider, keys, shell.now())
        .await
        .map_err(|failed| rpc::lost_to(&failed))
}

fn index_of(rows: &Held) -> Answer<Index> {
    match rows.get(&ProviderKey::Services) {
        Some(Slot::Absent) => Ok(Index {
            row: None,
            ids: Vec::new(),
            texts: Texts::default(),
        }),
        Some(Slot::Row(row)) => match listed(row.record()) {
            Some((ids, texts)) => Ok(Index {
                row: Some(Row::new((), row.version())),
                ids,
                texts,
            }),
            None => Err(refused(ProblemType::Server)),
        },
        _ => Err(refused(ProblemType::Server)),
    }
}

fn service_of(rows: &Held, id: Id) -> Answer<Kept> {
    match rows.get(&ProviderKey::Service(id)) {
        Some(Slot::Absent) => Err(refused(ProblemType::Missing)),
        Some(Slot::Row(row)) => read(row.record()).ok_or_else(|| refused(ProblemType::Server)),
        _ => Err(refused(ProblemType::Server)),
    }
}

/// `more` comes with the list, in the same call.
async fn every<S: Shell>(
    shell: &S,
    more: &[ProviderKey],
) -> Answer<(Index, Vec<(Id, Kept)>, Held)> {
    let (index, rows, held) = listing(shell, more).await?;
    let mut found = Vec::new();
    for id in &index.ids {
        let Ok(service) = service_of(&rows, *id) else {
            return Err(refused(ProblemType::Server));
        };
        found.push((*id, service));
    }
    Ok((index, found, held))
}

async fn listing<S: Shell>(shell: &S, more: &[ProviderKey]) -> Answer<(Index, Held, Held)> {
    let list = [ProviderKey::Services];
    let first = [&list, more].concat();
    for _ in 0..ATTEMPTS {
        let held = load(shell, &first).await?;
        let index = index_of(&held)?;
        if index.ids.is_empty() {
            return Ok((index, Rows::new(), held));
        }
        let services = index.ids.iter().copied().map(ProviderKey::Service);
        let keys: Vec<ProviderKey> = list.iter().cloned().chain(services).collect();
        let rows = load(shell, &keys).await?;
        if index_of(&rows)?.version() == index.version() {
            return Ok((index, rows, held));
        }
    }
    Err(refused(ProblemType::Busy))
}

pub(crate) fn shown<T: serde::Serialize>(outcome: Answer<T>) -> Response<Vec<u8>> {
    match outcome {
        Ok(body) => offered(serde_json::to_vec(&body).ok(), None),
        Err(answer) => answer,
    }
}

pub(crate) async fn person<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Answer<AccountView> {
    let step = |token: &SessionToken, now| core.overview(token, now);
    asked(shell, request, step).await
}

pub(crate) async fn beside<P, T>(
    person: impl Future<Output = Answer<P>>,
    rows: impl Future<Output = Answer<T>>,
) -> Answer<(P, T)> {
    let (mut person, mut rows) = (pin!(person), pin!(rows));
    let (mut who, mut what) = (None, None);
    poll_fn(|cx| {
        if who.is_none()
            && let Poll::Ready(ready) = person.as_mut().poll(cx)
        {
            match ready {
                Ok(ready) => who = Some(ready),
                Err(answer) => return Poll::Ready(Err(answer)),
            }
        }
        if what.is_none()
            && let Poll::Ready(ready) = rows.as_mut().poll(cx)
        {
            what = Some(ready);
        }
        match (who.take(), what.take()) {
            (Some(who), Some(what)) => Poll::Ready(what.map(|what| (who, what))),
            waiting => {
                (who, what) = waiting;
                Poll::Pending
            }
        }
    })
    .await
}

fn one_passkey(person: &AccountView, passwords: bool) -> bool {
    let another = passwords && person.pair() == PairState::Set;
    person.passkeys().len() == 1 && !another
}

fn seen_in(groups: &Groups, texts: Texts, mut all: Vec<(Id, Kept)>) -> api::Services {
    all.retain(|(_, kept)| kept.service.seen_by(groups));
    let headings = all.iter().map(|(_, kept)| kept.service.heading.as_str());
    api::Services {
        version: None,
        since: None,
        texts: texts.among(&headings.collect::<Vec<_>>()),
        services: all
            .into_iter()
            .map(|(id, kept)| api::Tile::of(b64url_encode(&id), kept.logo(), kept.service))
            .collect(),
        reminders: Vec::new(),
    }
}

fn unseen(all: &[(Id, Kept)], rows: &Held) -> Vec<api::Named> {
    let hidden = Hidden::of(rows).unwrap_or_default();
    let unseen = all
        .iter()
        .filter(|(id, kept)| kept.service.groups().is_empty() && !hidden.ids.contains(id));
    unseen
        .map(|(id, kept)| api::Named {
            id: b64url_encode(id),
            name: kept.service.name().to_owned(),
        })
        .collect()
}

pub(crate) async fn own<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let who = async {
            let person = person(shell, core, request).await?;
            let mut kept = Vec::new();
            if person.role() == Role::Admin {
                if shell.last_backup().await.overdue(shell.now()) {
                    kept.push(api::Reminder::BackupOverdue);
                }
                kept.extend(waiting(shell).await.into_iter().map(|kind| match kind {
                    SecretKind::Kek => api::Reminder::RotateKek,
                    SecretKind::Pepper => api::Reminder::RotatePepper,
                }));
            }
            Ok((person, kept))
        };
        let other = vec![ProviderKey::Regroup, ProviderKey::Hidden];
        let more = [messages::slots(), other].concat();
        let ((person, kept), (index, own, rows)) = beside(who, every(shell, &more)).await?;
        let person = groups::through(&rows, person)?;
        let mut reminders = messages::shown_to(&rows, &person);
        reminders.extend(kept);
        if one_passkey(&person, deployment.passwords) {
            reminders.push(api::Reminder::OnePasskey);
        }
        if person.role() == Role::Admin {
            let services = unseen(&own, &rows);
            if !services.is_empty() {
                reminders.push(api::Reminder::UnseenServices { services });
            }
        }
        Ok(api::Services {
            reminders,
            ..seen_in(person.groups(), index.texts, own)
        })
    };
    shown(seen.await)
}

pub(crate) async fn guide<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let id = target(request)?;
        let keys = [ProviderKey::Service(id), ProviderKey::Regroup];
        let (person, rows) = beside(person(shell, core, request), load(shell, &keys)).await?;
        let person = groups::through(&rows, person)?;
        let kept = service_of(&rows, id)?;
        if !kept.service.seen_by(person.groups()) {
            return Err(refused(ProblemType::Missing));
        }
        let id = b64url_encode(&id);
        Ok(api::Guide::of(
            id,
            kept.logo(),
            kept.pictures(),
            kept.service,
        ))
    };
    shown(seen.await)
}

async fn seen<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
    own: impl FnOnce(Id, Mark) -> Vec<ProviderKey>,
) -> Answer<(Mark, Kept, Vec<Vec<u8>>)> {
    let id = target(request)?;
    let person = person(shell, core, request).await?;
    let query = request.uri().query().and_then(|q| q.strip_prefix("v="));
    let mark = query
        .and_then(named)
        .ok_or_else(|| refused(ProblemType::Missing))?;
    let own = own(id, mark);
    let mut keys = vec![ProviderKey::Service(id), ProviderKey::Regroup];
    keys.extend_from_slice(&own);
    let rows = load(shell, &keys).await?;
    let person = groups::through(&rows, person)?;
    let kept = service_of(&rows, id)?;
    if !kept.service.seen_by(person.groups()) && person.role() != Role::Admin {
        return Err(refused(ProblemType::Missing));
    }
    let held = |key: &ProviderKey| match rows.get(key) {
        Some(Slot::Row(row)) => row.record().strip_prefix(&[ROW_FORMAT]).map(<[u8]>::to_vec),
        _ => None,
    };
    Ok((mark, kept, own.iter().map_while(held).collect()))
}

fn image(bytes: Vec<u8>, media: &'static str) -> Response<Vec<u8>> {
    let mut response = Response::new(bytes);
    let media = HeaderValue::from_static(media);
    response.headers_mut().insert(CONTENT_TYPE, media);
    response
}

pub(crate) async fn logo<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Answer<Response<Vec<u8>>> {
    let own = |id, _| vec![ProviderKey::Logo(id)];
    let (mark, kept, mut held) = seen(shell, core, request, own).await?;
    if kept.logo != Some(mark) {
        return Err(refused(ProblemType::Missing));
    }
    let png = held.pop().ok_or_else(|| refused(ProblemType::Server))?;
    Ok(image(png, "image/png"))
}

pub(crate) async fn picture<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Answer<Response<Vec<u8>>> {
    let own = |id, mark| {
        let key = |part| ProviderKey::Picture(id, mark, part);
        (0..MAX_PARTS).map(key).collect()
    };
    let (mark, kept, held) = seen(shell, core, request, own).await?;
    let found = kept.pictures.iter().find(|one| one.mark == mark);
    let picture = found.ok_or_else(|| refused(ProblemType::Missing))?;
    if held.len() != usize::from(picture.parts) {
        return Err(refused(ProblemType::Server));
    }
    Ok(image(held.concat(), picture.kind.media()))
}

pub(crate) async fn let_through<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Answer<()> {
    Acting::admin(shell, core, request).await.map(|_| ())
}

pub(crate) async fn last_backup<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let_through(shell, core, request).await?;
        let backup = shell.last_backup().await;
        let (nightly, last) = match backup {
            LastBackup::Off => (false, None),
            LastBackup::At(last) => (true, last),
            LastBackup::Unknown => return Err(unavailable()),
        };
        Ok(api::LastBackup {
            nightly,
            last: last.map(UnixTime::secs),
            overdue: backup.overdue(shell.now()),
        })
    };
    shown(seen.await)
}

/// With `groups=` in the query, what somebody in those groups sees.
pub(crate) async fn all<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let_through(shell, core, request).await?;
        let groups = match request.uri().query() {
            Some(query) => {
                Some(api::groups_of(query).ok_or_else(|| refused(ProblemType::Malformed))?)
            }
            None => None,
        };
        let (index, all, rows) = every(shell, &[ProviderKey::LogHead]).await?;
        if let Some(groups) = groups {
            return Ok(seen_in(&groups, index.texts, all));
        }
        Ok(api::Services {
            version: index.version(),
            since: audit::since(&rows),
            texts: index.texts,
            reminders: Vec::new(),
            services: all
                .into_iter()
                .map(|(id, kept)| {
                    api::Tile::administered(b64url_encode(&id), kept.logo(), kept.service)
                })
                .collect(),
        })
    };
    shown(seen.await)
}

pub(crate) async fn whole<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let id = target(request)?;
        let_through(shell, core, request).await?;
        let keys = [
            ProviderKey::Services,
            ProviderKey::Service(id),
            ProviderKey::LogHead,
        ];
        let rows = load(shell, &keys).await?;
        let kept = service_of(&rows, id)?;
        Ok(api::ServiceWhole {
            version: index_of(&rows)?.version(),
            since: audit::since(&rows),
            pictures: kept.pictures(),
            service: kept.service,
        })
    };
    shown(seen.await)
}

fn form(posted: &Posted) -> Answer<(Option<u64>, Kept)> {
    let read = body::<api::ServiceForm>(posted).filter(|form| form.service.fits());
    let Some(form) = read else {
        return Err(refused(ProblemType::Malformed));
    };
    let kept = Kept {
        service: form.service,
        logo: None,
        pictures: Vec::new(),
    };
    kept.has_room()
        .then_some((form.version, kept))
        .ok_or_else(|| refused(ProblemType::TooLarge))
}

async fn begun<S: Shell>(
    shell: &S,
    version: Option<u64>,
    more: &[ProviderKey],
) -> Answer<(Index, Held)> {
    let mut keys = vec![ProviderKey::Services];
    keys.extend_from_slice(more);
    let rows = load(shell, &keys).await?;
    let index = index_of(&rows)?;
    if index.version() == version {
        Ok((index, rows))
    } else {
        Err(refused(ProblemType::Changed))
    }
}

/// A service as it is before an act on it.
fn before(seen: &Answer<(Index, Held)>, id: Id) -> Option<Kept> {
    service_of(&seen.as_ref().ok()?.1, id).ok()
}

fn on(id: Id, service: Option<&api::Service>) -> On {
    let name = service.map(api::Service::name);
    On::one(audit::Kind::Service, b64url_encode(&id), name)
}

pub(crate) async fn uses<S: Shell>(shell: &S) -> Answer<Vec<Use>> {
    let (_, all, _) = every(shell, &[]).await?;
    let used = all.into_iter().map(|(id, kept)| Use {
        id: b64url_encode(&id),
        name: kept.service.name().to_owned(),
        groups: kept.service.groups().to_vec(),
        roles: Vec::new(),
    });
    Ok(used.collect())
}

/// The list is always written, so that a service saved at the same time is refused.
pub(crate) async fn regrouped<S: Shell>(
    shell: &S,
    mut builder: Builder<ProviderKey, Vec<u8>>,
    regroup: &Regroup,
) -> Answer<(Builder<ProviderKey, Vec<u8>>, bool)> {
    let server = || refused(ProblemType::Server);
    let (index, rows, _) = listing(shell, &[]).await?;
    let mut named = false;
    for id in &index.ids {
        let kept = service_of(&rows, *id).map_err(|_| server())?;
        let Some(groups) = groups::turned(kept.service.groups(), regroup)? else {
            continue;
        };
        let kept = Kept {
            service: kept.service.of_groups(groups),
            ..kept
        };
        let key = ProviderKey::Service(*id);
        let seen = present(&rows, &key)?;
        let record = kept.row().ok_or_else(server)?;
        builder = builder.update(key, seen, record, None);
        named = true;
    }
    let key = ProviderKey::Services;
    let builder = match &index.row {
        Some(seen) => {
            let record = index_row(&index.ids, &index.texts).ok_or_else(server)?;
            builder.update(key, seen, record, None)
        }
        None => builder.expect_absent(key),
    };
    Ok((builder, named))
}

async fn made<S: Shell>(
    shell: &S,
    index: &Index,
    ids: &[Id],
    texts: &Texts,
    with: impl FnOnce(Builder<ProviderKey, Vec<u8>>) -> Builder<ProviderKey, Vec<u8>>,
) -> Answer<()> {
    let builder = Effect::builder(&mut shell.entropy());
    let key = ProviderKey::Services;
    let record = index_row(ids, texts).ok_or_else(|| refused(ProblemType::Server))?;
    let builder = match &index.row {
        Some(seen) => builder.update(key, seen, record, None),
        None => builder.create(key, record, None),
    };
    let Ok(effect) = with(builder).build() else {
        return Err(refused(ProblemType::Server));
    };
    match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(refused(ProblemType::Changed)),
        Err(failed) => Err(rpc::lost_to(&failed)),
    }
}

async fn last_of<S: Shell>(shell: &S, index: &Index, id: Id, heading: &str) -> Answer<Vec<Id>> {
    if index.ids.is_empty() {
        return Ok(vec![id]);
    }
    let services = index.ids.iter().copied().map(ProviderKey::Service);
    let rows = load(shell, &services.collect::<Vec<_>>()).await?;
    let mut sections: Vec<(String, Vec<Id>)> = Vec::new();
    let mut put = |heading: String, id: Option<Id>| match sections
        .iter_mut()
        .find(|(of, _)| *of == heading)
    {
        Some((_, ids)) => ids.extend(id),
        None => sections.push((heading, id.into_iter().collect())),
    };
    for one in &index.ids {
        let kept = service_of(&rows, *one)?;
        put(kept.service.heading, (*one != id).then_some(*one));
    }
    put(heading.to_owned(), Some(id));
    Ok(sections.into_iter().flat_map(|(_, ids)| ids).collect())
}

async fn left<S: Shell>(shell: &S, index: &Index, id: Id) -> Answer<Texts> {
    let texts = index.texts.clone();
    if texts.sections.is_empty() {
        return Ok(texts);
    }
    let services = index.ids.iter().copied().map(ProviderKey::Service);
    let rows = load(shell, &services.collect::<Vec<_>>()).await?;
    let others = index.ids.iter().filter(|one| **one != id);
    let others: Vec<Kept> = others.flat_map(|one| service_of(&rows, *one)).collect();
    let headings = others.iter().map(|kept| kept.service.heading.as_str());
    Ok(texts.among(&headings.collect::<Vec<_>>()))
}

pub(crate) fn changed(outcome: Answer<()>) -> Response<Vec<u8>> {
    match outcome {
        Ok(()) => bare(StatusCode::NO_CONTENT, true),
        Err(answer) => answer,
    }
}

pub(crate) async fn add<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let added = async {
        let (version, kept) = form(posted)?;
        let row = kept.row().ok_or_else(|| refused(ProblemType::Server))?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let mut id: Id = [0; 16];
        shell.entropy().fill(&mut id);
        let changes = Change::between(None, Some(&kept.service));
        let deed = Deed::new(Act::ServiceAdded, on(id, Some(&kept.service)), changes);
        let act = async {
            let (index, _) = begun(shell, version, &[]).await?;
            if index.ids.len() >= MAX_SERVICES {
                return Err(refused(ProblemType::Full));
            }
            let ids = last_of(shell, &index, id, &kept.service.heading).await?;
            let with = |builder: Builder<_, _>| builder.create(ProviderKey::Service(id), row, None);
            made(shell, &index, &ids, &index.texts, with).await
        };
        acting.recorded(deed, act).await?;
        let id = b64url_encode(&id);
        Ok(api::ServiceAdded { id })
    };
    shown(added.await)
}

fn present<'a>(rows: &'a Held, key: &ProviderKey) -> Answer<&'a Row<Vec<u8>>> {
    match rows.get(key) {
        Some(Slot::Row(row)) => Ok(row),
        Some(Slot::Absent) => Err(refused(ProblemType::Missing)),
        _ => Err(refused(ProblemType::Server)),
    }
}

pub(crate) async fn replace<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let replaced = async {
        let id = target(posted.request())?;
        let (version, mut kept) = form(posted)?;
        let keys = [ProviderKey::Service(id), ProviderKey::Hidden];
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(begun(shell, version, &keys).await)?;
        let was = before(&seen, id).map(|had| had.service);
        let changes = match &was {
            Some(was) => Change::between(Some(was), Some(&kept.service)),
            None => Vec::new(),
        };
        let deed = Deed::new(Act::ServiceChanged, on(id, was.as_ref()), changes);
        let act = async {
            let (index, rows) = seen?;
            let [key, _] = keys;
            let seen = present(&rows, &key)?;
            let hidden = Hidden::of(&rows)?;
            let mut gone = Vec::new();
            let mut ids = index.ids.clone();
            let had = read(seen.record());
            let stays = |had: &Kept| had.service.heading == kept.service.heading;
            let stays = had.as_ref().is_some_and(stays);
            let texts = if stays {
                index.texts.clone()
            } else {
                left(shell, &index, id).await?
            };
            if let Some(had) = had {
                if !stays {
                    ids = last_of(shell, &index, id, &kept.service.heading).await?;
                }
                kept.logo = had.logo;
                let named = |one: &Picture| kept.service.names(&b64url_encode(&one.mark));
                (kept.pictures, gone) = had.pictures.into_iter().partition(named);
            }
            let record = kept.row().ok_or_else(|| refused(ProblemType::Server))?;
            let with = |builder: Builder<_, _>| {
                let builder = builder.update(key, seen, record, None);
                let builder = hidden.written(builder, id, false);
                gone.iter()
                    .flat_map(|one| one.keys(id))
                    .fold(builder, Builder::consume)
            };
            made(shell, &index, &ids, &texts, with).await
        };
        acting.recorded(deed, act).await
    };
    changed(replaced.await)
}

fn logo_form(posted: &Posted) -> Answer<(u64, Option<Vec<u8>>)> {
    let malformed = || refused(ProblemType::Malformed);
    let form = body::<api::LogoForm>(posted).ok_or_else(malformed)?;
    if form.logo.is_empty() {
        return Ok((form.version, None));
    }
    let png = b64url_decode(&form.logo).map_err(|_| malformed())?;
    if png.len() > MAX_LOGO {
        return Err(refused(ProblemType::TooLarge));
    }
    if !is_logo(&png) {
        return Err(malformed());
    }
    Ok((form.version, Some(png)))
}

pub(crate) async fn logo_replace<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let replaced = async {
        let server = || refused(ProblemType::Server);
        let id = target(posted.request())?;
        let (version, png) = logo_form(posted)?;
        let keys = [ProviderKey::Service(id), ProviderKey::Logo(id)];
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(begun(shell, Some(version), &keys).await)?;
        let was = before(&seen, id).map(|had| had.service);
        let deed = Deed::new(Act::LogoChanged, on(id, was.as_ref()), Vec::new());
        let act = async {
            let (index, rows) = seen?;
            let [key, own] = keys;
            let seen = present(&rows, &key)?;
            let mut kept = read(seen.record()).ok_or_else(server)?;
            kept.logo = match &png {
                Some(png) => Sha256::digest(png).first_chunk().copied(),
                None => None,
            };
            let record = kept.row().ok_or_else(server)?;
            let had = match rows.get(&own) {
                Some(Slot::Row(row)) => Some(row),
                _ => None,
            };
            let with = |builder: Builder<_, _>| {
                let builder = builder.update(key, seen, record, None);
                let row = png.map(|png| [&[ROW_FORMAT], png.as_slice()].concat());
                match (had, row) {
                    (Some(had), Some(row)) => builder.update(own, had, row, None),
                    (None, Some(row)) => builder.create(own, row, None),
                    (Some(_), None) => builder.consume(own),
                    (None, None) => builder,
                }
            };
            made(shell, &index, &index.ids, &index.texts, with).await
        };
        acting.recorded(deed, act).await
    };
    changed(replaced.await)
}

fn picture_form(posted: &Posted) -> Answer<(u64, Picture, Vec<u8>)> {
    let malformed = || refused(ProblemType::Malformed);
    let form = body::<api::PictureForm>(posted).ok_or_else(malformed)?;
    let mut bytes = Vec::new();
    for piece in &form.picture {
        bytes.extend(b64url_decode(piece).map_err(|_| malformed())?);
    }
    if bytes.len() > MAX_PICTURE {
        return Err(refused(ProblemType::TooLarge));
    }
    let (kind, width, height) = judged(&bytes).ok_or_else(malformed)?;
    let mark = Sha256::digest(&bytes).first_chunk().copied();
    let picture = Picture {
        mark: mark.ok_or_else(malformed)?,
        kind,
        width,
        height,
        parts: u8::try_from(bytes.len().div_ceil(PART)).map_err(|_| malformed())?,
    };
    Ok((form.version, picture, bytes))
}

pub(crate) async fn picture_add<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let added = async {
        let server = || refused(ProblemType::Server);
        let id = target(posted.request())?;
        let (version, picture, bytes) = picture_form(posted)?;
        let key = ProviderKey::Service(id);
        let keys = core::slice::from_ref(&key);
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(begun(shell, Some(version), keys).await)?;
        let was = before(&seen, id).map(|had| had.service);
        let deed = Deed::new(Act::PictureAdded, on(id, was.as_ref()), Vec::new());
        let act = async {
            let (index, rows) = seen?;
            let seen = present(&rows, &key)?;
            let mut kept = read(seen.record()).ok_or_else(server)?;
            if kept.pictures.contains(&picture) {
                return Ok(());
            }
            if !kept.service.names(&b64url_encode(&picture.mark)) {
                return Err(refused(ProblemType::Malformed));
            }
            if kept.pictures.len() >= MAX_PICTURES {
                return Err(refused(ProblemType::Full));
            }
            let parts: Vec<ProviderKey> = picture.keys(id).collect();
            kept.pictures.push(picture);
            let record = kept.row().ok_or_else(server)?;
            let with = |builder: Builder<_, _>| {
                let builder = builder.update(key.clone(), seen, record, None);
                let rows = bytes
                    .chunks(PART)
                    .map(|part| [&[ROW_FORMAT], part].concat());
                parts
                    .into_iter()
                    .zip(rows)
                    .fold(builder, |builder, (key, row)| {
                        builder.create(key, row, None)
                    })
            };
            made(shell, &index, &index.ids, &index.texts, with).await
        };
        acting.recorded(deed, act).await
    };
    changed(added.await)
}

pub(crate) fn against(request: &Request<Vec<u8>>) -> Answer<u64> {
    let text = request
        .uri()
        .query()
        .and_then(|q| q.strip_prefix("version="));
    let read = text.and_then(|text| {
        let number: u64 = text.parse().ok()?;
        (number.to_string() == text).then_some(number)
    });
    read.ok_or_else(|| refused(ProblemType::Malformed))
}

pub(crate) async fn remove<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let removed = async {
        let id = target(posted.request())?;
        let version = against(posted.request())?;
        let keys = [
            ProviderKey::Service(id),
            ProviderKey::Logo(id),
            ProviderKey::Hidden,
        ];
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(begun(shell, Some(version), &keys).await)?;
        let was = before(&seen, id).map(|had| had.service);
        let deed = Deed::new(Act::ServiceRemoved, on(id, was.as_ref()), Vec::new());
        let act = async {
            let (index, rows) = seen?;
            let [key, logo, _] = keys;
            let hidden = Hidden::of(&rows)?;
            let rest: Vec<Id> = index.ids.iter().copied().filter(|one| *one != id).collect();
            if rest.len() == index.ids.len() {
                return Err(refused(ProblemType::Missing));
            }
            let texts = left(shell, &index, id).await?;
            let pictures = match rows.get(&key) {
                Some(Slot::Row(row)) => {
                    read(row.record()).map_or_else(Vec::new, |kept| kept.pictures)
                }
                _ => Vec::new(),
            };
            let with = |builder: Builder<_, _>| {
                let builder = pictures
                    .iter()
                    .flat_map(|one| one.keys(id))
                    .fold(builder.consume(key), Builder::consume);
                let builder = hidden.written(builder, id, false);
                match rows.get(&logo) {
                    Some(Slot::Row(_)) => builder.consume(logo.clone()),
                    _ => builder,
                }
            };
            made(shell, &index, &rest, &texts, with).await
        };
        acting.recorded(deed, act).await
    };
    changed(removed.await)
}

/// An administrator says that nobody shall see a service that is in no group.
pub(crate) async fn hide<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let said = async {
        let id = target(posted.request())?;
        if !layer::empty(posted.body()) {
            return Err(refused(ProblemType::Malformed));
        }
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let rows = load(shell, &[ProviderKey::Service(id)]).await?;
        let was = service_of(&rows, id).ok().map(|kept| kept.service);
        let deed = Deed::new(Act::ServiceHidden, on(id, was.as_ref()), Vec::new());
        acting.recorded(deed, unshown(shell, id)).await
    };
    changed(said.await)
}

async fn unshown<S: Shell>(shell: &S, id: Id) -> Answer<()> {
    let keys = [ProviderKey::Service(id), ProviderKey::Hidden];
    for _ in 0..ATTEMPTS {
        let rows = load(shell, &keys).await?;
        let seen = present(&rows, &ProviderKey::Service(id))?;
        if !service_of(&rows, id)?.service.groups().is_empty() {
            return Err(refused(ProblemType::Changed));
        }
        let hidden = Hidden::of(&rows)?;
        if hidden.ids.contains(&id) {
            return Ok(());
        }
        let builder = Effect::builder(&mut shell.entropy());
        let builder = builder.expect(ProviderKey::Service(id), seen);
        let effect = hidden.written(builder, id, true).build();
        let effect = effect.map_err(|_| refused(ProblemType::Server))?;
        match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(failed) => return Err(rpc::lost_to(&failed)),
        }
    }
    Err(refused(ProblemType::Busy))
}

pub(crate) async fn order<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let ordered = async {
        let malformed = || refused(ProblemType::Malformed);
        let form = body::<api::ServicesOrder>(posted).filter(api::ServicesOrder::fits);
        let form = form.ok_or_else(malformed)?;
        let mut order: Vec<Id> = Vec::new();
        let mut headings = Vec::new();
        for section in &form.sections {
            for text in &section.services {
                order.push(named(text).ok_or_else(malformed)?);
                headings.push(&section.heading);
            }
        }
        if order.len() > MAX_SERVICES {
            return Err(malformed());
        }
        let texts = form.texts();
        if !have_room(&texts) {
            return Err(refused(ProblemType::TooLarge));
        }
        let keys: Vec<ProviderKey> = order.iter().copied().map(ProviderKey::Service).collect();
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let changes = vec![Change::setting("sections")];
        let deed = Deed::new(
            Act::ServicesOrdered,
            On::all(audit::Kind::Services),
            changes,
        );
        let act = async {
            let (index, rows) = begun(shell, form.version, &keys).await?;
            let sorted = |ids: &[Id]| {
                let mut ids = ids.to_vec();
                ids.sort_unstable();
                ids
            };
            let silent = !index.texts.is_empty() && !form.says_texts();
            if silent || sorted(&order) != sorted(&index.ids) {
                return Err(malformed());
            }
            let mut moved = Vec::new();
            for (key, heading) in keys.into_iter().zip(headings) {
                let server = || refused(ProblemType::Server);
                let seen = present(&rows, &key)?;
                let mut kept = read(seen.record()).ok_or_else(server)?;
                if kept.service.heading == *heading {
                    continue;
                }
                kept.service.heading.clone_from(heading);
                if !kept.has_room() {
                    return Err(refused(ProblemType::TooLarge));
                }
                moved.push((key, seen, kept.row().ok_or_else(server)?));
            }
            let with = |builder: Builder<_, _>| {
                moved
                    .into_iter()
                    .fold(builder, |builder, (key, seen, row)| {
                        builder.update(key, seen, row, None)
                    })
            };
            made(shell, &index, &order, &texts, with).await
        };
        acting.recorded(deed, act).await
    };
    changed(ordered.await)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::poll_fn;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::{Id, beside, index_row, listed, read};
    use crate::ProblemType;
    use crate::problem::refused;

    #[test]
    fn what_is_asked_for_is_read_beside_who_asks_and_is_nobody_elses() {
        let told = RefCell::new(Vec::new());
        let mut cx = Context::from_waker(Waker::noop());
        let after = |name: &'static str, turns: u8| {
            let (told, mut left) = (&told, turns);
            poll_fn(move |_| {
                told.borrow_mut().push(name);
                if left == 0 {
                    return Poll::Ready(());
                }
                left -= 1;
                Poll::Pending
            })
        };
        for (who, turns, want) in [
            (Some(1), 1, vec!["who", "what", "who"]),
            (None, 1, vec!["who", "what", "who"]),
            (None, 0, vec!["who"]),
        ] {
            told.borrow_mut().clear();
            let person = async {
                after("who", turns).await;
                who.ok_or_else(|| refused(ProblemType::Anonymous))
            };
            let rows = async {
                after("what", 0).await;
                Ok(2)
            };
            let mut both = pin!(beside(person, rows));
            for _ in 0..turns {
                assert!(both.as_mut().poll(&mut cx).is_pending());
            }
            let got = both.as_mut().poll(&mut cx).map(Result::ok);
            assert_eq!(got, Poll::Ready(who.map(|who| (who, 2))));
            assert_eq!(*told.borrow(), want);
        }
    }

    #[test]
    fn the_list_is_read_from_the_bytes_it_is_written_as_alone() {
        let ids: Vec<Id> = (0..64).map(|n| [n; 16]).collect();
        let row = |ids: &[Id], json: &str| {
            let count = u8::try_from(ids.len()).unwrap_or(u8::MAX);
            [&[1, count], ids.concat().as_slice(), json.as_bytes()].concat()
        };
        let both = r#"{"write_up":"Hi\n","sections":[{"heading":"","write_up":"a"},{"heading":"Work","write_up":"b"}]}"#;
        for ids in [&ids[..], &ids[..2], &[]] {
            for json in ["", r#"{"write_up":"Hi"}"#, both] {
                let row = row(ids, json);
                let read = listed(&row);
                assert_eq!(read.as_ref().map(|(ids, _)| ids.as_slice()), Some(ids));
                let written = read.and_then(|(ids, texts)| index_row(&ids, &texts));
                assert_eq!(written.as_ref(), Some(&row), "{json}");
                assert_eq!(listed(&[row.as_slice(), &[0]].concat()), None);
                assert_eq!(listed(&row[..row.len() - 1]), None);
            }
            for json in [
                "{}",
                r#"{"write_up":""}"#,
                r#"{"write_up":null}"#,
                r#"{"write_up":"\r"}"#,
                r#"{"write_up":"Hi","sections":[]}"#,
                r#"{"write_up":"Hi","more":1}"#,
                r#"{"sections":[{"heading":"Work","write_up":""}]}"#,
                r#"{"sections":[{"heading":"a","write_up":"b"},{"heading":"a","write_up":"c"}]}"#,
            ] {
                assert_eq!(listed(&row(ids, json)), None, "{json}");
            }
        }
        let many: Vec<Id> = (0..65).map(|n| [n; 16]).collect();
        assert_eq!(listed(&row(&many, "")), None);
        assert_eq!(listed(&row(&[[7; 16], [7; 16]], "")), None);
        assert_eq!(listed(&[2, 0]), None);
        assert_eq!(listed(&[1, 1]), None);
    }

    #[test]
    fn a_service_is_read_from_the_bytes_it_is_written_as_alone() {
        let text = r#"{"name":"Notes","address":"https://notes.example.org","description":"","heading":"","groups":[],"write_up":"","apps":[]}"#;
        let row = |format: u8, text: &str| [&[format], text.as_bytes()].concat();
        assert_eq!(read(&row(1, text)).map(|kept| kept.logo), Some(None));
        let marked = row(2, &format!("0123456789abcdef{text}"));
        let mark = read(&marked).map(|kept| kept.logo);
        assert_eq!(mark, Some(Some(*b"0123456789abcdef")));
        assert!(read(&row(2, text)).is_none());
        assert!(read(&row(3, text)).is_none());
        assert!(read(&row(1, &format!("{text} "))).is_none());
        assert!(read(&row(1, &text.replace("https", "http"))).is_none());
        assert!(read(&[]).is_none());
        let app = r#""apps":[{"name":"a","devices":["mac"],"link":"https://a.example","recommended":false,"logo":"AAAAAAAAAAAAAAAAAAAAAA"}],"banner":"AAAAAAAAAAAAAAAAAAAAAA""#;
        assert!(read(&row(1, &text.replace(r#""apps":[]"#, app))).is_some());
        let null = r#""apps":[],"banner":null"#;
        assert!(read(&row(1, &text.replace(r#""apps":[]"#, null))).is_none());

        let entry = |kind: u8, parts: u8| {
            let size = [kind, 6, 64, 3, 32, parts];
            [b"0123456789abcdef".as_slice(), &size].concat()
        };
        let pictured = |count: u8, entries: &[Vec<u8>], rest: &[u8]| {
            [&[3, count], entries.concat().as_slice(), rest].concat()
        };
        for rest in [&row(1, text), &marked] {
            let whole = pictured(2, &[entry(1, 1), entry(2, 5)], rest);
            let kept = read(&whole).map(|kept| kept.pictures);
            let sizes = kept.unwrap_or_default();
            let sizes = sizes.iter().map(|one| (one.width, one.height, one.parts));
            assert_eq!(sizes.collect::<Vec<_>>(), [(1600, 800, 1), (1600, 800, 5)]);
            for bad in [
                pictured(0, &[], rest),
                pictured(1, &[entry(3, 1)], rest),
                pictured(1, &[entry(1, 6)], rest),
                pictured(2, &[entry(1, 1)], rest),
                pictured(13, &vec![entry(1, 1); 13], rest),
                pictured(1, &[entry(1, 1)], &pictured(1, &[entry(1, 1)], rest)),
            ] {
                assert!(read(&bad).is_none(), "{bad:?}");
            }
        }
    }
}
