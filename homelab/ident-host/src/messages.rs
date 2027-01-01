use core::cmp::Reverse;

use http::{Request, Response};
use ident_accounts::{AccountId, AccountView, Core, Group, Regroup, RosterPage};
use ident_base::{Builder, Effect, Entropy, Row, Slot, UnixTime, b64url_encode};

use crate::audit::{self, Act, Acting, Deed, Kind, On};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::ring::MESSAGES;
use crate::services::{
    ATTEMPTS, Answer, Held, Id, changed, let_through, load, person, shown, target,
};
use crate::{Deployment, Halt, Object, ProblemType, ProviderKey, Shell, api, groups, rpc};

const ROW_FORMAT: u8 = 0x01;

/// Past it the oldest goes, and that person sees the message again.
const MAX_DISMISSED: usize = 1_024;

type Change = Effect<ProviderKey, Vec<u8>>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Standing {
    dismissed: Vec<Id>,
    message: api::Message,
}

impl Standing {
    fn row(&self) -> Option<Vec<u8>> {
        let count = u16::try_from(self.dismissed.len()).ok()?;
        let mut out = vec![ROW_FORMAT];
        out.extend(count.to_be_bytes());
        out.extend(self.dismissed.iter().flatten());
        out.extend(serde_json::to_vec(&self.message).ok()?);
        Some(out)
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let ([_, c1, c0], rest) = bytes.split_first_chunk()?;
        let count = usize::from(u16::from_be_bytes([*c1, *c0]));
        let (dismissed, json) = rest.split_at_checked(count * 16)?;
        let ids = dismissed.chunks(16).map(|id| id.try_into().ok());
        let standing = Self {
            dismissed: ids.collect::<Option<_>>()?,
            message: serde_json::from_slice(json).ok()?,
        };
        let whole = count <= MAX_DISMISSED && standing.message.fits() && standing.row()? == bytes;
        whole.then_some(standing)
    }

    fn until(&self) -> Option<UnixTime> {
        self.message.until.map(UnixTime::new)
    }

    fn dismissed_by(&self, person: &AccountId) -> bool {
        self.dismissed.contains(person.as_bytes())
    }

    fn dismiss(&mut self, person: &AccountId) {
        self.dismissed.push(*person.as_bytes());
        let over = self.dismissed.len().saturating_sub(MAX_DISMISSED);
        self.dismissed.drain(..over);
    }
}

pub(crate) fn slots() -> Vec<ProviderKey> {
    (0..MESSAGES).map(ProviderKey::Message).collect()
}

/// A row that a later version wrote is not among them, though its slot is taken.
fn standing(rows: &Held) -> impl Iterator<Item = (ProviderKey, &Row<Vec<u8>>, Standing)> {
    slots().into_iter().filter_map(|key| {
        let Some(Slot::Row(row)) = rows.get(&key) else {
            return None;
        };
        Some((key, row, Standing::read(row.record())?))
    })
}

fn newest_first(rows: &Held) -> Vec<Standing> {
    let mut all: Vec<Standing> = standing(rows).map(|(_, _, one)| one).collect();
    all.sort_by_key(|one| Reverse(one.message.sent));
    all
}

pub(crate) fn shown_to(rows: &Held, person: &AccountView) -> Vec<api::Reminder> {
    newest_first(rows)
        .into_iter()
        .filter(|one| one.message.to.reaches(person) && !one.dismissed_by(person.id()))
        .map(|Standing { message, .. }| api::Reminder::Message {
            id: message.id,
            text: message.text,
            sent: message.sent,
        })
        .collect()
}

/// What was sent to a group goes with it: a later group of that name is another one.
pub(crate) async fn regrouped<S: Shell>(
    shell: &S,
    builder: Builder<ProviderKey, Vec<u8>>,
    regroup: &Regroup,
) -> Answer<Builder<ProviderKey, Vec<u8>>> {
    let from = regroup.from().as_str();
    let rows = load(shell, &slots()).await?;
    let mut builder = slots()
        .into_iter()
        .filter(|key| matches!(rows.get(key), Some(Slot::Absent)))
        .fold(builder, Builder::expect_absent);
    for (key, row, mut one) in standing(&rows) {
        if !one.message.to.groups().iter().any(|name| name == from) {
            continue;
        }
        let Some(to) = one.message.to.regrouped(regroup) else {
            builder = builder.delete(key, row);
            continue;
        };
        one.message.to = to;
        let record = one.row().ok_or_else(|| refused(ProblemType::Server))?;
        builder = builder.update(key, row, record, one.until());
    }
    Ok(builder)
}

pub(crate) async fn to_groups<S: Shell>(shell: &S) -> Answer<Vec<String>> {
    let all = newest_first(&load(shell, &slots()).await?).into_iter();
    Ok(all
        .flat_map(|one| one.message.to.groups().to_vec())
        .collect())
}

/// Refuses an account that the deployment does not have.
async fn there<S: Shell>(shell: &S, people: &[String]) -> Answer<()> {
    let mut left = people.to_vec();
    let mut next = Some(RosterPage::first());
    while !left.is_empty() {
        let page = next.ok_or_else(|| refused(ProblemType::Missing))?;
        let (now, mut e) = (shell.now(), shell.entropy());
        let roster = rpc::operate(shell, Core::roster(page, now), now, &mut e).await;
        let roster = roster.map_err(Halt::answer)?;
        let roster = roster.map_err(|refusal| refused(ProblemType::of(refusal)))?;
        for (account, _) in roster.entries() {
            let account = account.to_string();
            left.retain(|id| *id != account);
        }
        next = roster.next();
    }
    Ok(())
}

/// `change` is asked again about the rows that made its effect fail.
async fn applied<S: Shell>(
    shell: &S,
    change: impl Fn(&Held) -> Answer<Option<Change>>,
) -> Answer<()> {
    for _ in 0..ATTEMPTS {
        let keys = [slots(), vec![ProviderKey::Regroup]].concat();
        let Some(effect) = change(&load(shell, &keys).await?)? else {
            return Ok(());
        };
        match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(failed) => return Err(rpc::lost_to(&failed)),
        }
    }
    Err(refused(ProblemType::Busy))
}

pub(crate) async fn dismiss<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let dismissed = async {
        let id = b64url_encode(&target(posted.request())?);
        let person = person(shell, core, posted.request()).await?;
        let change = |rows: &Held| {
            let person = groups::through(rows, person.clone())?;
            let own = standing(rows)
                .find(|(_, _, one)| one.message.id == id && one.message.to.reaches(&person));
            let (key, row, mut one) = own.ok_or_else(|| refused(ProblemType::Missing))?;
            if one.dismissed_by(person.id()) {
                return Ok(None);
            }
            one.dismiss(person.id());
            let record = one.row().ok_or_else(|| refused(ProblemType::Server))?;
            let mut e = shell.entropy();
            Ok(Some(Effect::updated(&mut e, key, row, record, one.until())))
        };
        applied(shell, change).await
    };
    changed(dismissed.await)
}

pub(crate) async fn all<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let_through(shell, core, request).await?;
        let all = newest_first(&load(shell, &slots()).await?);
        let messages = all.into_iter().map(|one| one.message).collect();
        Ok(api::Messages { messages })
    };
    shown(seen.await)
}

pub(crate) async fn send<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let sent = async {
        let (now, request) = (shell.now(), posted.request());
        let form = body::<api::MessageForm>(posted).filter(|form| form.fits(now));
        let form = form.ok_or_else(|| refused(ProblemType::Malformed))?;
        let acting = Acting::admin(shell, core, request).await?;
        let mut id: Id = [0; 16];
        shell.entropy().fill(&mut id);
        let id = b64url_encode(&id);
        let one = Standing {
            dismissed: Vec::new(),
            message: api::Message {
                id: id.clone(),
                by: acting.account().to_string(),
                sent: now.secs(),
                until: form.until,
                to: form.to,
                text: form.text,
            },
        };
        let deed = about(Act::MessageSent, &id, Some(&one));
        let act = async {
            let to = one.message.to.groups().iter();
            let to: Vec<Group> = to.filter_map(|name| Group::parse(name).ok()).collect();
            groups::defined(shell, deployment, to.iter()).await?;
            there(shell, one.message.to.people()).await?;
            let record = one.row().ok_or_else(|| refused(ProblemType::Server))?;
            let change = |rows: &Held| {
                let free = |key: &ProviderKey| matches!(rows.get(key), Some(Slot::Absent));
                let key = slots().into_iter().find(free);
                let key = key.ok_or_else(|| refused(ProblemType::Full))?;
                let mut e = shell.entropy();
                Ok(Some(Effect::created(
                    &mut e,
                    key,
                    record.clone(),
                    one.until(),
                )))
            };
            applied(shell, change).await
        };
        acting.recorded(deed, act).await?;
        Ok(api::MessageSent { id })
    };
    shown(sent.await)
}

fn about(act: Act, id: &str, one: Option<&Standing>) -> Deed {
    let to = one.map(|one| audit::Change::To {
        to: one.message.to.clone(),
    });
    let on = On::one(Kind::Message, id, None);
    Deed::new(act, on, to.into_iter().collect())
}

pub(crate) async fn remove<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let removed = async {
        let id = b64url_encode(&target(posted.request())?);
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let of = |rows: &Held| {
            standing(rows)
                .find(|(_, _, one)| one.message.id == id)
                .map(|(_, _, one)| one)
        };
        let was = of(&load(shell, &slots()).await?);
        let deed = about(Act::MessageRemoved, &id, was.as_ref());
        let change = |rows: &Held| {
            let one = standing(rows).find(|(_, _, one)| one.message.id == id);
            let (key, row, _) = one.ok_or_else(|| refused(ProblemType::Missing))?;
            Ok(Some(Effect::deleted(&mut shell.entropy(), key, row)))
        };
        acting.recorded(deed, applied(shell, change)).await
    };
    changed(removed.await)
}

#[cfg(test)]
mod tests {
    use ident_accounts::AccountId;
    use ident_base::{MAX_RECORD_BYTES, b64url_encode};

    use super::{MAX_DISMISSED, ROW_FORMAT, Standing};
    use crate::api;

    fn largest() -> Standing {
        let id = b64url_encode(&[7; 16]);
        Standing {
            dismissed: vec![[9; 16]; MAX_DISMISSED],
            message: api::Message {
                id: id.clone(),
                by: id.clone(),
                sent: 99_999_999_999,
                until: Some(100_000_000_000),
                to: api::To::Person(id),
                text: "\u{1f600}".repeat(500),
            },
        }
    }

    #[test]
    fn a_message_row_is_read_from_the_bytes_it_is_written_as_alone() {
        let mut one = largest();
        one.dismissed.truncate(2);
        let row = one.row().unwrap_or_default();
        assert_eq!(row.first_chunk(), Some(&[ROW_FORMAT, 0, 2]));
        assert_eq!(Standing::read(&row), Some(one));
        let text = String::from_utf8_lossy(row.get(35..).unwrap_or_default()).into_owned();
        let with = |json: &str| [row.get(..35).unwrap_or_default(), json.as_bytes()].concat();
        assert_eq!(with(&text), row);
        let mut format = row.clone();
        format.splice(..1, [2]);
        let mut count = row.clone();
        count.splice(..3, [1, 0, 1]);
        for other in [
            format,
            count,
            Vec::new(),
            row.get(..34).unwrap_or_default().to_vec(),
            with(&format!("{text} ")),
            with(&text.replacen('{', r#"{"more":1,"#, 1)),
            with(&text.replace("\u{1f600}", " ")),
        ] {
            assert_eq!(Standing::read(&other), None, "{other:?}");
        }
    }

    #[test]
    fn the_largest_message_with_every_dismissal_fits_in_a_record() {
        let mut one = largest();
        one.message.to = api::To::Several(api::Several {
            groups: (0..96).map(|n| format!("g{n:0>31}")).collect(),
            people: (0..128).map(|n| b64url_encode(&[n; 16])).collect(),
        });
        let row = one.row().unwrap_or_default();
        assert!(row.len() > 24_000 && row.len() <= MAX_RECORD_BYTES);
        assert_eq!(Standing::read(&row).as_ref(), Some(&one));
        one.dismissed.push([8; 16]);
        assert_eq!(Standing::read(&one.row().unwrap_or_default()), None);
    }

    #[test]
    fn past_the_limit_of_dismissals_the_oldest_goes() -> Result<(), String> {
        let person = AccountId::parse(&b64url_encode(&[5; 16])).map_err(|e| format!("{e:?}"))?;
        let mut one = largest();
        one.dismissed.splice(..1, [[1; 16]]);
        one.dismiss(&person);
        assert_eq!(one.dismissed.len(), MAX_DISMISSED);
        assert!(one.dismissed_by(&person));
        assert!(!one.dismissed.contains(&[1; 16]));
        Ok(())
    }
}
