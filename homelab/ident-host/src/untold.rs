use http::{Request, Response};
use ident_accounts::{AccountId, Core};
use ident_base::{Effect, Row, Slot, UnixTime, b64url_encode};
use ident_oidc_provider::ClientId;

use crate::authorize::unavailable;
use crate::problem::refused;
use crate::services::let_through;
use crate::start::offered;
use crate::{Object, ProblemType, ProviderKey, Shell, api, rpc};

pub const MAX_UNTOLD: usize = 64;

pub const UNTOLD_SECS: u64 = 2_592_000;

const ATTEMPTS: u8 = 5;
const ROW_FORMAT: u8 = 0x01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Why {
    Refused,
    Unreached,
}

impl Why {
    const fn tag(self) -> u8 {
        match self {
            Self::Refused => 1,
            Self::Unreached => 2,
        }
    }

    const fn of(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Refused),
            2 => Some(Self::Unreached),
            _ => None,
        }
    }

    pub(crate) const fn word(self) -> &'static str {
        match self {
            Self::Refused => "refused",
            Self::Unreached => "unreached",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Untold {
    pub(crate) client: ClientId,
    pub(crate) account: [u8; 16],
    pub(crate) at: u64,
    pub(crate) why: Why,
}

fn write(all: &[Untold]) -> Vec<u8> {
    let mut out = vec![ROW_FORMAT];
    for one in all {
        let client = one.client.as_str().as_bytes();
        out.extend_from_slice(&one.at.to_be_bytes());
        out.push(one.why.tag());
        out.extend_from_slice(&one.account);
        out.push(u8::try_from(client.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(client);
    }
    out
}

fn read(bytes: &[u8]) -> Option<Vec<Untold>> {
    let (&ROW_FORMAT, mut rest) = bytes.split_first()? else {
        return None;
    };
    let mut all = Vec::new();
    while !rest.is_empty() {
        let (at, tail) = rest.split_first_chunk()?;
        let (&why, tail) = tail.split_first()?;
        let (account, tail) = tail.split_first_chunk()?;
        let (&length, tail) = tail.split_first()?;
        let (client, tail) = tail.split_at_checked(usize::from(length))?;
        all.push(Untold {
            client: ClientId::parse(core::str::from_utf8(client).ok()?).ok()?,
            account: *account,
            at: u64::from_be_bytes(*at),
            why: Why::of(why)?,
        });
        rest = tail;
    }
    (all.len() <= MAX_UNTOLD).then_some(all)
}

pub(crate) fn is_row(bytes: &[u8]) -> bool {
    read(bytes).is_some_and(|all| write(&all) == bytes)
}

fn with(all: Vec<Untold>, one: Untold) -> Vec<Untold> {
    let mut all: Vec<Untold> = all
        .into_iter()
        .filter(|held| live(held, one.at))
        .filter(|held| held.client != one.client || held.account != one.account)
        .collect();
    all.push(one);
    while all.len() > MAX_UNTOLD {
        let count = |of: &Untold| all.iter().filter(|held| held.client == of.client).count();
        let most = all.iter().map(count).max();
        let oldest = all.iter().position(|held| Some(count(held)) == most);
        all.remove(oldest.unwrap_or(0));
    }
    all
}

const fn live(one: &Untold, now: u64) -> bool {
    one.at.saturating_add(UNTOLD_SECS) > now
}

async fn held<S: Shell>(shell: &S) -> Option<(Option<Row<()>>, Vec<Untold>)> {
    let keys = [ProviderKey::Untold];
    let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, shell.now());
    match rows.await.ok()?.get(&ProviderKey::Untold)? {
        Slot::Absent => Some((None, Vec::new())),
        Slot::Row(row) => {
            let all = read(row.record()).unwrap_or_default();
            Some((Some(Row::new((), row.version())), all))
        }
        _ => None,
    }
}

pub(crate) async fn keep<S: Shell>(
    shell: &S,
    client: &ClientId,
    account: &AccountId,
    why: Why,
) -> Option<()> {
    let (now, mut e) = (shell.now(), shell.entropy());
    let one = Untold {
        client: client.clone(),
        account: *account.as_bytes(),
        at: now.secs(),
        why,
    };
    for _ in 0..ATTEMPTS {
        let (row, all) = held(shell).await?;
        let record = write(&with(all, one.clone()));
        let (key, expiry) = (ProviderKey::Untold, Some(now.saturating_add(UNTOLD_SECS)));
        let builder = Effect::builder(&mut e);
        let effect = match &row {
            Some(row) => builder.update(key, row, record, expiry),
            None => builder.create(key, record, expiry),
        };
        let effect = effect.build().ok()?;
        match rpc::apply(shell, &Object::Provider, &effect, now).await {
            Ok(Ok(_)) => return Some(()),
            Ok(Err(_)) => {}
            Err(_) => return None,
        }
    }
    None
}

pub(crate) async fn untold<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    if request.uri().query().is_some() {
        return refused(ProblemType::Malformed);
    }
    if let Err(answer) = let_through(shell, core, request).await {
        return answer;
    }
    let Some((_, all)) = held(shell).await else {
        return unavailable();
    };
    let now: UnixTime = shell.now();
    let kept = all.iter().rev().filter(|one| live(one, now.secs()));
    let body = api::UntoldList {
        untold: kept
            .map(|one| api::Untold {
                client_id: one.client.as_str().to_owned(),
                account: b64url_encode(&one.account),
                at: one.at,
                why: one.why.word(),
            })
            .collect(),
    };
    offered(serde_json::to_vec(&body).ok(), None)
}

#[cfg(test)]
mod tests {
    use ident_oidc_provider::ClientId;

    use super::{MAX_UNTOLD, UNTOLD_SECS, Untold, Why, read, with, write};

    fn one(client: &str, person: u8, at: u64) -> Result<Untold, String> {
        Ok(Untold {
            client: ClientId::parse(client).map_err(|e| format!("{e:?}"))?,
            account: [person; 16],
            at,
            why: Why::Unreached,
        })
    }

    #[test]
    fn an_application_that_is_always_down_hides_no_other() -> Result<(), String> {
        let mut all = with(Vec::new(), one("wiki", 0, 10)?);
        for person in 0..=u8::try_from(MAX_UNTOLD).map_err(|e| e.to_string())? {
            all = with(all, one("down", person, 11)?);
        }
        assert_eq!(all.len(), MAX_UNTOLD);
        assert_eq!(all.first(), Some(&one("wiki", 0, 10)?));
        assert_eq!(all.get(1), Some(&one("down", 2, 11)?), "its oldest went");

        let again = with(all.clone(), one("wiki", 0, 12)?);
        assert_eq!(again.len(), MAX_UNTOLD, "a person is named once");
        assert_eq!(again.last(), Some(&one("wiki", 0, 12)?));
        let late = with(all, one("wiki", 1, 11 + UNTOLD_SECS)?);
        assert_eq!(late, [one("wiki", 1, 11 + UNTOLD_SECS)?]);
        Ok(())
    }

    #[test]
    fn a_row_is_written_exactly_and_nothing_else_reads_as_one() -> Result<(), String> {
        let refused = Untold {
            why: Why::Refused,
            ..one("wiki", 7, 258)?
        };
        let row = [&[1, 0, 0, 0, 0, 0, 0, 1, 2, 1][..], &[7; 16], &[4], b"wiki"].concat();
        assert_eq!(write(std::slice::from_ref(&refused)), row);
        assert_eq!(read(&row), Some(vec![refused]));
        assert_eq!(read(&[1]), Some(vec![]));
        for at in 0..row.len() {
            if at != 1 {
                assert_eq!(read(row.get(..at).unwrap_or_default()), None, "{at}");
            }
        }
        for (at, byte) in [(0, 2), (9, 3), (27, b' ')] {
            let mut bent = row.clone();
            if let Some(held) = bent.get_mut(at) {
                *held = byte;
            }
            assert_eq!(read(&bent), None, "{at}");
        }
        let many = write(&vec![one("a", 1, 1)?; MAX_UNTOLD + 1]);
        assert_eq!(read(&many), None);
        Ok(())
    }
}
