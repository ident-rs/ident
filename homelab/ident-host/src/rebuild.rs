use std::collections::BTreeSet;

use ident_base::{Builder, Digest, Effect, Row, Rows, Slot, UnixTime};
use ident_oidc_provider::Key;

use crate::applications::{Index, MAX_APPLICATIONS, NONE_WRITTEN, ROW_FORMAT, index_row, rows_of};
use crate::client::{Clients, id_digest, stored};
use crate::{Address, ClientsError, Object, ProviderKey, RowRpc, Shell, rows, rpc};

const BATCH: usize = 32;

type Held = Rows<ProviderKey, Vec<u8>>;
type Write = Builder<ProviderKey, Vec<u8>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rebuilt {
    Held,
    Newer,
    Made { listed: usize, cleared: usize },
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RebuildError {
    Clients(ClientsError),
    Unavailable,
    Changed,
    Rows,
}

pub async fn rebuild_applications<S: Shell<Rpc: RowRpc>>(
    shell: &S,
    list: Option<&str>,
    address: &Address,
    now: UnixTime,
) -> Result<Rebuilt, RebuildError> {
    let heads = load(
        shell,
        &[ProviderKey::Applications, ProviderKey::Listed],
        now,
    )
    .await?;
    if Index::of(&heads).is_some() {
        return Ok(Rebuilt::Held);
    }
    let Some(Slot::Row(torn)) = heads.get(&ProviderKey::Applications) else {
        return Err(RebuildError::Unavailable);
    };
    let format = torn.record().first();
    if format.is_some_and(|format| *format > ROW_FORMAT) {
        return Ok(Rebuilt::Newer);
    }
    let theirs: BTreeSet<Key> = match heads.get(&ProviderKey::Listed) {
        Some(Slot::Absent) => BTreeSet::new(),
        Some(Slot::Row(row)) => {
            let (_, keys) = stored(row.record()).ok_or(RebuildError::Rows)?;
            keys.into_iter().collect()
        }
        _ => return Err(RebuildError::Unavailable),
    };
    let clients = list
        .map(|text| Clients::read(text, address.issuer()))
        .transpose()
        .map_err(RebuildError::Clients)?;
    let ids = clients.iter().flat_map(Clients::ids);
    let declared: BTreeSet<Digest> = ids.map(id_digest).collect();

    let (mut stay, mut gone) = (Vec::new(), Vec::new());
    for ids in found(shell, now).await?.chunks(BATCH) {
        let keys: Vec<ProviderKey> = ids.iter().flat_map(rows_of).collect();
        let read = load(shell, &keys, now).await?;
        for id in ids {
            let [_, client] = rows_of(id);
            let own = !theirs.contains(&Key::Client(*id))
                && matches!(read.get(&client), Some(Slot::Row(_)));
            if own && !declared.contains(id) {
                stay.push(*id);
            } else {
                gone.push((*id, own));
            }
        }
    }
    if stay.len() > MAX_APPLICATIONS {
        return Err(RebuildError::Rows);
    }

    let mut e = shell.entropy();
    for ids in gone.chunks(BATCH) {
        let builder = Effect::builder(&mut e).expect(ProviderKey::Applications, torn);
        let mut builder = declared_as(&heads, builder);
        for (id, own) in ids {
            let [application, client] = rows_of(id);
            builder = builder.consume(application);
            if *own {
                builder = builder.consume(client);
            }
        }
        applied(shell, builder, now).await?;
    }
    let row = index_row(&NONE_WRITTEN, &stay);
    let builder = Effect::builder(&mut e).update(ProviderKey::Applications, torn, row, None);
    applied(shell, declared_as(&heads, builder), now).await?;
    Ok(Rebuilt::Made {
        listed: stay.len(),
        cleared: gone.len(),
    })
}

fn declared_as(heads: &Held, builder: Write) -> Write {
    match heads.get(&ProviderKey::Listed) {
        Some(Slot::Row(seen)) => builder.expect(ProviderKey::Listed, &Row::new((), seen.version())),
        _ => builder.expect_absent(ProviderKey::Listed),
    }
}

async fn found<S: Shell<Rpc: RowRpc>>(
    shell: &S,
    now: UnixTime,
) -> Result<Vec<Digest>, RebuildError> {
    let (mut ids, mut after) = (Vec::new(), ProviderKey::Applications);
    loop {
        let page = rows(shell.rpc(), &Object::Provider, Some(after), now).await;
        let page = page.map_err(|_| RebuildError::Unavailable)?;
        for row in page.rows() {
            let ProviderKey::Application(id) = row.key() else {
                return Ok(ids);
            };
            ids.push(*id);
        }
        match page.next() {
            Some(last) => after = last.clone(),
            None => return Ok(ids),
        }
    }
}

async fn load<S: Shell>(
    shell: &S,
    keys: &[ProviderKey],
    now: UnixTime,
) -> Result<Held, RebuildError> {
    let rows = rpc::load(shell, &Object::Provider, keys, now).await;
    rows.map_err(|_| RebuildError::Unavailable)
}

async fn applied<S: Shell>(shell: &S, builder: Write, now: UnixTime) -> Result<(), RebuildError> {
    let effect = builder.build().map_err(|_| RebuildError::Rows)?;
    match rpc::apply(shell, &Object::Provider, &effect, now).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(RebuildError::Changed),
        Err(_) => Err(RebuildError::Unavailable),
    }
}
