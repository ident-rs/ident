use ident_accounts::{Core, Looked};
use ident_base::{Slot, UnixTime};

use crate::followup::{read_pending_purges, sweep_purges};
use crate::groups::{Most, follow};
use crate::logouts::hand_on;
use crate::rpc::{Halt, carried, load, operate};
use crate::{Deployment, Object, ProviderKey, Shell};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sweep {
    pub looked: usize,
    pub told: usize,
    pub ended: usize,
    pub purged: usize,
    pub failed: usize,
}

/// For an hourly event to call.
pub async fn run_sweep<S: Shell>(
    shell: &S,
    deployment: Option<&Deployment>,
    now: UnixTime,
) -> Result<Sweep, Halt> {
    let mut entropy = shell.entropy();
    let e = &mut entropy;
    let due = operate(shell, Core::due(now), now, e).await?;
    let due = due.map_err(|_| Halt::Undecided)?;
    let (mut sweep, mut all) = (Sweep::default(), Vec::new());
    for account in due.accounts() {
        let looked = carried(shell, Core::look_at(account, now), now, e, &mut None).await;
        let looked = match looked {
            Ok((Ok(looked), _)) => looked,
            Ok((Err(_), _)) | Err(_) => {
                sweep.failed += 1;
                Looked::failed(account.clone(), now)
            }
        };
        sweep.looked += 1;
        sweep.told += usize::from(looked.told());
        sweep.ended += usize::from(looked.ended());
        if looked.untold() {
            let handed = match deployment {
                Some(deployment) => hand_on(shell, deployment, account, now, e).await,
                None => Err(Halt::Undecided),
            };
            sweep.failed += usize::from(handed != Ok(()));
        }
        all.push(looked);
    }
    let keys = [ProviderKey::Regroup, ProviderKey::Purges];
    match load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, now).await {
        Ok(rows) => {
            if !matches!(rows.get(&ProviderKey::Regroup), Some(Slot::Absent))
                && let Err(Halt::Undecided | Halt::Failed(_) | Halt::Unsent) =
                    follow(shell, Most::BESIDE).await
            {
                sweep.failed += 1;
            }
            match read_pending_purges(rows.get(&ProviderKey::Purges)) {
                Ok(pending) if !pending.is_empty() => {
                    let (purged, failed) = sweep_purges(shell, deployment, pending).await;
                    sweep.purged += purged;
                    sweep.failed += failed;
                }
                Ok(_) => {}
                Err(_) => sweep.failed += 1,
            }
        }
        Err(_) => sweep.failed += 1,
    }
    let settled = operate(shell, Core::settle_due(due, all, now), now, e).await?;
    settled.map(|()| sweep).map_err(|_| Halt::Undecided)
}
