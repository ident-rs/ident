use ident_base::{Effect, UnixTime};
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};

use crate::applications::pairs;
use crate::{
    Asked, Change, Counter, CustodyError, KeyCustody, Object, ProviderKey, Ring, RingEntry,
    RingError, RunError, Shell, fill, rpc,
};

pub(crate) async fn keys<S: Shell>(
    shell: &S,
    pairs: &[(KeyPurpose, TokenAlg)],
    lead: KeyLead,
    now: UnixTime,
    entropy: &mut S::Entropy,
    failed: &mut Vec<(KeyPurpose, TokenAlg, RunError)>,
) -> (Vec<(KeyPurpose, TokenAlg)>, Vec<RingEntry>) {
    let mut made = Vec::new();
    let mut added = Vec::new();
    for &(purpose, alg) in pairs {
        let entry = match shell.custody().generate(purpose, alg, entropy).await {
            Ok(key) => RingEntry::new(key, purpose, alg, lead, now).map_err(RunError::Ring),
            Err(error) => Err(RunError::Custody(error)),
        };
        match entry {
            Ok(entry) => {
                made.push((purpose, alg));
                added.push(entry);
            }
            Err(error) => failed.push((purpose, alg, error)),
        }
    }
    (made, added)
}

pub(crate) async fn applied<S: Shell>(
    shell: &S,
    change: Change,
    effect: Result<Effect<ProviderKey, Vec<u8>>, RingError>,
    now: UnixTime,
) -> Result<Change, RunError> {
    let effect = effect.map_err(RunError::Ring)?;
    match rpc::apply(shell, &Object::Provider, &effect, now).await {
        Ok(Ok(_)) => Ok(change),
        Ok(Err(_)) => Err(RunError::Conflict),
        Err(_) => Err(RunError::Lost),
    }
}

pub(crate) async fn begin<S: Shell>(shell: &S, declared: Asked, now: UnixTime) {
    let made = match Ring::read(shell, now).await {
        Ok(Some(_)) => return,
        Ok(None) => first(shell, &declared.and(pairs(shell).await), now).await,
        Err(error) => Err(RunError::Ring(error)),
    };
    if !matches!(made, Ok(_) | Err(RunError::Conflict)) {
        shell.count(Counter::FirstKeysFailed);
    }
}

pub(crate) async fn first<S: Shell>(
    shell: &S,
    asked: &Asked,
    now: UnixTime,
) -> Result<Change, RunError> {
    let mut entropy = shell.entropy();
    let mut change = Change::default();
    let pairs = fill::empty(&[], asked);
    let lead = KeyLead::Emergency;
    let (filled, added) = keys(shell, &pairs, lead, now, &mut entropy, &mut change.failed).await;
    change.filled = filled;
    let needed = change
        .failed
        .iter()
        .find(|(_, alg, _)| *alg == TokenAlg::Rs256)
        .map_or(RunError::Custody(CustodyError::Unsupported), |(.., why)| {
            *why
        });
    Ring::new(0, added.clone())
        .map_err(RunError::Ring)?
        .signing_keys()
        .map_err(|_| needed)?;
    applied(shell, change, Ring::start(added, &mut entropy), now).await
}
