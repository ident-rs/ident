use ident_base::UnixTime;
use ident_jose::Kid;
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};

use crate::applications::pairs;
use crate::{Asked, CustodyError, Ring, RingError, Shell, boot, fill};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Change {
    pub(crate) published: Vec<(KeyPurpose, TokenAlg)>,
    pub(crate) filled: Vec<(KeyPurpose, TokenAlg)>,
    pub(crate) removed: Vec<Kid>,
    pub(crate) failed: Vec<(KeyPurpose, TokenAlg, RunError)>,
}

impl Change {
    pub fn published(&self) -> &[(KeyPurpose, TokenAlg)] {
        &self.published
    }

    pub fn filled(&self) -> &[(KeyPurpose, TokenAlg)] {
        &self.filled
    }

    pub fn removed(&self) -> &[Kid] {
        &self.removed
    }

    pub fn failed(&self) -> &[(KeyPurpose, TokenAlg, RunError)] {
        &self.failed
    }

    pub fn is_empty(&self) -> bool {
        self.published.is_empty() && self.filled.is_empty() && self.removed.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Run {
    /// After an earlier ring this says that the ring was lost.
    Started(Change),
    Changed(Change),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RunError {
    Ring(RingError),
    Custody(CustodyError),
    Conflict,
    /// Nobody knows whether the change was made.
    Lost,
}

/// For an hourly event to call.
pub async fn run_schedule<S: Shell>(
    shell: &S,
    asked: &Asked,
    now: UnixTime,
) -> Result<Run, RunError> {
    let Some(ring) = Ring::read(shell, now).await.map_err(RunError::Ring)? else {
        let asked = &asked.and(pairs(shell).await);
        return boot::first(shell, asked, now).await.map(Run::Started);
    };
    if ring.entries().is_empty() {
        return Ok(Run::Changed(Change::default()));
    }
    let asked = &asked.and(pairs(shell).await);
    let plan = ring.plan(now, asked);
    let empty = fill::empty(ring.entries(), asked);
    let mut entropy = shell.entropy();
    let e = &mut entropy;
    let mut failed = Vec::new();
    let standard = KeyLead::Standard;
    let (published, mut added) =
        boot::keys(shell, plan.publish(), standard, now, e, &mut failed).await;
    let emergency = KeyLead::Emergency;
    let (filled, first) = boot::keys(shell, &empty, emergency, now, e, &mut failed).await;
    added.extend(first);
    let change = Change {
        published,
        filled,
        removed: plan.remove().to_vec(),
        failed,
    };
    if change.is_empty() {
        return Ok(Run::Changed(change));
    }
    let effect = ring.change(added, plan.remove(), e);
    boot::applied(shell, change, effect, now)
        .await
        .map(Run::Changed)
}
