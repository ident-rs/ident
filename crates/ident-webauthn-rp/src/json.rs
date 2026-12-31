use alloc::vec::Vec;
use core::fmt;

use crate::options::{UserEntity, UserHandle};
use crate::policy::{Origin, RelyingParty, RpId};
use crate::record::CredentialId;

/// What a client is told of a user's credentials (L3 5.1.10).
#[non_exhaustive]
#[derive(Clone)]
pub enum Signal {
    /// The one signal for a caller who is not signed in (L3 14.6.3).
    UnknownCredential(CredentialId),
    /// All the user has: a client may delete for good what is left out.
    AllAcceptedCredentials(UserHandle, Vec<CredentialId>),
    CurrentUserDetails(UserEntity),
}

#[derive(Clone)]
pub struct SignalOptions {
    pub(crate) rp_id: RpId,
    pub(crate) signal: Signal,
}

/// The body of `/.well-known/webauthn` (L3 5.11).
#[derive(Clone, Debug)]
pub struct RelatedOrigins(Vec<Origin>);

impl RelatedOrigins {
    pub fn as_slice(&self) -> &[Origin] {
        &self.0
    }
}

impl RelyingParty {
    pub fn related_origins(&self) -> Option<RelatedOrigins> {
        let related = |origin: &&Origin| {
            origin.host().is_some_and(|host| {
                host.strip_suffix(self.id.as_str())
                    .is_none_or(|above| !above.is_empty() && !above.ends_with('.'))
            })
        };
        let listed: Vec<_> = self.origins.iter().filter(related).cloned().collect();
        (!listed.is_empty()).then_some(RelatedOrigins(listed))
    }

    pub fn signal(&self, signal: Signal) -> SignalOptions {
        SignalOptions {
            rp_id: self.id.clone(),
            signal,
        }
    }
}

impl fmt::Debug for Signal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownCredential(_) => "UnknownCredential(redacted)",
            Self::AllAcceptedCredentials(..) => "AllAcceptedCredentials(redacted)",
            Self::CurrentUserDetails(_) => "CurrentUserDetails(redacted)",
        })
    }
}

impl fmt::Debug for SignalOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignalOptions")
            .field("rp_id", &self.rp_id)
            .field("signal", &self.signal)
            .finish()
    }
}

#[cfg(feature = "serde")]
mod creation;
#[cfg(feature = "serde")]
mod layout;
#[cfg(feature = "serde")]
mod request;
#[cfg(feature = "serde")]
mod response;
#[cfg(feature = "serde")]
mod shape;
#[cfg(feature = "serde")]
mod signal;

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::{Signal, SignalOptions};
    use crate::error::Error;
    use crate::options::{DisplayName, UserEntity, UserHandle, UserName};
    use crate::policy::RpId;
    use crate::record::CredentialId;

    #[test]
    fn a_signal_prints_which_it_is_and_nothing_it_holds() -> Result<(), Error> {
        let id = CredentialId::from_bytes(b"MARKER")?;
        let user = UserHandle::from_stored(b"MARKER")?;
        let details = UserEntity::new(
            user.clone(),
            UserName::parse("MARKER")?,
            DisplayName::parse("MARKER")?,
        );
        for (signal, name) in [
            (Signal::UnknownCredential(id.clone()), "UnknownCredential"),
            (
                Signal::AllAcceptedCredentials(user, vec![id]),
                "AllAcceptedCredentials",
            ),
            (Signal::CurrentUserDetails(details), "CurrentUserDetails"),
        ] {
            let options = SignalOptions {
                rp_id: RpId::parse("example.org")?,
                signal,
            };
            assert_eq!(
                format!("{options:?}"),
                format!(
                    "SignalOptions {{ rp_id: RpId(\"example.org\"), signal: {name}(redacted) }}"
                )
            );
        }
        Ok(())
    }
}
