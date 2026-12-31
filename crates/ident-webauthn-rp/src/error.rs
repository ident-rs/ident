use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    step: Option<SpecStep>,
}

/// For logs: the client is shown one refusal for them all (L3 14.6.2).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Malformed,
    TooLarge,
    Type,
    ChallengeMismatch,
    OriginMismatch,
    CrossOriginDenied,
    TopOriginDenied,
    RpIdHash,
    UserNotPresent,
    UserNotVerified,
    BackupStateWithoutEligibility,
    BackupEligibilityChanged,
    Algorithm,
    UnknownFormat,
    FormatDisabled,
    AttestationInvalid,
    Untrusted,
    CredentialIdInvalid,
    NotAllowed,
    CredentialMismatch,
    UserHandleMismatch,
    BrowserMismatch,
    Signature,
    CounterRegressed,
    Extension,
    Expired,
    Corrupt,
}

macro_rules! kind_texts {
    ($($name:ident => $what:literal, $action:literal,)*) => {
        impl ErrorKind {
            const fn what(self) -> &'static str {
                match self {
                    $(Self::$name => $what,)*
                }
            }

            const fn action(self) -> &'static str {
                match self {
                    $(Self::$name => $action,)*
                }
            }
        }
    };
}

kind_texts! {
    Malformed => "input is not well-formed", "reject the request, it cannot be repaired",
    TooLarge => "input exceeds a size bound", "reject the request",
    Type => "client data type is not this ceremony's", "reject the response and restart the ceremony",
    ChallengeMismatch => "challenge is not this ceremony's", "reject the response and restart the ceremony",
    OriginMismatch => "origin is not one of the relying party's", "reject the response or add the origin to the relying party",
    CrossOriginDenied => "cross-origin use is not allowed", "reject the response or allow it on the relying party",
    TopOriginDenied => "top origin is not allowed", "reject the response or allow it on the relying party",
    RpIdHash => "RP ID hash does not match", "check that the relying party's id is the one the client used",
    UserNotPresent => "user presence is not asserted", "reject the response and ask the user to retry",
    UserNotVerified => "user verification is required but not asserted", "reject the response and ask the user to retry with verification",
    BackupStateWithoutEligibility => "backup state is set without backup eligibility", "reject the authenticator data as invalid",
    BackupEligibilityChanged => "backup eligibility differs from the stored credential's", "reject the response",
    Algorithm => "credential algorithm was not offered or is not supported", "offer it or reject the credential",
    UnknownFormat => "attestation format is not supported", "reject the credential or request attestation none",
    FormatDisabled => "attestation format's feature is off", "enable the feature or reject the credential",
    AttestationInvalid => "attestation does not verify", "reject the credential",
    Untrusted => "attestation is not trusted", "reject the credential or change the trust policy",
    CredentialIdInvalid => "credential id is too long or differs from the raw id", "reject the credential",
    NotAllowed => "credential is not in the allow list", "reject the response",
    CredentialMismatch => "credential id is not the stored credential's", "look up the stored credential by the response's id",
    UserHandleMismatch => "user handle is missing or names another user", "reject the response",
    BrowserMismatch => "browser binding differs from the one the ceremony started with", "reject the response and restart the ceremony",
    Signature => "signature does not verify", "reject the response",
    CounterRegressed => "signature counter did not advance", "treat the credential as possibly cloned or change the counter policy",
    Extension => "extension was not requested or contradicts the request", "reject the response",
    Expired => "ceremony has expired", "restart the ceremony",
    Corrupt => "stored record does not decode", "discard the record and restart the ceremony",
}

/// A step of L3 7.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpecStep {
    /// Of 7.1.
    Registration(u8),
    /// Of 7.2.
    Authentication(u8),
}

impl Error {
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn spec_step(&self) -> Option<SpecStep> {
        self.step
    }

    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self { kind, step: None }
    }

    pub(crate) const fn at(kind: ErrorKind, step: SpecStep) -> Self {
        Self {
            kind,
            step: Some(step),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.what())?;
        match self.step {
            Some(SpecStep::Registration(n)) => write!(f, " at registration step {n}")?,
            Some(SpecStep::Authentication(n)) => write!(f, " at authentication step {n}")?,
            None => {}
        }
        write!(f, "; {}", self.kind.action())
    }
}

impl core::error::Error for Error {}
