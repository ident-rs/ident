//! L3 7.1 and 7.2.
use ident_base::{BrowserBinding, Digest, Effect as BaseEffect, Entropy, Row, UnixTime};

use crate::attestation::{Statement, anchor, verify as verify_statement};
use crate::authdata::{BE, BS, UP, UV};
use crate::client_data::ClientData;
use crate::error::{Error, ErrorKind, SpecStep};
use crate::extensions::{
    self, AppIdUsed, AuthenticationOutputs, Discoverability, LargeBlobOp, LargeBlobOutcome,
    LargeBlobSupport, PrfRequest, PrfResult, RegistrationOutputs,
};
use crate::options::{
    Allow, AuthenticationOptions, CreationOptions, CredentialDescriptor, Mediation,
    RegistrationOptions, RequestOptions, Requirement, UserEntity, UserHandle,
};
use crate::policy::{CounterPolicy, CrossOrigin, RelyingParty, TrustPolicy};
use crate::record::{
    Aaguid, AuthenticationCeremony, Credential, CredentialId, Key, Record, RegistrationCeremony,
};
use crate::response::{AuthenticationResponse, RegistrationResponse, sha256, split};
use crate::trust::{Attestation, Format, Trust, TrustDecision, TrustQuery, TrustSource};
use crate::{Effect, MAX_LARGE_BLOB, MAX_LISTED_CREDENTIALS, Pending, Verdict};

#[derive(Debug)]
pub struct Registered {
    pub(crate) credential: Credential,
    pub(crate) user_verification: UserVerification,
    pub(crate) extensions: RegistrationOutputs,
}

#[derive(Debug)]
pub struct Assertion {
    pub(crate) credential_id: CredentialId,
    pub(crate) user: UserHandle,
    pub(crate) user_verification: AssertionVerification,
    pub(crate) backup: Backup,
    pub(crate) counter: Counter,
    pub(crate) extensions: AuthenticationOutputs,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    Verified,
    PresenceOnly,
}

/// The UV flag of an assertion (L3 6.1).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssertionVerification {
    Verified,
    /// Set, but not a factor until `confirm_user_verification` commits.
    FirstUse,
    PresenceOnly,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backup {
    SingleDevice,
    MultiDevice(BackupState),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupState {
    BackedUp,
    NotBackedUp,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Counter {
    Unsupported,
    Advanced(u32),
    Regressed {
        /// The count kept.
        stored: u32,
        seen: u32,
    },
}

const fn refuse(kind: ErrorKind, step: u8) -> Error {
    Error::at(kind, SpecStep::Authentication(step))
}

const fn refuse_registration(kind: ErrorKind, step: u8) -> Error {
    Error::at(kind, SpecStep::Registration(step))
}

fn still_open(
    started_in: &Digest,
    deadline: UnixTime,
    browser: &BrowserBinding,
    now: UnixTime,
) -> Result<(), Error> {
    if !started_in.ct_eq(&browser.digest()) {
        return Err(Error::new(ErrorKind::BrowserMismatch));
    }
    if now >= deadline {
        return Err(Error::new(ErrorKind::Expired));
    }
    Ok(())
}

fn backup(flags: u8) -> Option<Backup> {
    Some(match (flags & BE != 0, flags & BS != 0) {
        (false, true) => return None,
        (false, false) => Backup::SingleDevice,
        (true, true) => Backup::MultiDevice(BackupState::BackedUp),
        (true, false) => Backup::MultiDevice(BackupState::NotBackedUp),
    })
}

fn credential_fits(credential: &Credential) -> Result<(), Error> {
    Record::Credential(credential.clone()).encode().map(|_| ())
}

impl RelyingParty {
    /// L3 7.1 step 1.
    pub fn start_registration(
        &self,
        user: &UserEntity,
        exclude: &[CredentialDescriptor],
        opts: &RegistrationOptions,
        browser: &BrowserBinding,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Result<(CreationOptions, Effect), Error> {
        if exclude.len() > MAX_LISTED_CREDENTIALS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if !opts.offered().iter().all(|alg| alg.built()) {
            return Err(Error::new(ErrorKind::Algorithm));
        }
        if let Some(PrfRequest::Eval(eval)) = &opts.extensions.prf {
            eval.check_bounds()?;
        }
        let mut challenge = [0; 32];
        e.fill(&mut challenge);
        let digest = sha256(&challenge);
        let deadline = now.saturating_add(u64::from(opts.timeout.secs()));
        let record = Record::Registration(RegistrationCeremony {
            challenge: digest,
            browser: browser.digest(),
            deadline,
            user: user.handle.clone(),
            options: opts.clone(),
        });
        record.encode()?;
        let creation = CreationOptions {
            challenge,
            rp_id: self.id.clone(),
            rp_name: self.name.clone(),
            user: user.clone(),
            exclude: exclude.to_vec(),
            options: opts.clone(),
        };
        Ok((
            creation,
            BaseEffect::created(e, Key::Ceremony(digest), record, Some(deadline)),
        ))
    }

    /// L3 7.1 steps 5 to 29.
    pub fn finish_registration(
        &self,
        state: Row<RegistrationCeremony>,
        response: &RegistrationResponse,
        browser: &BrowserBinding,
        trust: &dyn TrustSource,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Verdict<Registered> {
        let ceremony = Key::Ceremony(state.record().challenge);
        let (registered, credential) =
            match self.verify_registration(state.record(), response, browser, trust, now) {
                Ok(done) => done,
                Err(err) => {
                    return Pending::new(Err(err), BaseEffect::deleted(e, ceremony, &state));
                }
            };
        let key = Key::Credential(credential.id.clone());
        let built = BaseEffect::builder(&mut *e)
            .delete(ceremony.clone(), &state)
            .create(key, Record::Credential(credential), None)
            .build();
        match built {
            Ok(effect) => Pending::new(Ok(registered), effect),
            Err(_) => Pending::new(
                Err(Error::new(ErrorKind::Corrupt)),
                BaseEffect::deleted(e, ceremony, &state),
            ),
        }
    }

    fn verify_registration(
        &self,
        ceremony: &RegistrationCeremony,
        response: &RegistrationResponse,
        browser: &BrowserBinding,
        trust: &dyn TrustSource,
        now: UnixTime,
    ) -> Result<(Registered, Credential), Error> {
        still_open(&ceremony.browser, ceremony.deadline, browser, now)?;
        let (data, auth) = (&response.client_data, &response.auth_data);
        if data.kind != "webauthn.create" {
            return Err(refuse_registration(ErrorKind::Type, 7));
        }
        if sha256(&data.challenge) != ceremony.challenge {
            return Err(refuse_registration(ErrorKind::ChallengeMismatch, 8));
        }
        self.check_origins(data, SpecStep::Registration, [9, 10, 11])?;
        let parts = split(&response.attestation_object)?;
        if sha256(self.id.as_str().as_bytes()).as_bytes() != &auth.rp_id_hash {
            return Err(refuse_registration(ErrorKind::RpIdHash, 14));
        }
        if auth.flags & UP == 0 && ceremony.options.mediation != Mediation::Conditional {
            return Err(refuse_registration(ErrorKind::UserNotPresent, 15));
        }
        let verified = auth.flags & UV != 0;
        if !verified && ceremony.options.user_verification == Requirement::Required {
            return Err(refuse_registration(ErrorKind::UserNotVerified, 16));
        }
        let backup = backup(auth.flags).ok_or(refuse_registration(
            ErrorKind::BackupStateWithoutEligibility,
            17,
        ))?;
        let attested = auth
            .attested
            .as_ref()
            .ok_or(refuse_registration(ErrorKind::Malformed, 13))?;
        if !ceremony
            .options
            .offered()
            .contains(&attested.public_key.algorithm())
        {
            return Err(refuse_registration(ErrorKind::Algorithm, 20));
        }
        let statement = Statement {
            att_stmt: &parts.att_stmt,
            auth_data: auth,
            auth_data_bytes: parts.auth_data_bytes,
            client_data_hash: *sha256(&response.client_data_json).as_bytes(),
            android_key: self.android_key,
        };
        let checked = verify_statement(parts.fmt, &statement).map_err(|e| {
            let step = match e.kind() {
                ErrorKind::UnknownFormat | ErrorKind::FormatDisabled => 21,
                _ => 22,
            };
            refuse_registration(e.kind(), step)
        })?;
        let aaguid = match checked.format {
            Format::FidoU2f => Aaguid::from_bytes([0; 16]),
            _ => attested.aaguid,
        };
        let met = if checked.chain.is_empty() {
            None
        } else {
            let anchors = match trust.decide(&TrustQuery {
                format: checked.format,
                aaguid,
                chain: &checked.chain,
            }) {
                TrustDecision::Anchors(anchors) => anchors,
                TrustDecision::Unknown => &[],
                TrustDecision::Denied => {
                    return Err(refuse_registration(ErrorKind::Untrusted, 24));
                }
            };
            anchor(&checked, anchors, now).map_err(|e| refuse_registration(e.kind(), 24))?
        };
        if met.is_none() && self.trust != TrustPolicy::AcceptUntrusted {
            return Err(refuse_registration(ErrorKind::Untrusted, 24));
        }
        let extensions = extensions::verify_registration(
            &ceremony.options.extensions,
            &response.extensions,
            auth.extensions.as_deref(),
            self.unsolicited,
        )
        .map_err(|kind| refuse_registration(kind, 28))?;
        let user_verification = if verified {
            UserVerification::Verified
        } else {
            UserVerification::PresenceOnly
        };
        let credential = Credential {
            id: attested.id.clone(),
            public_key: attested.public_key.clone(),
            sign_count: auth.sign_count,
            uv_initialized: user_verification,
            transports: response.transports.clone(),
            backup,
            user: ceremony.user.clone(),
            aaguid,
            attestation: Attestation {
                format: checked.format,
                kind: checked.kind,
                trust: if met.is_some() {
                    Trust::Anchored
                } else {
                    Trust::Unanchored
                },
                chain: checked.chain,
                anchor: met,
            },
        };
        let registered = Registered {
            credential: credential.clone(),
            user_verification,
            extensions,
        };
        credential_fits(&credential)?;
        Ok((registered, credential))
    }

    /// L3 7.2 step 1.
    pub fn start_authentication(
        &self,
        allow: Allow<'_>,
        opts: &AuthenticationOptions,
        browser: &BrowserBinding,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Result<(RequestOptions, Effect), Error> {
        let (user, listed) = match allow {
            Allow::User { user, credentials } => (Some(user.clone()), credentials),
            Allow::Discoverable => (None, &[][..]),
        };
        if listed.len() > MAX_LISTED_CREDENTIALS
            || opts.extensions.prf_by_credential.len() > MAX_LISTED_CREDENTIALS
        {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if let Some(eval) = &opts.extensions.prf {
            eval.check_bounds()?;
        }
        for (_, eval) in &opts.extensions.prf_by_credential {
            eval.check_bounds()?;
        }
        if let Some(LargeBlobOp::Write(blob)) = &opts.extensions.large_blob
            && blob.len() > MAX_LARGE_BLOB
        {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut challenge = [0; 32];
        e.fill(&mut challenge);
        let digest = sha256(&challenge);
        let deadline = now.saturating_add(u64::from(opts.timeout.secs()));
        let record = Record::Authentication(AuthenticationCeremony {
            challenge: digest,
            browser: browser.digest(),
            deadline,
            user,
            allowed: listed.iter().map(|d| sha256(d.id.as_bytes())).collect(),
            options: opts.clone(),
        });
        record.encode()?;
        let request = RequestOptions {
            challenge,
            rp_id: self.id.clone(),
            allow: listed.to_vec(),
            options: opts.clone(),
        };
        Ok((
            request,
            BaseEffect::created(e, Key::Ceremony(digest), record, Some(deadline)),
        ))
    }

    /// L3 7.2 steps 5 to 24.
    pub fn finish_authentication(
        &self,
        state: Row<AuthenticationCeremony>,
        stored: Row<Credential>,
        response: &AuthenticationResponse,
        browser: &BrowserBinding,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Verdict<Assertion> {
        let ceremony = Key::Ceremony(state.record().challenge);
        let (assertion, credential) =
            match self.verify_assertion(state.record(), stored.record(), response, browser, now) {
                Ok(done) => done,
                Err(err) => {
                    return Pending::new(Err(err), BaseEffect::deleted(e, ceremony, &state));
                }
            };
        let key = Key::Credential(credential.id.clone());
        let built = BaseEffect::builder(&mut *e)
            .delete(ceremony.clone(), &state)
            .update(key, &stored, Record::Credential(credential), None)
            .build();
        match built {
            Ok(effect) => Pending::new(Ok(assertion), effect),
            Err(_) => Pending::new(
                Err(Error::new(ErrorKind::Corrupt)),
                BaseEffect::deleted(e, ceremony, &state),
            ),
        }
    }

    fn verify_assertion(
        &self,
        ceremony: &AuthenticationCeremony,
        stored: &Credential,
        response: &AuthenticationResponse,
        browser: &BrowserBinding,
        now: UnixTime,
    ) -> Result<(Assertion, Credential), Error> {
        still_open(&ceremony.browser, ceremony.deadline, browser, now)?;
        let (data, auth) = (&response.client_data, &response.auth_data);
        if !ceremony.allowed.is_empty()
            && !ceremony
                .allowed
                .contains(&sha256(response.raw_id.as_bytes()))
        {
            return Err(refuse(ErrorKind::NotAllowed, 5));
        }
        let handle = response.user_handle.as_ref();
        let user_ok = match &ceremony.user {
            Some(user) => stored.user == *user && handle.is_none_or(|h| h == user),
            None => handle == Some(&stored.user),
        };
        if stored.id != response.raw_id {
            return Err(refuse(ErrorKind::CredentialMismatch, 6));
        }
        if !user_ok {
            return Err(refuse(ErrorKind::UserHandleMismatch, 6));
        }
        if data.kind != "webauthn.get" {
            return Err(refuse(ErrorKind::Type, 10));
        }
        if sha256(&data.challenge) != ceremony.challenge {
            return Err(refuse(ErrorKind::ChallengeMismatch, 11));
        }
        self.check_origins(data, SpecStep::Authentication, [12, 13, 14])?;
        let expected_rp = match (
            &ceremony.options.extensions.app_id,
            response.extensions.app_id,
        ) {
            (Some(app_id), Some(true)) => app_id.as_str(),
            _ => self.id.as_str(),
        };
        if sha256(expected_rp.as_bytes()).as_bytes() != &auth.rp_id_hash {
            return Err(refuse(ErrorKind::RpIdHash, 15));
        }
        if auth.flags & UP == 0 {
            return Err(refuse(ErrorKind::UserNotPresent, 16));
        }
        let verified = auth.flags & UV != 0;
        if !verified && ceremony.options.user_verification == Requirement::Required {
            return Err(refuse(ErrorKind::UserNotVerified, 17));
        }
        let backup =
            backup(auth.flags).ok_or(refuse(ErrorKind::BackupStateWithoutEligibility, 18))?;
        if (auth.flags & BE != 0) != matches!(stored.backup, Backup::MultiDevice(_)) {
            return Err(refuse(ErrorKind::BackupEligibilityChanged, 19));
        }
        if response.signature.len() > stored.public_key.algorithm().longest_signature() {
            return Err(refuse(ErrorKind::TooLarge, 21));
        }
        let signed = [
            response.authenticator_data.as_slice(),
            sha256(&response.client_data_json).as_bytes(),
        ]
        .concat();
        stored
            .public_key
            .verify(&signed, &response.signature)
            .map_err(|e| refuse(e.kind(), 21))?;
        let counter = match (stored.sign_count, auth.sign_count) {
            (0, 0) => Counter::Unsupported,
            (had, seen) if seen > had => Counter::Advanced(seen),
            (stored, seen) => match self.counter {
                CounterPolicy::Reject => return Err(refuse(ErrorKind::CounterRegressed, 22)),
                _ => Counter::Regressed { stored, seen },
            },
        };
        let extensions = extensions::verify_authentication(
            &ceremony.options.extensions,
            &stored.id,
            &response.extensions,
            auth.extensions.as_deref(),
            self.unsolicited,
        )
        .map_err(|kind| refuse(kind, 23))?;
        let user_verification = match (verified, stored.uv_initialized) {
            (false, _) => AssertionVerification::PresenceOnly,
            (true, UserVerification::Verified) => AssertionVerification::Verified,
            (true, _) => AssertionVerification::FirstUse,
        };
        let credential = Credential {
            sign_count: if let Counter::Advanced(seen) = counter {
                seen
            } else {
                stored.sign_count
            },
            backup,
            ..stored.clone()
        };
        let assertion = Assertion {
            credential_id: stored.id.clone(),
            user: stored.user.clone(),
            user_verification,
            backup,
            counter,
            extensions,
        };
        Ok((assertion, credential))
    }

    /// Only after another factor succeeded for the same login (L3 7.2 step 24).
    pub fn confirm_user_verification(
        &self,
        stored: &Row<Credential>,
        e: &mut impl Entropy,
    ) -> Effect {
        let raised = Credential {
            uv_initialized: UserVerification::Verified,
            ..stored.record().clone()
        };
        BaseEffect::updated(
            e,
            Key::Credential(raised.id.clone()),
            stored,
            Record::Credential(raised),
            None,
        )
    }

    pub(crate) fn check_origins(
        &self,
        data: &ClientData,
        wrap: fn(u8) -> SpecStep,
        steps: [u8; 3],
    ) -> Result<(), Error> {
        let [origin, cross, top] = steps;
        if !self.origins.iter().any(|o| o.as_str() == data.origin) {
            return Err(Error::at(ErrorKind::OriginMismatch, wrap(origin)));
        }
        let listed = |t: &str| matches!(&self.cross_origin, CrossOrigin::Listed(l) if l.iter().any(|o| o.as_str() == t));
        match (
            data.cross_origin == Some(true),
            data.top_origin.as_deref(),
            &self.cross_origin,
        ) {
            (false, Some(_), _) | (true, None, CrossOrigin::Listed(_)) => {
                Err(Error::at(ErrorKind::TopOriginDenied, wrap(top)))
            }
            (true, _, CrossOrigin::Deny) => {
                Err(Error::at(ErrorKind::CrossOriginDenied, wrap(cross)))
            }
            (true, Some(t), CrossOrigin::Listed(_)) if !listed(t) => {
                Err(Error::at(ErrorKind::TopOriginDenied, wrap(top)))
            }
            _ => Ok(()),
        }
    }
}

impl Registered {
    pub fn credential(&self) -> &Credential {
        &self.credential
    }

    pub fn user_verification(&self) -> UserVerification {
        self.user_verification
    }

    pub fn discoverability(&self) -> Discoverability {
        self.extensions.discoverability
    }

    pub fn prf(&self) -> &PrfResult {
        &self.extensions.prf
    }

    pub fn large_blob(&self) -> LargeBlobSupport {
        self.extensions.large_blob
    }
}

impl Assertion {
    pub fn credential_id(&self) -> &CredentialId {
        &self.credential_id
    }

    pub fn user(&self) -> &UserHandle {
        &self.user
    }

    pub fn user_verification(&self) -> AssertionVerification {
        self.user_verification
    }

    pub fn backup(&self) -> Backup {
        self.backup
    }

    pub fn counter(&self) -> Counter {
        self.counter
    }

    pub fn app_id(&self) -> AppIdUsed {
        self.extensions.app_id
    }

    pub fn prf(&self) -> &PrfResult {
        &self.extensions.prf
    }

    pub fn large_blob(&self) -> &LargeBlobOutcome {
        &self.extensions.large_blob
    }
}

#[cfg(test)]
mod tests;
