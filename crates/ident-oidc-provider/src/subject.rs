use core::fmt;

use crate::names::Subject;
use crate::profile::{Group, Profile, Sid};
use crate::step::Step;

/// A grant made under another one is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Generation(u64);

impl Generation {
    pub const fn new(n: u64) -> Self {
        Self(n)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SubjectState {
    pub(crate) generation: Generation,
    pub(crate) active: bool,
    pub(crate) profile: Profile,
}

impl SubjectState {
    pub fn new(generation: Generation, active: bool, profile: Profile) -> Self {
        Self {
            generation,
            active,
            profile,
        }
    }

    pub(crate) fn admits(&self, grant: Generation) -> bool {
        self.active && self.generation == grant
    }

    pub(crate) fn groups_under(self, login: Generation) -> Vec<Group> {
        if self.admits(login) {
            self.profile.groups().to_vec()
        } else {
            Vec::new()
        }
    }
}

impl fmt::Debug for SubjectState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectState")
            .field("generation", &self.generation)
            .field("active", &self.active)
            .finish_non_exhaustive()
    }
}

type Then = Box<dyn FnOnce(Option<SubjectState>) -> Step + Send>;

#[must_use]
pub struct SubjectWait {
    subject: Subject,
    session: Option<Sid>,
    then: Then,
}

impl SubjectWait {
    pub(crate) fn new(
        subject: Subject,
        then: impl FnOnce(Option<SubjectState>) -> Step + Send + 'static,
    ) -> Self {
        Self {
            subject,
            session: None,
            then: Box::new(then),
        }
    }

    pub(crate) fn within(self, session: Option<Sid>) -> Self {
        Self { session, ..self }
    }

    pub fn subject(&self) -> &Subject {
        &self.subject
    }

    /// The session that must still be there. When it has ended, answer `None`.
    pub fn session(&self) -> Option<&Sid> {
        self.session.as_ref()
    }

    pub fn resume(self, state: Option<SubjectState>) -> Step {
        (self.then)(state)
    }
}

impl fmt::Debug for SubjectWait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubjectWait").finish_non_exhaustive()
    }
}
