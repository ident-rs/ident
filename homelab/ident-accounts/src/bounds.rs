use ident_base::UnixTime;

use crate::error::{Error, ErrorKind};
use crate::session::Method;
use crate::{SESSION_ABSOLUTE_SECS, SESSION_IDLE_SECS, SESSION_MAX_SECS, SESSION_MIN_SECS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span {
    absolute: u64,
    idle: u64,
}

impl Span {
    const STANDARD: Self = Self {
        absolute: SESSION_ABSOLUTE_SECS,
        idle: SESSION_IDLE_SECS,
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionBounds {
    passkey: Span,
    pair: Span,
}

impl SessionBounds {
    pub(crate) const STANDARD: Self = Self {
        passkey: Span::STANDARD,
        pair: Span::STANDARD,
    };

    pub const fn builder() -> SessionBoundsBuilder {
        SessionBoundsBuilder(Self::STANDARD)
    }

    /// The seconds from login to end.
    pub const fn absolute(&self, method: Method) -> u64 {
        self.span(method).absolute
    }

    /// The seconds from last use to end.
    pub const fn idle(&self, method: Method) -> u64 {
        self.span(method).idle
    }

    const fn span(&self, method: Method) -> Span {
        match method {
            Method::Passkey => self.passkey,
            Method::PasswordTotp => self.pair,
        }
    }

    pub(crate) fn idled(&self, last_seen: u64, now: UnixTime) -> bool {
        now.secs() >= last_seen.saturating_add(self.passkey.idle.max(self.pair.idle))
    }

    pub(crate) fn ends(&self, method: Method, auth_time: u64, last_seen: u64) -> u64 {
        let span = self.span(method);
        auth_time
            .saturating_add(span.absolute)
            .min(last_seen.saturating_add(span.idle))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SessionBoundsBuilder(SessionBounds);

impl SessionBoundsBuilder {
    #[must_use]
    pub const fn passkey_absolute(mut self, secs: u64) -> Self {
        self.0.passkey.absolute = secs;
        self
    }

    #[must_use]
    pub const fn passkey_idle(mut self, secs: u64) -> Self {
        self.0.passkey.idle = secs;
        self
    }

    #[must_use]
    pub const fn pair_absolute(mut self, secs: u64) -> Self {
        self.0.pair.absolute = secs;
        self
    }

    #[must_use]
    pub const fn pair_idle(mut self, secs: u64) -> Self {
        self.0.pair.idle = secs;
        self
    }

    pub fn build(self) -> Result<SessionBounds, Error> {
        let SessionBounds { passkey, pair } = self.0;
        Ok(SessionBounds {
            passkey: within(passkey)?,
            pair: within(pair)?,
        })
    }
}

fn within(span: Span) -> Result<Span, Error> {
    let range = SESSION_MIN_SECS..=SESSION_MAX_SECS;
    if range.contains(&span.absolute) && range.contains(&span.idle) {
        Ok(span)
    } else {
        Err(Error::new(ErrorKind::OutOfRange))
    }
}

#[cfg(test)]
mod tests {
    use super::{SessionBounds, SessionBoundsBuilder};
    use crate::error::ErrorKind;
    use crate::session::Method;
    use crate::{
        SESSION_ABSOLUTE_SECS, SESSION_IDLE_SECS, SESSION_MAX_SECS, SESSION_MIN_SECS,
        SESSION_TOUCH_SECS,
    };

    type Check = Result<(), String>;
    type Set = fn(SessionBoundsBuilder, u64) -> SessionBoundsBuilder;

    const DAY: u64 = 86_400;
    const T: u64 = 1_000_000;

    fn four(bounds: &SessionBounds) -> [u64; 4] {
        [
            bounds.absolute(Method::Passkey),
            bounds.idle(Method::Passkey),
            bounds.absolute(Method::PasswordTotp),
            bounds.idle(Method::PasswordTotp),
        ]
    }

    #[test]
    fn a_bound_not_set_keeps_its_default_and_each_is_held_to_its_range() -> Check {
        assert_eq!(SESSION_ABSOLUTE_SECS, 30 * DAY);
        assert_eq!(SESSION_IDLE_SECS, 7 * DAY);
        assert_eq!(SESSION_MIN_SECS, 2 * SESSION_TOUCH_SECS);
        assert_eq!(SESSION_MAX_SECS, 365 * DAY);
        let standard = [30 * DAY, 7 * DAY, 30 * DAY, 7 * DAY];
        let built = |builder: SessionBoundsBuilder| builder.build().map_err(|e| e.kind());
        assert_eq!(built(SessionBounds::builder()), Ok(SessionBounds::STANDARD));
        assert_eq!(four(&SessionBounds::STANDARD), standard);
        let setters: [Set; 4] = [
            SessionBoundsBuilder::passkey_absolute,
            SessionBoundsBuilder::passkey_idle,
            SessionBoundsBuilder::pair_absolute,
            SessionBoundsBuilder::pair_idle,
        ];
        for (at, set) in setters.into_iter().enumerate() {
            for secs in [SESSION_MIN_SECS, 5 * DAY, 365 * DAY] {
                let bounds = built(set(SessionBounds::builder(), secs))
                    .map_err(|kind| format!("bound {at} at {secs}: {kind:?}"))?;
                let mut want = standard;
                *want.get_mut(at).ok_or("no such bound")? = secs;
                assert_eq!(four(&bounds), want, "bound {at} at {secs}");
            }
            for secs in [0, 1, 90, SESSION_MIN_SECS - 1, 365 * DAY + 1, u64::MAX] {
                assert_eq!(
                    built(set(SessionBounds::builder(), secs)),
                    Err(ErrorKind::OutOfRange),
                    "bound {at} at {secs}"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_session_ends_at_the_earlier_of_its_methods_two_bounds() -> Check {
        let bounds = SessionBounds::builder()
            .passkey_absolute(90 * DAY)
            .passkey_idle(80 * DAY)
            .pair_absolute(3 * DAY)
            .pair_idle(2 * DAY)
            .build()
            .map_err(|e| format!("{e:?}"))?;
        for (method, absolute, idle) in [
            (Method::Passkey, 90 * DAY, 80 * DAY),
            (Method::PasswordTotp, 3 * DAY, 2 * DAY),
        ] {
            let level = T + absolute - idle;
            for (auth_time, last_seen, end) in [
                (T, T, T + idle),
                (T, T + absolute, T + absolute),
                (T, level, T + absolute),
                (T, level - 1, T + absolute - 1),
                (T, level + 1, T + absolute),
                (u64::MAX, T, T + idle),
                (u64::MAX, u64::MAX, u64::MAX),
            ] {
                assert_eq!(
                    bounds.ends(method, auth_time, last_seen),
                    end,
                    "{method:?} from {auth_time}, seen at {last_seen}"
                );
            }
        }
        Ok(())
    }
}
