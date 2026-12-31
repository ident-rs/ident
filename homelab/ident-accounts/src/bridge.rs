use ident_oidc_provider::{AuthnClaim, Generation, Profile, Sid, Subject, SubjectState};

use crate::account::SubjectView;
use crate::names::Standing;
use crate::session::AuthnContext;

impl AuthnContext {
    pub fn claim(&self) -> Result<AuthnClaim, ident_oidc_provider::Error> {
        let sub = Subject::parse(&self.account().to_string())?;
        let sid = Sid::parse(&self.session().to_string())?;
        let acr = ident_oidc_provider::Acr::parse(self.acr().as_str())?;
        let amr = self
            .amr()
            .iter()
            .map(|amr| ident_oidc_provider::Amr::parse(amr.as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        AuthnClaim::new(sub, self.auth_time(), Generation::new(self.epoch().get()))
            .with_session(sid, acr, amr)
    }
}

impl SubjectView {
    pub fn state(&self) -> Result<SubjectState, ident_oidc_provider::Error> {
        let epoch = self.epoch();
        let claims = self.claims();
        let username = ident_oidc_provider::Username::parse(claims.preferred_username().as_str())?;
        let groups = claims
            .groups()
            .iter()
            .map(|g| ident_oidc_provider::Group::parse(g.as_str()))
            .collect::<Result<Vec<_>, _>>()?;
        let email = ident_oidc_provider::Email::parse(claims.email().as_str())?;
        let name = ident_oidc_provider::Name::parse(claims.name().as_str())?;
        let profile = Profile::new(
            username,
            email,
            claims.email_proof().confirmed(),
            name,
            groups,
        )?;
        Ok(SubjectState::new(
            Generation::new(epoch.get()),
            active(self.standing()),
            profile,
        ))
    }
}

const fn active(standing: Standing) -> bool {
    matches!(standing, Standing::Active)
}

#[cfg(test)]
mod tests {
    use ident_oidc_provider::{Generation, Profile, SubjectState};
    use ident_testkit::seeded;

    use crate::account::{EmailProof, SubjectView};
    use crate::names::{Email, FullName, Group, Groups, Standing, Username};
    use crate::passkey::tests::World;
    use crate::rig::{T0, ada, at, ok};
    use crate::store::{self, Identity, Row};
    use crate::{ErrorKind, MAX_GROUPS};

    type Check = Result<(), String>;

    fn state_of(
        generation: u64,
        active: bool,
        verified: bool,
        texts: [&str; 3],
        groups: &[String],
    ) -> Result<SubjectState, String> {
        let [username, email, name] = texts;
        let groups = groups
            .iter()
            .map(|group| ok(ident_oidc_provider::Group::parse(group)))
            .collect::<Result<Vec<_>, _>>()?;
        let profile = ok(Profile::new(
            ok(ident_oidc_provider::Username::parse(username))?,
            ok(ident_oidc_provider::Email::parse(email))?,
            verified,
            ok(ident_oidc_provider::Name::parse(name))?,
            groups,
        ))?;
        Ok(SubjectState::new(
            Generation::new(generation),
            active,
            profile,
        ))
    }

    fn ada_state(generation: u64, active: bool, verified: bool) -> Result<SubjectState, String> {
        state_of(
            generation,
            active,
            verified,
            ["ada", "ada@example.org", "Ada"],
            &[],
        )
    }

    fn view(w: &mut World, planted: Identity, now: u64) -> Result<SubjectView, String> {
        w.set(
            store::Key::Identity(w.account.clone()),
            Row::Identity(planted),
        )?;
        let step = w.core.subject(&w.account, None, at(now));
        w.run(step, &mut seeded(70))?
            .0
            .ok_or_else(|| "no view".to_owned())
    }

    fn at_bounds() -> Result<(Identity, [String; 3], Vec<String>), String> {
        let groups = (0..MAX_GROUPS)
            .rev()
            .map(|i| format!("g{i:02}{}", "x".repeat(29)))
            .collect::<Vec<_>>();
        let email = format!(
            "{}@{}.{}.{}",
            "l".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(61)
        );
        let username = "u".repeat(32);
        let name = "\u{e9}".repeat(64);
        let planted = Identity {
            username: ok(Username::parse(&username))?,
            email: ok(Email::parse(&email))?,
            name: ok(FullName::parse(&name))?,
            groups: ok(Groups::new(
                groups
                    .iter()
                    .map(|group| ok(Group::parse(group)))
                    .collect::<Result<Vec<_>, _>>()?,
            ))?,
            epoch: u64::MAX,
            email_proof: EmailProof::Verified,
            ..ada(Standing::Active, 3)?
        };
        Ok((planted, [username, email, name], groups))
    }

    fn kind(text: &str) -> Option<ErrorKind> {
        Email::parse(text).err().map(|error| error.kind())
    }

    #[test]
    fn every_subject_view_is_a_state() -> Check {
        let mut w = World::new()?;
        let (planted, [username, email, name], mut groups) = at_bounds()?;
        assert_eq!(email.len(), 254);
        groups.sort();
        let bounded = view(&mut w, planted, T0 + 1)?.state();
        let want = state_of(u64::MAX, true, true, [&username, &email, &name], &groups)?;
        assert_eq!(bounded, Ok(want));
        assert_ne!(bounded, Ok(ada_state(3, true, false)?));

        let unverified = Identity {
            email_proof: EmailProof::Unverified,
            ..ada(Standing::Active, 3)?
        };
        assert_eq!(
            view(&mut w, unverified, T0 + 1)?.state(),
            Ok(ada_state(3, true, false)?)
        );
        let pending = Identity {
            epoch: 0,
            ..ada(Standing::Pending, 3)?
        };
        assert_eq!(
            view(&mut w, pending, T0 + 1)?.state(),
            Ok(ada_state(0, false, true)?)
        );
        assert_eq!(
            view(&mut w, ada(Standing::Disabled, 3)?, T0 + 1)?.state(),
            Ok(ada_state(3, false, true)?)
        );

        assert_eq!(
            kind(&format!("{}@example.org", "l".repeat(65))),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(
            kind(&format!("ada@{}.org", "a".repeat(64))),
            Some(ErrorKind::Malformed)
        );
        let wide = format!(
            "{}@{}.{}.{}",
            "l".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(62)
        );
        assert_eq!(wide.len(), 255);
        assert_eq!(kind(&wide), Some(ErrorKind::TooLarge));
        Ok(())
    }
}
