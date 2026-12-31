use ident_base::{Builder, Digest, UnixTime};

use crate::error::ErrorCode;
use crate::mint::Minted;
use crate::names::{Scopes, Subject};
use crate::profile::Profile;
use crate::record::{AccessRecord, Key, Record};
use crate::resource::{Admitted, Audience};

#[derive(Clone)]
pub(crate) enum GoodFor {
    Provider(AccessRecord),
    Resource(Audience),
}

#[derive(Clone)]
pub(crate) struct Issued {
    pub(crate) text: String,
    pub(crate) digest: Digest,
    pub(crate) good_for: GoodFor,
}

impl Issued {
    pub(crate) const fn scopes(&self) -> &Scopes {
        match &self.good_for {
            GoodFor::Provider(record) => &record.scopes,
            GoodFor::Resource(audience) => &audience.scopes,
        }
    }

    pub(crate) fn answering(&self, scopes: Scopes) -> Self {
        let good_for = match &self.good_for {
            GoodFor::Provider(record) => GoodFor::Provider(AccessRecord {
                scopes,
                ..record.clone()
            }),
            GoodFor::Resource(audience) => GoodFor::Resource(audience.clone()),
        };
        Self {
            text: self.text.clone(),
            digest: self.digest,
            good_for,
        }
    }

    pub(crate) fn settled(
        &self,
        builder: Builder<Key, Record>,
        now: Option<&Admitted<'_>>,
    ) -> Result<Builder<Key, Record>, ErrorCode> {
        match (&self.good_for, now) {
            (GoodFor::Provider(record), None) => {
                let row = Record::Access(record.clone());
                let expiry = row.expiry();
                Ok(builder.create(Key::Access(self.digest), row, expiry))
            }
            (GoodFor::Resource(signed), Some(now)) if *signed == now.audience => {
                Ok(builder.expect(now.row.0, now.row.1))
            }
            _ => Err(ErrorCode::ServerError),
        }
    }
}

pub(crate) fn issue(
    minted: Minted,
    (client, owner): (Digest, Digest),
    sub: &Subject,
    scopes: &Scopes,
    profile: &Profile,
    now: UnixTime,
    life: u64,
) -> Issued {
    Issued {
        text: minted.text,
        digest: minted.digest,
        good_for: GoodFor::Provider(AccessRecord {
            client,
            owner,
            sub: sub.clone(),
            scopes: scopes.clone(),
            profile: profile.clone(),
            expires: now.saturating_add(life),
        }),
    }
}

#[cfg(test)]
mod tests {
    use ident_base::{Digest, Effect, Secret, UnixTime};
    use ident_testkit::Counting;

    use super::{GoodFor, issue};
    use crate::mint::mint;
    use crate::names::{Scopes, Subject};
    use crate::profile::{Email, Group, Name, Profile, Username};
    use crate::record::{Key, Record};

    type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

    #[test]
    fn an_access_token_is_stored_by_its_digest_with_who_it_is_for_and_when_it_lapses() -> Result {
        let profile = Profile::new(
            Username::parse("al")?,
            Email::parse("al@example.org")?,
            false,
            Name::parse("Al Ice")?,
            vec![Group::parse("ops")?, Group::parse("dev")?],
        )?;
        let issued = issue(
            mint(&mut Counting),
            (Digest::from_bytes([9; 32]), Digest::from_bytes([8; 32])),
            &Subject::parse("alice")?,
            &Scopes::parse("email openid")?,
            &profile,
            UnixTime::new(1_000),
            3_600,
        );
        assert_eq!(issued.text, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        let entropy: [u8; 32] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0));
        assert_eq!(issued.digest, Secret::<32>::new(entropy).digest());
        let GoodFor::Provider(record) = &issued.good_for else {
            return Err("not an opaque token".into());
        };
        assert_eq!(record.client, Digest::from_bytes([9; 32]));
        assert_eq!(record.sub.as_str(), "alice");
        assert_eq!(record.scopes, Scopes::parse("openid email")?);
        assert_eq!(record.profile, profile);
        assert_eq!(record.expires, UnixTime::new(4_600));
        let builder = Effect::builder(&mut Counting);
        let builder = issued.settled(builder, None).map_err(|e| e.name())?;
        let effect = builder.build().map_err(|e| format!("{e:?}"))?;
        assert_eq!(
            effect.puts().collect::<Vec<_>>(),
            [(
                &Key::Access(issued.digest),
                &Record::Access(record.clone()),
                Some(UnixTime::new(4_600))
            )]
        );
        Ok(())
    }
}
