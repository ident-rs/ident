use std::sync::Arc;

use ident_base::{Digest, Secret};
use ident_webauthn_rp::{Origin, RpId};

use crate::bounds::SessionBounds;
use crate::error::{Error, ErrorKind};

const MAX_SERVICE_SCALARS: usize = 32;

#[derive(Debug)]
pub struct Core(Config);

#[derive(Debug)]
pub struct Config {
    rp: RpId,
    origin: Origin,
    service: ServiceName,
    secrets: Arc<Secrets>,
    setup: Option<Digest>,
    sessions: SessionBounds,
}

/// The sealing keys, and the versions of the peppers, which only the hasher holds.
#[derive(Debug)]
pub struct Secrets {
    seal: (KeyVersion, Secret<32>),
    retiring: Option<(KeyVersion, Secret<32>)>,
    pepper: PepperVersion,
    older: Vec<PepperVersion>,
}

/// The version of the key-encryption key that a sealing key derives from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyVersion(u32);

/// The version of a pepper, a secret of its own that never derives from the key-encryption key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PepperVersion(u32);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceName(String);

impl Core {
    pub fn new(config: Config) -> Self {
        Self(config)
    }

    pub(crate) const fn config(&self) -> &Config {
        &self.0
    }
}

impl Config {
    /// `setup` is the digest of the setup token.
    pub fn new(
        rp: RpId,
        origin: Origin,
        service: ServiceName,
        secrets: Secrets,
        setup: Option<Digest>,
    ) -> Self {
        Self {
            rp,
            origin,
            service,
            secrets: Arc::new(secrets),
            setup,
            sessions: SessionBounds::STANDARD,
        }
    }

    /// NIST SP 800-63B-4 section 2.2.3 advises 24 hours at most between
    /// logins with two factors; the default is 30 days.
    #[must_use]
    pub const fn session_bounds(mut self, bounds: SessionBounds) -> Self {
        self.sessions = bounds;
        self
    }
}

impl Config {
    pub(crate) const fn rp(&self) -> &RpId {
        &self.rp
    }

    pub(crate) const fn origin(&self) -> &Origin {
        &self.origin
    }

    pub(crate) const fn service(&self) -> &ServiceName {
        &self.service
    }

    pub(crate) const fn secrets(&self) -> &Arc<Secrets> {
        &self.secrets
    }

    pub(crate) const fn setup(&self) -> Option<&Digest> {
        self.setup.as_ref()
    }

    pub(crate) const fn sessions(&self) -> SessionBounds {
        self.sessions
    }
}

impl Secrets {
    pub fn new(seal_version: KeyVersion, seal: Secret<32>, pepper: PepperVersion) -> Self {
        Self {
            seal: (seal_version, seal),
            retiring: None,
            pepper,
            older: Vec::new(),
        }
    }

    /// Adds the one older sealing key, which only opens.
    pub fn retiring_seal(mut self, version: KeyVersion, seal: Secret<32>) -> Result<Self, Error> {
        if version == self.seal.0 || self.retiring.is_some() {
            return Err(Error::new(ErrorKind::Malformed));
        }
        self.retiring = Some((version, seal));
        Ok(self)
    }

    /// Adds the version of an older pepper that a stored hash names.
    pub fn older_pepper(mut self, version: PepperVersion) -> Result<Self, Error> {
        if self.holds_pepper(version) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        self.older.push(version);
        Ok(self)
    }

    pub(crate) const fn sealing(&self) -> (KeyVersion, &Secret<32>) {
        (self.seal.0, &self.seal.1)
    }

    pub(crate) fn sealed_under(&self, version: KeyVersion) -> Option<&Secret<32>> {
        [Some(&self.seal), self.retiring.as_ref()]
            .into_iter()
            .flatten()
            .find_map(|(held, key)| (*held == version).then_some(key))
    }

    pub(crate) fn holds_pepper(&self, version: PepperVersion) -> bool {
        self.pepper == version || self.older.contains(&version)
    }

    pub(crate) const fn hashing(&self) -> PepperVersion {
        self.pepper
    }
}

impl KeyVersion {
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl PepperVersion {
    pub const fn new(n: u32) -> Self {
        Self(n)
    }

    pub const fn get(self) -> u32 {
        self.0
    }
}

impl ServiceName {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_SERVICE_SCALARS * 4 || text.chars().count() > MAX_SERVICE_SCALARS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if text.is_empty() || text.chars().any(|c| c == ':' || c.is_control()) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use ident_base::{Digest, Secret};
    use ident_webauthn_rp::{Origin, RpId};

    use super::{Config, Core, KeyVersion, PepperVersion, Secrets, ServiceName};
    use crate::error::{Error, ErrorKind};

    use crate::rig::ok;

    type Check = Result<(), String>;

    fn secret(n: u8) -> Secret<32> {
        Secret::new([n; 32])
    }

    fn secrets() -> Secrets {
        Secrets::new(KeyVersion::new(1), secret(1), PepperVersion::new(1))
    }

    fn malformed<T>(result: Result<T, Error>) -> Option<ErrorKind> {
        result.err().map(|e| e.kind())
    }

    #[test]
    fn one_retiring_seal_is_held_and_never_the_current_version() -> Check {
        assert_eq!(
            malformed(secrets().retiring_seal(KeyVersion::new(1), secret(9))),
            Some(ErrorKind::Malformed)
        );
        let held = ok(secrets().retiring_seal(KeyVersion::new(2), secret(3)))?;
        let (version, key) = held.retiring.as_ref().ok_or("no retiring key")?;
        assert_eq!(
            (*version, key.ct_eq(&secret(3))),
            (KeyVersion::new(2), true)
        );
        assert_eq!(held.seal.0, KeyVersion::new(1));
        assert!(held.seal.1.ct_eq(&secret(1)));
        assert_eq!(
            malformed(held.retiring_seal(KeyVersion::new(3), secret(4))),
            Some(ErrorKind::Malformed)
        );
        Ok(())
    }

    #[test]
    fn older_peppers_are_named_by_version_and_never_twice() -> Check {
        assert_eq!(
            malformed(secrets().older_pepper(PepperVersion::new(1))),
            Some(ErrorKind::Malformed)
        );
        let held = ok(secrets().older_pepper(PepperVersion::new(0)))?;
        let held = ok(held.older_pepper(PepperVersion::new(7)))?;
        assert_eq!(held.pepper, PepperVersion::new(1));
        assert_eq!(held.older, [0, 7].map(PepperVersion::new));
        assert_eq!(
            malformed(held.older_pepper(PepperVersion::new(7))),
            Some(ErrorKind::Malformed)
        );
        Ok(())
    }

    #[test]
    fn a_version_is_its_number() {
        assert_eq!(KeyVersion::new(7).get(), 7);
        assert_eq!(PepperVersion::new(9).get(), 9);
        assert!(KeyVersion::new(1) < KeyVersion::new(2));
        assert!(PepperVersion::new(3) > PepperVersion::new(2));
    }

    #[test]
    fn a_service_name_is_one_to_32_characters_without_a_colon_or_a_control() -> Check {
        for good in [
            "O",
            "Ident",
            &"x".repeat(32),
            &"é".repeat(32),
            &"\u{1F600}".repeat(32),
        ] {
            assert_eq!(ok(ServiceName::parse(good))?.as_str(), good);
        }
        let cases = [
            ("", ErrorKind::Malformed),
            ("a:b", ErrorKind::Malformed),
            ("a\tb", ErrorKind::Malformed),
            ("a\u{7f}b", ErrorKind::Malformed),
            (&"x".repeat(33), ErrorKind::TooLarge),
            (&"é".repeat(33), ErrorKind::TooLarge),
            (&"\u{1F600}".repeat(33), ErrorKind::TooLarge),
            (&format!("{}:", "x".repeat(33)), ErrorKind::TooLarge),
        ];
        for (text, kind) in cases {
            assert_eq!(malformed(ServiceName::parse(text)), Some(kind), "{text:?}");
        }
        Ok(())
    }

    #[test]
    fn a_core_holds_its_config_and_prints_no_secret() -> Check {
        let setup = Digest::from_bytes([0xab; 32]);
        let config = Config::new(
            ok(RpId::parse("example.org"))?,
            ok(Origin::parse("https://example.org"))?,
            ok(ServiceName::parse("Ident"))?,
            secrets(),
            Some(setup),
        );
        assert!(config.setup.is_some());
        assert_eq!(config.service.as_str(), "Ident");
        let core = Core::new(config);
        let text = format!("{core:?}");
        assert!(text.contains("Secret<32>(redacted)"), "{text}");
        assert!(text.contains("Ident"), "{text}");
        assert!(!text.contains("171"), "{text}");
        Ok(())
    }
}
