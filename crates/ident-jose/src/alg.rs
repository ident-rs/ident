use crate::{Error, ErrorKind, key};

#[expect(
    private_interfaces,
    reason = "sealed: these traits are unnameable outside the crate"
)]
pub(crate) mod sealed {
    use super::{Error, key};

    pub trait Alg {
        fn verify(key: &key::Public, input: &[u8], signature: &[u8]) -> Result<(), Error>;
    }

    pub trait Local: crate::Alg {
        fn sign(key: &key::Private, input: &[u8]) -> Result<Self::Signature, Error>;
    }

    #[cfg(feature = "rsa-sign")]
    pub trait Blinded: crate::Alg {
        fn sign(
            key: &key::Private,
            input: &[u8],
            e: &mut dyn ident_base::Entropy,
        ) -> Result<Self::Signature, Error>;
    }

    /// FIPS 204 Algorithm 2.
    #[cfg(feature = "ml-dsa")]
    pub trait Hedged: crate::Alg {
        fn sign(
            key: &key::Private,
            input: &[u8],
            e: &mut dyn ident_base::Entropy,
        ) -> Result<Self::Signature, Error>;
    }
}

pub trait Alg: sealed::Alg {
    const ALG: SigningAlg;
    /// Its JWS signature encoding.
    type Signature: AsRef<[u8]> + for<'a> TryFrom<&'a [u8]>;
}

pub trait PublicAlg: Alg {}

pub trait SignAlg: Alg {}

pub trait LocalAlg: SignAlg + sealed::Local {}

#[cfg(feature = "rsa-sign")]
pub trait BlindedAlg: SignAlg + sealed::Blinded {}

#[cfg(feature = "ml-dsa")]
pub trait HedgedAlg: SignAlg + sealed::Hedged {}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SigningAlg {
    Hs256,
    Hs384,
    Hs512,
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    Es512,
    EdDsa,
    MlDsa65,
}

impl SigningAlg {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hs256 => "HS256",
            Self::Hs384 => "HS384",
            Self::Hs512 => "HS512",
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Ps256 => "PS256",
            Self::Ps384 => "PS384",
            Self::Ps512 => "PS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
            Self::EdDsa => "EdDSA",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }
}

pub(crate) const SIGNING: [SigningAlg; 14] = [
    SigningAlg::Hs256,
    SigningAlg::Hs384,
    SigningAlg::Hs512,
    SigningAlg::Rs256,
    SigningAlg::Rs384,
    SigningAlg::Rs512,
    SigningAlg::Ps256,
    SigningAlg::Ps384,
    SigningAlg::Ps512,
    SigningAlg::Es256,
    SigningAlg::Es384,
    SigningAlg::Es512,
    SigningAlg::EdDsa,
    SigningAlg::MlDsa65,
];

// RFC 7518 4.1 and 5.1
const ENCRYPTION: [&str; 19] = [
    "A128KW",
    "A192KW",
    "A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
    "dir",
    "ECDH-ES",
    "ECDH-ES+A128KW",
    "ECDH-ES+A192KW",
    "ECDH-ES+A256KW",
    "RSA-OAEP",
    "RSA-OAEP-256",
    "A128GCM",
    "A192GCM",
    "A256GCM",
    "A128CBC-HS256",
    "A192CBC-HS384",
    "A256CBC-HS512",
];

pub(crate) fn registry_names() -> impl Iterator<Item = &'static str> {
    SIGNING.into_iter().map(SigningAlg::name).chain(ENCRYPTION)
}

pub(crate) fn registry_name(name: &str) -> Option<&'static str> {
    registry_names().find(|known| *known == name)
}

impl SigningAlg {
    pub fn parse(name: &str) -> Result<Self, Error> {
        SIGNING
            .into_iter()
            .find(|alg| alg.name() == name)
            .ok_or_else(|| ErrorKind::UnsupportedAlg.into())
    }
}

impl serde::Serialize for SigningAlg {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name())
    }
}

impl<'de> serde::Deserialize<'de> for SigningAlg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <alloc::string::String>::deserialize(deserializer)?;
        Self::parse(&name).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned as _;

    use serde::Deserialize as _;
    use serde::de::value::StringDeserializer;

    use crate::{ErrorKind, SigningAlg};

    const UNSUPPORTED: &str = "algorithm, curve or compression is not supported; choose an implemented one or enable its feature";

    #[test]
    fn only_registry_names_parse() {
        let registry = [
            ("HS256", SigningAlg::Hs256),
            ("HS384", SigningAlg::Hs384),
            ("HS512", SigningAlg::Hs512),
            ("RS256", SigningAlg::Rs256),
            ("RS384", SigningAlg::Rs384),
            ("RS512", SigningAlg::Rs512),
            ("PS256", SigningAlg::Ps256),
            ("PS384", SigningAlg::Ps384),
            ("PS512", SigningAlg::Ps512),
            ("ES256", SigningAlg::Es256),
            ("ES384", SigningAlg::Es384),
            ("ES512", SigningAlg::Es512),
            ("EdDSA", SigningAlg::EdDsa),
            ("ML-DSA-65", SigningAlg::MlDsa65),
        ];
        for (name, alg) in registry {
            assert_eq!(SigningAlg::parse(name).ok(), Some(alg));
            assert_eq!(alg.name(), name);
            let json = serde_json::to_string(&alg).ok();
            assert_eq!(json, Some(alloc::format!("\"{name}\"")));
            let back = json.and_then(|json| serde_json::from_str::<SigningAlg>(&json).ok());
            assert_eq!(back, Some(alg));
            for changed in [name.to_ascii_lowercase(), name.to_ascii_uppercase()] {
                if changed != name {
                    assert_eq!(
                        SigningAlg::parse(&changed).err().map(|e| e.kind()),
                        Some(ErrorKind::UnsupportedAlg),
                        "{changed}"
                    );
                }
            }
        }
        for name in [
            "none",
            "RSA1_5",
            "PBES2-HS256+A128KW",
            "ES256K",
            "Ed25519",
            "DEF",
            "",
            "RSA-OAEP",
            "ML-DSA-44",
            "ML-DSA-87",
            "ml-dsa-65",
            "HashML-DSA-65",
        ] {
            assert_eq!(
                SigningAlg::parse(name).err().map(|e| e.kind()),
                Some(ErrorKind::UnsupportedAlg),
                "{name}"
            );
            assert_eq!(
                serde_json::from_str::<SigningAlg>(&alloc::format!("\"{name}\""))
                    .err()
                    .map(|e| alloc::format!("{e}")),
                Some(UNSUPPORTED.into()),
                "{name}"
            );
        }
    }

    #[test]
    fn registry_names_read_escaped_and_from_owned_values() {
        assert_eq!(
            serde_json::from_str::<SigningAlg>(r#""ES256""#).ok(),
            Some(SigningAlg::Es256)
        );
        assert_eq!(
            SigningAlg::deserialize(StringDeserializer::<serde_json::Error>::new(
                "HS256".to_owned()
            ))
            .ok(),
            Some(SigningAlg::Hs256)
        );
        assert_eq!(
            serde_json::from_str::<SigningAlg>(r#""none""#)
                .err()
                .map(|e| alloc::format!("{e}")),
            Some(UNSUPPORTED.into())
        );
    }
}
