//! JWS, JWK and JWT with each algorithm bound to its key's type (RFC 8725).
#![no_std]

extern crate alloc;

mod alg;
mod claims;
mod crit;
mod error;
mod json;
mod jwt;
mod key;
#[cfg(any(feature = "ml-dsa", feature = "rsa-sign"))]
mod rng;
mod sign;
mod typ;
mod verify;
mod jwk {
    #[cfg(feature = "ml-dsa")]
    pub(crate) mod akp;
    pub(crate) mod any;
    pub(crate) mod decode;
    pub(crate) mod set;
    pub(crate) mod thumbprint;
}
mod jws {
    pub(crate) mod any;
    pub(crate) mod compact;
    pub(crate) mod header;
    pub(crate) mod json;
}
mod sig {
    pub(crate) mod ecdsa;
    pub(crate) mod eddsa;
    pub(crate) mod hmac;
    #[cfg(feature = "ml-dsa")]
    pub(crate) mod mldsa;
    pub(crate) mod rsa;
    #[cfg(feature = "rsa-sign")]
    pub(crate) mod rsa_sign;
}

#[cfg(feature = "rsa-sign")]
pub use alg::BlindedAlg;
#[cfg(feature = "ml-dsa")]
pub use alg::HedgedAlg;
pub use alg::{Alg, LocalAlg, PublicAlg, SignAlg, SigningAlg};
pub use claims::{Audience, Expiry, Issuer, Leeway, Policy, ReadBack, TokenKind};
pub use error::{Error, ErrorKind};
pub use jwk::any::{AnySigningKey, AnyVerifyKey};
pub use jwk::decode::{Jwk, Kid, Kty, SecretJwk};
pub use jwk::set::{JwkEntry, JwkSet};
pub use jws::any::{AnySigner, AnyUnsigned};
pub use jws::compact::{Jws, Payload};
pub use jwt::{Jwt, VerifiedJwt};
#[cfg(feature = "es512")]
pub use sig::ecdsa::Es512;
pub use sig::ecdsa::{Es256, Es384};
pub use sig::eddsa::EdDsa;
pub use sig::hmac::{Hs256, Hs384, Hs512};
#[cfg(feature = "ml-dsa")]
pub use sig::mldsa::{MLDSA65_PUBLIC_KEY_LEN, MLDSA65_SEED_LEN, MLDSA65_SIGNATURE_LEN, MlDsa65};
pub use sig::rsa::{Ps256, Ps384, Ps512, Rs256, Rs384, Rs512};
pub use sign::{Compact, Header, Signer, SigningKey, Unsigned};
pub use typ::Typ;
pub use verify::VerifyKey;

pub const MAX_COMPACT_LEN: usize = 16_384;
pub const MAX_JSON_LEN: usize = 65_536;
pub const MAX_JSON_DEPTH: usize = 32;
pub const MAX_JWKS_KEYS: usize = 32;
pub const MAX_ENTRIES: usize = 8;
pub const MAX_NAME_LEN: usize = 256;
/// Seconds of clock leeway.
pub const MAX_LEEWAY: u64 = 300;
pub const MIN_RSA_BITS: usize = 2048;
pub const MAX_RSA_BITS: usize = 8192;
pub const MAX_RSA_EXPONENT: u64 = (1 << 33) - 1;
