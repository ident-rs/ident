use core::fmt::Display;

use ident_jose::{
    AnySigningKey, AnyVerifyKey, Compact, Es256, Hs256, Policy, PublicAlg, SecretJwk, SigningKey,
    TokenKind, Typ, VerifyKey,
};
use ident_testkit::assert_not_impl;

assert_not_impl!(SecretJwk: Clone, Display, serde::Serialize);
assert_not_impl!(SigningKey<Es256>: Clone, Display, serde::Serialize);
assert_not_impl!(AnySigningKey: Clone, Display, serde::Serialize);
assert_not_impl!(VerifyKey<Hs256>: Clone, Display, serde::Serialize);
assert_not_impl!(AnyVerifyKey: Clone, Display, serde::Serialize);
assert_not_impl!(Compact: PartialEq, Display, serde::Serialize);
assert_not_impl!(Hs256: PublicAlg);
#[cfg(feature = "rsa-sign")]
assert_not_impl!(SigningKey<ident_jose::Rs256>: ident_jose::Signer<ident_jose::Rs256>);
#[cfg(feature = "ml-dsa")]
assert_not_impl!(SigningKey<ident_jose::MlDsa65>: ident_jose::Signer<ident_jose::MlDsa65>);

struct Kind;

impl TokenKind for Kind {
    const TYP: Typ = Typ::Generic;
    type Claims = ();
}

assert_not_impl!(Policy<Kind>: Default);
