use core::fmt::Display;

use ident_factor::{OtpCode, OtpKey, Pepper, Permit, Phc, RecoveryCode, Totp};
use ident_testkit::assert_not_impl;

assert_not_impl!(OtpKey: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(OtpCode: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(Pepper: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(RecoveryCode: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(Totp: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(Phc: PartialEq, Display, serde::Serialize);
assert_not_impl!(Permit: Clone);
