use core::fmt::Display;

use ident_base::{Pending, Receipt, Secret, SecretBytes};
use ident_testkit::assert_not_impl;

assert_not_impl!(Secret<32>: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(SecretBytes: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(Receipt: Clone);
assert_not_impl!(Pending<u8, u8, u8>: Clone);
