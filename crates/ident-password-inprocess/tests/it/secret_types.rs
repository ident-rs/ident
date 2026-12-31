use core::fmt::Display;

use ident_password_inprocess::{NewPassword, Password};
use ident_testkit::assert_not_impl;

assert_not_impl!(Password: Clone, PartialEq, Display, serde::Serialize);
assert_not_impl!(NewPassword: Clone, PartialEq, Display, serde::Serialize);
