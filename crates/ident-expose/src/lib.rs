//! The one read of secret bytes, nameable only by a crate that depends on this one.
#![no_std]

pub trait Expose {
    type Bytes: ?Sized;

    fn expose(&self) -> &Self::Bytes;
}
