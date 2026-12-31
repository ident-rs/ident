#[cfg(feature = "authenticator")]
mod authenticator;
mod conformance;
mod entropy;
pub mod form;
mod framed;
mod race;
pub mod vectors;

#[cfg(feature = "authenticator")]
pub use authenticator::{Asserted, Authenticator, Created, client_data};
pub use conformance::{list_conformance, store_conformance};
pub use entropy::{Counted, Counting, Same};
pub use framed::{Framed, receipt};
pub use ident_store_memory::{Fault, MemStore};
pub use race::{Decide, race};

use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::SeedableRng;

pub type Seeded = ident_base::RandCore<ChaCha20Rng>;

/// Draw all effects of one store from one source, or their ids repeat.
pub fn seeded(seed: u64) -> Seeded {
    ident_base::RandCore::new(ChaCha20Rng::seed_from_u64(seed))
}

/// Answers a draw of the first field's length with it, any other from the second.
pub struct Fixed(pub Vec<u8>, pub Seeded);

impl ident_base::Entropy for Fixed {
    fn fill(&mut self, out: &mut [u8]) {
        if out.len() == self.0.len() {
            out.copy_from_slice(&self.0);
        } else {
            self.1.fill(out);
        }
    }
}

#[expect(
    clippy::panic,
    clippy::disallowed_macros,
    reason = "a harness reports a failed claim by panicking"
)]
pub fn unhex(text: &str) -> Vec<u8> {
    let digit = |c: &u8| u8::try_from(char::from(*c).to_digit(16)?).ok();
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    let octets: Option<Vec<u8>> = pairs
        .iter()
        .map(|[high, low]| Some(digit(high)? << 4 | digit(low)?))
        .collect();
    match octets {
        Some(octets) if rest.is_empty() => octets,
        _ => panic!("not hexadecimal: {text:?}"),
    }
}

#[macro_export]
macro_rules! assert_not_impl {
    ($type:ty: $($trait:path),+) => {
        const _: fn() = || {
            trait Without<Case> {
                fn choose() {}
            }
            impl<T: ?Sized> Without<()> for T {}
            $({
                struct With;
                impl<T: ?Sized + $trait> Without<With> for T {}
            })+
            <$type as Without<_>>::choose();
        };
    };
}
