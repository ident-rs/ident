/// A source of cryptographically secure randomness.
pub trait Entropy {
    fn fill(&mut self, out: &mut [u8]);
}

impl<E: Entropy + ?Sized> Entropy for &mut E {
    fn fill(&mut self, out: &mut [u8]) {
        (**self).fill(out);
    }
}

#[cfg(feature = "rand_core")]
pub struct RandCore<R>(R);

#[cfg(feature = "rand_core")]
impl<R> core::fmt::Debug for RandCore<R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RandCore(redacted)")
    }
}

#[cfg(feature = "rand_core")]
impl<R: rand_core::CryptoRng> RandCore<R> {
    pub const fn new(rng: R) -> Self {
        Self(rng)
    }
}

#[cfg(feature = "rand_core")]
impl<R: rand_core::CryptoRng> Entropy for RandCore<R> {
    fn fill(&mut self, out: &mut [u8]) {
        self.0.fill_bytes(out);
    }
}

#[cfg(test)]
mod tests {
    use super::Entropy;

    struct Ones;

    impl Entropy for Ones {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(1);
        }
    }

    #[test]
    fn a_borrowed_source_fills() {
        let mut out = [0u8; 2];
        let mut source = Ones;
        let mut borrowed: &mut dyn Entropy = &mut source;
        Entropy::fill(&mut borrowed, &mut out);
        assert_eq!(out, [1, 1]);
    }

    #[cfg(feature = "rand_core")]
    #[test]
    fn rand_core_debug_prints_no_generator_state() {
        #[derive(Debug)]
        struct Loud;
        assert_eq!(
            alloc::format!("{:?}", super::RandCore(Loud)),
            "RandCore(redacted)"
        );
    }
}
