use ident_base::Entropy;

pub struct Same(pub u8);

impl Entropy for Same {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(self.0);
    }
}

pub struct Counting;

impl Entropy for Counting {
    fn fill(&mut self, out: &mut [u8]) {
        out.iter_mut()
            .zip((0..=u8::MAX).cycle())
            .for_each(|(byte, n)| *byte = n);
    }
}

pub struct Counted<E> {
    source: E,
    pub count: usize,
}

impl<E> Counted<E> {
    pub fn new(source: E) -> Self {
        Self { source, count: 0 }
    }
}

impl<E: Entropy> Entropy for Counted<E> {
    fn fill(&mut self, out: &mut [u8]) {
        self.count += 1;
        self.source.fill(out);
    }
}
