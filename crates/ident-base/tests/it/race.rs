use ident_base::{Effect, Scope, Slot, Store, StoreKey, UnixTime};
use ident_testkit::{Decide, MemStore, Seeded, race};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct K(u8);

impl StoreKey for K {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

type S = MemStore<K, u8>;
type Op = Box<dyn Fn(&mut S, &mut Seeded) -> Option<Effect<K, u8>>>;

const NOW: UnixTime = UnixTime::new(100);

fn read(s: &mut S, k: K) -> Option<Option<ident_base::Row<u8>>> {
    match s.load(&[k], NOW).ok()?.get(&k)? {
        Slot::Row(r) => Some(Some(r.clone())),
        _ => Some(None),
    }
}

fn claim(k: u8) -> Op {
    Box::new(move |s, e| {
        read(s, K(k))?
            .is_none()
            .then(|| Effect::created(e, K(k), 1, None))
    })
}

fn bump(k: u8) -> Op {
    Box::new(move |s, e| {
        Some(match read(s, K(k))? {
            Some(row) => Effect::updated(e, K(k), &row, row.record() + 1, None),
            None => Effect::created(e, K(k), 1, None),
        })
    })
}

fn take(k: u8) -> Op {
    Box::new(move |s, e| read(s, K(k))?.map(|_| Effect::consumed(e, K(k))))
}

fn peek(k: u8, out: u8) -> Op {
    Box::new(move |s, e| {
        let row = read(s, K(k))??;
        read(s, K(out))?.is_none().then_some(())?;
        Effect::builder(e)
            .expect(K(k), &row)
            .create(K(out), *row.record(), None)
            .build()
            .ok()
    })
}

fn start() -> S {
    let mut s = S::new();
    let b = Effect::builder(&mut ident_testkit::seeded(99))
        .create(K(1), 5, None)
        .create(K(4), 1, None);
    let built = b.build().ok();
    let receipt = built.as_ref().and_then(|e| match s.apply(e, NOW) {
        Ok(Ok(receipt)) => Some(receipt.effect_id()),
        _ => None,
    });
    assert_eq!(receipt, built.map(|e| e.id()));
    s
}

fn ops() -> Vec<Op> {
    vec![
        claim(1),
        claim(2),
        bump(1),
        bump(1),
        bump(4),
        take(1),
        take(4),
        peek(1, 2),
        peek(1, 3),
        peek(4, 2),
    ]
}

#[test]
fn pairs() {
    let all = ops();
    let mut conflicts = 0;
    for a in &all {
        for b in &all {
            let pair: [Decide<'_, K, u8>; 2] = [a.as_ref(), b.as_ref()];
            conflicts += race(&start(), &pair, NOW);
        }
    }
    assert_eq!(
        conflicts, 56,
        "pairs: the seeded run raced another number of conflicts"
    );
}

#[test]
fn triples() {
    let all = ops();
    let mut conflicts = 0;
    for (i, a) in all.iter().enumerate() {
        for b in all.iter().skip(i) {
            for c in all.iter().skip(i + 1) {
                let triple: [Decide<'_, K, u8>; 3] = [a.as_ref(), b.as_ref(), c.as_ref()];
                conflicts += race(&start(), &triple, NOW);
            }
        }
    }
    assert_eq!(
        conflicts, 1410,
        "triples: the seeded run raced another number of conflicts"
    );
}

#[test]
fn same_twice() {
    for op in ops() {
        assert_eq!(race(&start(), &[op.as_ref()], NOW), 0);
    }
}
