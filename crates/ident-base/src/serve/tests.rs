use alloc::vec::Vec;

use super::{ServeError, serve_apply, serve_list, serve_load, serve_purge};
use crate::testing::{Fill, OneByte as K};
use crate::{
    After, Conflict, Effect, EffectId, Error, ErrorKind, Failure, List, Listed, Load, Outcome,
    Page, Purge, Receipt, Row, Rows, Slot, Store, UnixTime, Version, page_answer,
};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Answer {
    Honest,
    Fails,
    BigRecord,
    Conflicts,
    TwiceNamed,
    ManyRows,
    ManyFailures,
}

struct Spy {
    calls: usize,
    purges: usize,
    now: Option<UnixTime>,
    keys: Vec<K>,
    id: Option<EffectId>,
    answer: Answer,
}

impl Spy {
    fn new(answer: Answer) -> Self {
        Self {
            calls: 0,
            purges: 0,
            now: None,
            keys: Vec::new(),
            id: None,
            answer,
        }
    }
}

impl Store<K, Vec<u8>> for Spy {
    type Error = u8;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, Vec<u8>>, u8> {
        self.calls += 1;
        self.now = Some(now);
        self.keys = keys.to_vec();
        if self.answer == Answer::Fails {
            return Err(9);
        }
        let mut rows = Rows::new();
        if self.answer == Answer::ManyRows {
            for n in 0..=128 {
                rows.insert(K(n), None);
            }
        }
        for key in keys {
            let record = if self.answer == Answer::BigRecord && key.0 == 2 {
                alloc::vec![0; 32_769]
            } else {
                alloc::vec![key.0]
            };
            rows.insert(
                key.clone(),
                Some(Row::new(record, Version::new(u64::from(key.0)))),
            );
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, Vec<u8>>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, u8> {
        self.calls += 1;
        self.now = Some(now);
        self.id = Some(effect.id());
        self.keys = effect.guards().map(|g| (*g.key()).clone()).collect();
        match self.answer {
            Answer::Fails => Err(8),
            Answer::Conflicts => Ok(Err(Conflict::new(K(1), Failure::Changed))),
            Answer::TwiceNamed => {
                let mut c = Conflict::new(K(1), Failure::Changed);
                c.push(K(1), Failure::Missing);
                Ok(Err(c))
            }
            Answer::ManyFailures => {
                let mut c = Conflict::new(K(0), Failure::Missing);
                for n in 1..=512_u16 {
                    c.push(K(n.to_be_bytes()[1]), Failure::Missing);
                }
                Ok(Err(c))
            }
            Answer::Honest | Answer::BigRecord | Answer::ManyRows => Ok(Ok(effect.host_applied())),
        }
    }
}

impl Purge<K, Vec<u8>> for Spy {
    fn purge(&mut self) -> Result<(), u8> {
        self.purges += 1;
        if self.answer == Answer::Fails {
            Err(7)
        } else {
            Ok(())
        }
    }
}

impl List<K> for Spy {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, u8> {
        self.calls += 1;
        self.now = Some(now);
        self.keys = after.into_iter().cloned().collect();
        if self.answer == Answer::Fails {
            return Err(6);
        }
        let mut page = Page::new();
        for n in [5, 6] {
            let big = self.answer == Answer::BigRecord && n == 6;
            let record = alloc::vec![n; if big { 32_769 } else { 1 }];
            page.push(Listed::new(K(n), Row::new(record, Version::new(1)), None));
        }
        Ok(page)
    }
}

const NOW: UnixTime = UnixTime::new(77);

type Reply = Result<Vec<u8>, ServeError<u8>>;

fn frame_error(kind: ErrorKind) -> Reply {
    Err(ServeError::Frame(Error::from(kind)))
}

fn reply_error(kind: ErrorKind) -> Reply {
    Err(ServeError::Reply(Error::from(kind)))
}

type Serve = fn(&mut Spy, &[u8]) -> Reply;
const LOAD: Serve = |spy, frame| serve_load::<K, _>(spy, frame);
const APPLY: Serve = |spy, frame| serve_apply::<K, _>(spy, frame);

fn called_once(serve: Serve, frame: &[u8], cases: &[(Answer, Reply)]) {
    for (answer, want) in cases {
        let mut spy = Spy::new(*answer);
        assert_eq!(serve(&mut spy, frame), *want, "the store {answer:?}");
        assert_eq!(spy.calls, 1, "the store {answer:?}");
    }
}

fn effect() -> Result<Effect<K, Vec<u8>>, Error> {
    Effect::builder(&mut Fill(4))
        .create(K(2), alloc::vec![9], None)
        .consume(K(1))
        .build()
}

#[test]
fn store_called_once_or_never() -> Result<(), Error> {
    let load = Load::new(&[K(2), K(1)], NOW)?.to_frame()?;
    let mut spy = Spy::new(Answer::Honest);
    let reply = serve_load::<K, _>(&mut spy, &load);
    assert_eq!(
        (spy.calls, spy.now, spy.keys.clone()),
        (1, Some(NOW), alloc::vec![K(1), K(2)])
    );
    let rows = Rows::<K, Vec<u8>>::from_frame(&reply.map_err(|_| Error::from(ErrorKind::Empty))?)?;
    assert_eq!(
        rows.get(&K(1)),
        Some(Slot::Row(&Row::new(alloc::vec![1], Version::new(1))))
    );
    assert_eq!(
        rows.get(&K(2)),
        Some(Slot::Row(&Row::new(alloc::vec![2], Version::new(2))))
    );

    let effect = effect()?;
    let apply = effect.to_frame(NOW)?;
    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_apply::<K, _>(&mut spy, &apply),
        Ok([&[1u8, 4, 1][..], &effect.id().0].concat())
    );
    assert_eq!(
        (spy.calls, spy.now, spy.id),
        (1, Some(NOW), Some(effect.id()))
    );
    assert_eq!(spy.keys, [K(1), K(2)]);

    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_load::<K, _>(&mut spy, &[&load[..], &[0]].concat()),
        frame_error(ErrorKind::Malformed)
    );
    assert_eq!(spy.calls, 0);
    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_apply::<K, _>(&mut spy, &[&apply[..], &[0]].concat()),
        frame_error(ErrorKind::Malformed)
    );
    assert_eq!(spy.calls, 0);

    let conflict = Outcome::Conflict(Conflict::new(K(1), Failure::Changed)).to_frame()?;
    called_once(
        LOAD,
        &load,
        &[
            (Answer::Fails, Err(ServeError::Store(9))),
            (Answer::ManyRows, reply_error(ErrorKind::TooLarge)),
        ],
    );
    called_once(
        APPLY,
        &apply,
        &[
            (Answer::Conflicts, Ok(conflict)),
            (Answer::Fails, Err(ServeError::Store(8))),
            (Answer::TwiceNamed, reply_error(ErrorKind::Overlap)),
            (Answer::ManyFailures, reply_error(ErrorKind::TooLarge)),
        ],
    );

    let mut spy = Spy::new(Answer::BigRecord);
    let reply = serve_load::<K, _>(&mut spy, &load);
    assert_eq!(spy.calls, 1);
    let rows = Rows::<K, Vec<u8>>::from_frame(&reply.map_err(|_| Error::from(ErrorKind::Empty))?)?;
    assert_eq!(
        (rows.get(&K(1)), rows.get(&K(2))),
        (
            Some(Slot::Row(&Row::new(alloc::vec![1], Version::new(1)))),
            Some(Slot::Corrupt)
        )
    );
    Ok(())
}

#[test]
fn a_page_is_whole_or_an_error() -> Result<(), Error> {
    let after = After::new(Some(K(4)), NOW);
    let frame = after.to_frame()?;
    let list: Serve = |spy, frame| serve_list::<K, _>(spy, frame);

    let mut spy = Spy::new(Answer::Honest);
    let reply = list(&mut spy, &frame).map_err(|_| Error::from(ErrorKind::Empty))?;
    assert_eq!(
        (spy.calls, spy.now, spy.keys),
        (1, Some(NOW), alloc::vec![K(4)])
    );
    assert_eq!(page_answer(&after, &reply)?.rows().len(), 2);

    called_once(
        list,
        &frame,
        &[
            (Answer::BigRecord, reply_error(ErrorKind::TooLarge)),
            (Answer::Fails, Err(ServeError::Store(6))),
        ],
    );

    let mut spy = Spy::new(Answer::Honest);
    let longer = [&frame[..], &[0]].concat();
    assert_eq!(list(&mut spy, &longer), frame_error(ErrorKind::Malformed));
    assert_eq!(spy.calls, 0);
    Ok(())
}

#[test]
fn purge_frames() {
    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_purge::<K, _>(&mut spy, &[1, 5]),
        Ok(alloc::vec![1, 6])
    );
    assert_eq!(spy.purges, 1);
    assert_eq!(spy.calls, 0);
    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_purge::<K, _>(&mut spy, &[1, 5, 0]),
        frame_error(ErrorKind::Malformed)
    );
    assert_eq!(spy.purges, 0);
    let mut spy = Spy::new(Answer::Honest);
    assert_eq!(
        serve_purge::<K, _>(&mut spy, &alloc::vec![0; 8_919_069]),
        frame_error(ErrorKind::TooLarge)
    );
    assert_eq!(spy.purges, 0);
    let mut spy = Spy::new(Answer::Fails);
    assert_eq!(
        serve_purge::<K, _>(&mut spy, &[1, 5]),
        Err(ServeError::Store(7))
    );
    assert_eq!(spy.purges, 1);
}
