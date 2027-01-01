use alloc::format;
use alloc::vec::Vec;

use super::{
    Codec, KIND_APPLY, KIND_LOAD, KIND_OUTCOME, KIND_PURGE, KIND_PURGED, KIND_ROWS, Load,
    MAX_FRAME_BYTES, MAX_KEY_BYTES, MAX_LOAD_KEYS, MAX_RECORD_BYTES, Outcome, PURGE_FRAME,
    PURGED_FRAME, WIRE_VERSION, header_only, outcome_answer, purged_answer, rows_answer, start,
};
use crate::testing::{Fill, OneByte, kind};
use crate::{
    Conflict, Effect, EffectId, Error, ErrorKind, Failure, Guard, MAX_EFFECT_SIZE, Row, Rows,
    Scope, Slot, StoreKey, UnixTime, Version,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct K(Vec<u8>);

impl StoreKey for K {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for K {
    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self(bytes.to_vec()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct LaxKey(u8);

impl StoreKey for LaxKey {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for LaxKey {
    fn encode(&self) -> Vec<u8> {
        alloc::vec![self.0]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b] | [b, 0] => Some(Self(*b)),
            _ => None,
        }
    }
}

#[derive(Debug, PartialEq)]
struct Refuse(Vec<u8>);

impl Codec for Refuse {
    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        (bytes.first() != Some(&0xFF)).then(|| Self(bytes.to_vec()))
    }
}

#[derive(Debug, PartialEq)]
struct Lax(Vec<u8>);

impl Codec for Lax {
    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        let mut record = bytes.to_vec();
        while record.last() == Some(&0) {
            record.pop();
        }
        Some(Self(record))
    }
}

const NOW: UnixTime = UnixTime::new(1_000);

fn k(n: u8) -> K {
    K(alloc::vec![n])
}

fn row(v: u64) -> Row<()> {
    Row::new((), Version::new(v))
}

fn be(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

fn fat_key(n: u16, len: usize) -> K {
    let mut key = alloc::vec![0; len];
    key.iter_mut()
        .zip(n.to_be_bytes())
        .for_each(|(b, v)| *b = v);
    K(key)
}

type Shape<'a> = (
    EffectId,
    Vec<Guard<&'a K>>,
    Vec<(&'a K, &'a Vec<u8>, Option<UnixTime>)>,
    Vec<&'a K>,
);

fn shape(e: &Effect<K, Vec<u8>>) -> Shape<'_> {
    (
        e.id(),
        e.guards().collect(),
        e.puts().collect(),
        e.deletes().collect(),
    )
}

fn six_ops() -> Result<Effect<K, Vec<u8>>, Error> {
    Effect::builder(&mut Fill(0))
        .create(k(1), alloc::vec![0xAA], None)
        .update(
            k(2),
            &row(7),
            alloc::vec![0xBB, 0xCC],
            Some(UnixTime::new(100)),
        )
        .consume(k(3))
        .delete(k(4), &row(9))
        .expect(k(5), &row(3))
        .expect_absent(k(6))
        .build()
}

fn six_ops_frame() -> Vec<u8> {
    [
        &[1u8, 2][..],
        &be(1_000),
        &[1; 16],
        &[0, 6],
        &[0, 1, 1, 1, 0, 0, 0, 0, 1, 0xAA],
        &[0, 1, 2, 2],
        &be(7),
        &[1],
        &be(100),
        &[0, 0, 0, 2, 0xBB, 0xCC],
        &[0, 1, 3, 3],
        &[0, 1, 4, 4],
        &be(9),
        &[0, 1, 5, 5],
        &be(3),
        &[0, 1, 6, 6],
    ]
    .concat()
}

fn rows_frame() -> Vec<u8> {
    [
        &[1u8, 3, 0, 3][..],
        &[0, 1, 1, 0],
        &[0, 1, 2, 1],
        &be(5),
        &[0, 0, 0, 3, 1, 2, 3],
        &[0, 1, 3, 2],
    ]
    .concat()
}

fn conflict_frame() -> Vec<u8> {
    alloc::vec![1, 4, 2, 0, 2, 0, 1, 1, 1, 0, 1, 2, 3]
}

fn apply_head(count: u16) -> Vec<u8> {
    [&[1u8, 2][..], &be(0), &[9; 16], &count.to_be_bytes()].concat()
}

fn decode_apply(frame: &[u8]) -> Result<(Effect<K, Vec<u8>>, UnixTime), Error> {
    Effect::<K, Vec<u8>>::from_frame(frame)
}

type Decoder = (&'static str, fn(&[u8]) -> Option<ErrorKind>);
const LOAD: Decoder = ("load", |frame| kind(Load::<K>::from_frame(frame)));
const APPLY: Decoder = ("apply", |frame| kind(decode_apply(frame)));
const ROWS: Decoder = ("rows", |frame| kind(Rows::<K, Vec<u8>>::from_frame(frame)));
const OUTCOME: Decoder = ("outcome", |frame| kind(Outcome::<K>::from_frame(frame)));
const PURGE: Decoder = ("purge", |frame| kind(header_only(frame, KIND_PURGE)));
const WITH_A_BODY: [Decoder; 4] = [LOAD, APPLY, ROWS, OUTCOME];
const EVERY: [Decoder; 5] = [LOAD, APPLY, ROWS, OUTCOME, PURGE];

fn answer(want: Option<ErrorKind>, cases: &[(&str, Decoder, &[u8])]) {
    for (case, (decoder, decode), frame) in cases {
        assert_eq!(decode(frame), want, "{decoder} decoder, {case}");
    }
}

fn all_refuse(decoders: &[Decoder], case: &str, frame: &[u8], want: ErrorKind) {
    for decoder in decoders {
        answer(Some(want), &[(case, *decoder, frame)]);
    }
}

#[test]
fn frames_round_trip() -> Result<(), Error> {
    assert_eq!(WIRE_VERSION, 1);
    assert_eq!(
        [
            KIND_LOAD,
            KIND_APPLY,
            KIND_ROWS,
            KIND_OUTCOME,
            KIND_PURGE,
            KIND_PURGED
        ],
        [1, 2, 3, 4, 5, 6]
    );

    let load = Load::new(
        &[k(9), K(alloc::vec![1, 2]), k(9)],
        UnixTime::new(0x0102_0304_0506_0708),
    )?;
    let golden = alloc::vec![1u8, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0, 2, 0, 2, 1, 2, 0, 1, 9];
    assert_eq!(load.to_frame()?, golden);
    assert_eq!(Load::<K>::from_frame(&golden)?, load);
    assert_eq!(load.keys(), [K(alloc::vec![1, 2]), k(9)]);
    assert_eq!(load.now(), UnixTime::new(0x0102_0304_0506_0708));

    let effect = six_ops()?;
    assert_eq!(effect.to_frame(NOW)?, six_ops_frame());
    let (decoded, now) = decode_apply(&six_ops_frame())?;
    assert_eq!((shape(&decoded), now), (shape(&effect), NOW));
    assert_eq!(decoded.to_frame(now)?, six_ops_frame());

    let mut rows = Rows::<K, Vec<u8>>::new();
    rows.insert(k(1), None)
        .insert(k(2), Some(Row::new(alloc::vec![1, 2, 3], Version::new(5))))
        .corrupt(k(3));
    assert_eq!(rows.to_frame()?, rows_frame());
    let back = Rows::<K, Vec<u8>>::from_frame(&rows_frame())?;
    assert_eq!(
        [
            back.get(&k(1)),
            back.get(&k(2)),
            back.get(&k(3)),
            back.get(&k(4))
        ],
        [
            Some(Slot::Absent),
            Some(Slot::Row(&Row::new(alloc::vec![1, 2, 3], Version::new(5)))),
            Some(Slot::Corrupt),
            None
        ]
    );
    assert_eq!(back.to_frame()?, rows_frame());
    assert_eq!(back.keys().collect::<Vec<_>>(), [&k(1), &k(2), &k(3)]);

    let id = effect.id();
    let applied = [&[1u8, 4, 1][..], &[1; 16]].concat();
    assert_eq!(Outcome::<K>::Applied(id).to_frame()?, applied);
    assert_eq!(Outcome::<K>::from_frame(&applied)?, Outcome::Applied(id));
    let mut conflict = Conflict::new(k(1), Failure::Missing);
    conflict.push(k(2), Failure::Present);
    let outcome = Outcome::Conflict(conflict);
    assert_eq!(outcome.to_frame()?, conflict_frame());
    assert_eq!(Outcome::<K>::from_frame(&conflict_frame())?, outcome);

    assert_eq!(start(KIND_PURGE), [1, 5]);
    assert_eq!(start(KIND_PURGED), [1, 6]);
    Ok(())
}

#[test]
fn effect_survives_its_frame() -> Result<(), Error> {
    let e = &mut Fill(0);
    let a = Effect::builder(e)
        .create(k(1), alloc::vec![1], Some(UnixTime::new(5)))
        .consume(k(2))
        .expect_absent(k(3))
        .build()?;
    let b = Effect::builder(e)
        .update(k(4), &row(2), alloc::vec![], None)
        .delete(k(5), &row(8))
        .build()?;
    let merged = Effect::builder(e).expect(k(6), &row(1)).build()?.merge(
        Effect::builder(e)
            .create(k(7), alloc::vec![7], None)
            .build()?,
    )?;
    let lifted = Effect::builder(e)
        .create(k(1), alloc::vec![2], None)
        .consume(k(2))
        .build()?
        .lift(
            |key| K([alloc::vec![9], key.0].concat()),
            |record: Vec<u8>| record,
        )?;
    let single = Effect::created(e, k(8), alloc::vec![8; 300], None);
    let now = UnixTime::new(u64::MAX);
    for effect in [a, b, merged, lifted, single] {
        let frame = effect.to_frame(now)?;
        let (decoded, at) = decode_apply(&frame)?;
        assert_eq!(at, now);
        assert_eq!(shape(&decoded), shape(&effect));
        assert_eq!(decoded.to_frame(at)?, frame);
    }
    let merged = Effect::<K, Vec<u8>>::builder(e)
        .consume(k(1))
        .build()?
        .merge(Effect::builder(e).consume(k(2)).build()?)?;
    let (decoded, _) = decode_apply(&merged.to_frame(NOW)?)?;
    assert_eq!(decoded.id(), merged.id());
    Ok(())
}

#[test]
fn only_builder_forms_decode() -> Result<(), Error> {
    let (decoded, _) = decode_apply(&six_ops_frame())?;
    assert_eq!(
        decoded.guards().collect::<Vec<_>>(),
        [
            Guard::Absent(&k(1)),
            Guard::Unchanged(&k(2), Version::new(7)),
            Guard::Consume(&k(3)),
            Guard::Unchanged(&k(4), Version::new(9)),
            Guard::Unchanged(&k(5), Version::new(3)),
            Guard::Absent(&k(6)),
        ]
    );
    assert_eq!(
        decoded.puts().collect::<Vec<_>>(),
        [
            (&k(1), &alloc::vec![0xAA], None),
            (&k(2), &alloc::vec![0xBB, 0xCC], Some(UnixTime::new(100)))
        ]
    );
    assert_eq!(decoded.deletes().collect::<Vec<_>>(), [&k(3), &k(4)]);

    let tail = |tag: u8, rest: &[u8]| [&apply_head(1)[..], &[0, 1, 1, tag], rest].concat();
    for tag in [0, 7, 255] {
        assert_eq!(
            kind(decode_apply(&tail(tag, &[0; 40]))),
            Some(ErrorKind::Malformed)
        );
    }
    assert_eq!(
        kind(decode_apply(&tail(1, &[2, 0, 0, 0, 0, 0]))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(decode_apply(&tail(1, &[0, 0, 0, 0]))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(decode_apply(&tail(3, &[0]))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(kind(decode_apply(&apply_head(0))), Some(ErrorKind::Empty));
    let mut longer = six_ops_frame();
    longer.push(0);
    assert_eq!(kind(decode_apply(&longer)), Some(ErrorKind::Malformed));
    let shorter = six_ops_frame();
    assert_eq!(
        kind(decode_apply(
            shorter.get(..shorter.len() - 1).unwrap_or_default()
        )),
        Some(ErrorKind::Malformed)
    );

    let keyed = |keys: &[u8]| {
        let ops: Vec<u8> = keys.iter().flat_map(|n| [0, 1, *n, 6]).collect();
        [
            &apply_head(u16::try_from(keys.len()).unwrap_or(0))[..],
            &ops,
        ]
        .concat()
    };
    answer(None, &[("keys ascending", APPLY, &keyed(&[1, 2]))]);
    answer(
        Some(ErrorKind::Overlap),
        &[("a key repeated", APPLY, &keyed(&[1, 1]))],
    );
    answer(
        Some(ErrorKind::Malformed),
        &[
            ("keys descending", APPLY, &keyed(&[2, 1])),
            ("a later key descending", APPLY, &keyed(&[1, 3, 2])),
        ],
    );

    let sized = |tag: u8, tail: &[u8], n: u16| {
        let ops: Vec<u8> = (0..n)
            .flat_map(|i| [&[0, 2][..], &i.to_be_bytes(), &[tag], tail].concat())
            .collect();
        [&apply_head(n)[..], &ops].concat()
    };
    assert_eq!(kind(decode_apply(&sized(6, &[], 512))), None);
    assert_eq!(kind(decode_apply(&sized(5, &be(1), 512))), None);
    assert_eq!(kind(decode_apply(&sized(3, &[], 256))), None);
    assert_eq!(
        kind(decode_apply(&sized(3, &[], 257))),
        Some(ErrorKind::TooLarge)
    );
    let no_expiry = [&be(1)[..], &[0, 0, 0, 0, 0]].concat();
    assert_eq!(kind(decode_apply(&sized(2, &no_expiry, 256))), None);
    assert_eq!(
        kind(decode_apply(&sized(2, &no_expiry, 257))),
        Some(ErrorKind::TooLarge)
    );
    let mixed = [
        sized(6, &[], 511),
        alloc::vec![0, 2, 200, 1, 1, 0, 0, 0, 0, 0],
    ]
    .concat();
    let mut mixed = mixed;
    mixed.splice(
        apply_head(0).len() - 2..apply_head(0).len(),
        512u16.to_be_bytes(),
    );
    assert_eq!(kind(decode_apply(&mixed)), Some(ErrorKind::TooLarge));

    let strict = |frame: &[u8]| Effect::<OneByte, Vec<u8>>::from_frame(frame).map(|(e, _)| e.id());
    assert_eq!(
        strict(&[&apply_head(1)[..], &[0, 1, 4, 6]].concat()),
        Ok(EffectId([9; 16]))
    );
    assert_eq!(
        kind(strict(&[&apply_head(1)[..], &[0, 2, 4, 4, 6]].concat())),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(strict(&[&apply_head(1)[..], &[0, 0, 6]].concat())),
        Some(ErrorKind::Malformed)
    );
    let lax_key = |frame: &[u8]| Effect::<LaxKey, Vec<u8>>::from_frame(frame).map(|(e, _)| e.id());
    assert_eq!(
        lax_key(&[&apply_head(1)[..], &[0, 1, 4, 6]].concat()),
        Ok(EffectId([9; 16]))
    );
    assert_eq!(
        kind(lax_key(&[&apply_head(1)[..], &[0, 2, 4, 0, 6]].concat())),
        Some(ErrorKind::Malformed)
    );
    let record = |frame: &[u8]| Effect::<K, Refuse>::from_frame(frame).map(|(e, _)| e.id());
    assert_eq!(
        record(&[&apply_head(1)[..], &[0, 1, 1, 1, 0, 0, 0, 0, 1, 0xFE]].concat()),
        Ok(EffectId([9; 16]))
    );
    assert_eq!(
        kind(record(
            &[&apply_head(1)[..], &[0, 1, 1, 1, 0, 0, 0, 0, 1, 0xFF]].concat()
        )),
        Some(ErrorKind::Malformed)
    );
    let lax = |frame: &[u8]| Effect::<K, Lax>::from_frame(frame).map(|(e, _)| e.id());
    assert_eq!(
        lax(&[&apply_head(1)[..], &[0, 1, 1, 1, 0, 0, 0, 0, 2, 5, 6]].concat()),
        Ok(EffectId([9; 16]))
    );
    assert_eq!(
        kind(lax(&[
            &apply_head(1)[..],
            &[0, 1, 1, 1, 0, 0, 0, 0, 2, 5, 0]
        ]
        .concat())),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn undecodable_record_is_corrupt() -> Result<(), Error> {
    let frame = [
        &[1u8, 3, 0, 3][..],
        &[0, 1, 1, 1],
        &be(4),
        &[0, 0, 0, 2, 0xFF, 1],
        &[0, 1, 2, 1],
        &be(6),
        &[0, 0, 0, 2, 0xFE, 1],
        &[0, 1, 3, 0],
    ]
    .concat();
    let strict = Rows::<K, Refuse>::from_frame(&frame)?;
    assert_eq!(strict.get(&k(1)), Some(Slot::Corrupt));
    assert_eq!(strict.unread(&k(1)), Some(&Row::new((), Version::new(4))));
    assert_eq!(
        strict.get(&k(2)),
        Some(Slot::Row(&Row::new(
            Refuse(alloc::vec![0xFE, 1]),
            Version::new(6)
        )))
    );
    assert_eq!(strict.get(&k(3)), Some(Slot::Absent));
    let total = Rows::<K, Vec<u8>>::from_frame(&frame)?;
    assert_eq!(
        total.get(&k(1)),
        Some(Slot::Row(&Row::new(alloc::vec![0xFF, 1], Version::new(4))))
    );
    let bad_tag = [&[1u8, 3, 0, 1][..], &[0, 1, 1, 3]].concat();
    assert_eq!(
        kind(Rows::<K, Vec<u8>>::from_frame(&bad_tag)),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn lax_record_is_corrupt() -> Result<(), Error> {
    let frame = [
        &[1u8, 3, 0, 2][..],
        &[0, 1, 1, 1],
        &be(4),
        &[0, 0, 0, 2, 7, 0],
        &[0, 1, 2, 1],
        &be(5),
        &[0, 0, 0, 2, 7, 1],
    ]
    .concat();
    let rows = Rows::<K, Lax>::from_frame(&frame)?;
    assert_eq!(rows.get(&k(1)), Some(Slot::Corrupt));
    assert_eq!(
        rows.get(&k(2)),
        Some(Slot::Row(&Row::new(
            Lax(alloc::vec![7, 1]),
            Version::new(5)
        )))
    );
    let reencoded = rows.to_frame()?;
    let want = [
        &[1u8, 3, 0, 2][..],
        &[0, 1, 1, 2],
        &[0, 1, 2, 1],
        &be(5),
        &[0, 0, 0, 2, 7, 1],
    ]
    .concat();
    assert_eq!(reencoded, want);
    assert_eq!(
        Rows::<K, Lax>::from_frame(&reencoded)?.to_frame()?,
        reencoded
    );
    Ok(())
}

#[test]
fn outcome_frames() -> Result<(), Error> {
    let decode = |frame: &[u8]| Outcome::<K>::from_frame(frame);
    assert_eq!(kind(decode(&[1, 4, 2, 0, 0])), Some(ErrorKind::Empty));
    assert_eq!(kind(decode(&[1, 4, 2, 2, 1])), Some(ErrorKind::TooLarge));
    assert_eq!(kind(decode(&[1, 4, 2, 2, 0])), Some(ErrorKind::Malformed));
    assert_eq!(kind(decode(&[1, 4, 0])), Some(ErrorKind::Malformed));
    assert_eq!(kind(decode(&[1, 4, 3])), Some(ErrorKind::Malformed));
    assert_eq!(kind(decode(&[1, 4])), Some(ErrorKind::Malformed));
    assert_eq!(kind(decode(&[1, 4, 1, 1, 1])), Some(ErrorKind::Malformed));
    let mut longer = conflict_frame();
    longer.push(0);
    assert_eq!(kind(decode(&longer)), Some(ErrorKind::Malformed));
    let mut applied = [&[1u8, 4, 1][..], &[5; 16]].concat();
    applied.push(0);
    assert_eq!(kind(decode(&applied)), Some(ErrorKind::Malformed));
    let one = |key: &[u8], failure: u8| [&[1u8, 4, 2, 0, 1][..], key, &[failure]].concat();
    for (byte, want) in [
        (1, Failure::Missing),
        (2, Failure::Changed),
        (3, Failure::Present),
    ] {
        assert_eq!(
            decode(&one(&[0, 1, 1], byte))?,
            Outcome::Conflict(Conflict::new(k(1), want))
        );
    }
    for byte in [0, 4, 255] {
        assert_eq!(
            kind(decode(&one(&[0, 1, 1], byte))),
            Some(ErrorKind::Malformed)
        );
    }
    let two = |a: u8, b: u8| alloc::vec![1u8, 4, 2, 0, 2, 0, 1, a, 1, 0, 1, b, 1];
    assert_eq!(kind(decode(&two(1, 2))), None);
    assert_eq!(kind(decode(&two(2, 1))), Some(ErrorKind::Malformed));
    assert_eq!(kind(decode(&two(2, 2))), Some(ErrorKind::Overlap));

    let mut unordered = Conflict::new(k(2), Failure::Changed);
    unordered.push(k(1), Failure::Missing);
    let frame = Outcome::Conflict(unordered).to_frame()?;
    assert_eq!(frame, alloc::vec![1u8, 4, 2, 0, 2, 0, 1, 1, 1, 0, 1, 2, 2]);
    let mut twice = Conflict::new(k(1), Failure::Missing);
    twice
        .push(k(2), Failure::Missing)
        .push(k(1), Failure::Changed);
    assert_eq!(
        kind(Outcome::Conflict(twice).to_frame()),
        Some(ErrorKind::Overlap)
    );
    let mut many = Conflict::new(fat_key(0, 2), Failure::Missing);
    for n in 1..512 {
        many.push(fat_key(n, 2), Failure::Changed);
    }
    let at = Outcome::Conflict(many.clone()).to_frame()?;
    assert_eq!(at.len(), 5 + 512 * 5);
    assert_eq!(
        Outcome::<K>::from_frame(&at)?,
        Outcome::Conflict(many.clone())
    );
    many.push(fat_key(512, 2), Failure::Changed);
    assert_eq!(
        kind(Outcome::Conflict(many).to_frame()),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn bytes_codec_is_identity() {
    for bytes in [
        alloc::vec![],
        alloc::vec![0],
        alloc::vec![0, 255, 0],
        (0..=255).collect(),
    ] {
        assert_eq!(bytes.encode(), bytes);
        assert_eq!(<Vec<u8> as Codec>::decode(&bytes), Some(bytes.clone()));
    }
    assert_eq!(<Vec<u8> as Codec>::decode(&[1, 2]), Some(alloc::vec![1, 2]));
    assert_eq!(alloc::vec![3u8, 4].encode(), [3, 4]);
}

#[test]
fn each_bound_refuses_first() -> Result<(), Error> {
    assert_eq!(MAX_FRAME_BYTES, 8_919_068);
    assert_eq!((MAX_KEY_BYTES, MAX_RECORD_BYTES), (2_048, 32_768));

    let big = alloc::vec![7u8; MAX_RECORD_BYTES];
    let mut rows = Rows::<K, Vec<u8>>::new();
    for n in 0..128u16 {
        rows.insert(
            fat_key(n, MAX_KEY_BYTES),
            Some(Row::new(big.clone(), Version::new(u64::from(n)))),
        );
    }
    let widest = rows.to_frame()?;
    assert_eq!(widest.len(), 4_458_372);
    let back = Rows::<K, Vec<u8>>::from_frame(&widest)?;
    assert!(back.to_frame()? == widest);

    let mut load_keys = Vec::new();
    let mut conflict = Conflict::new(fat_key(0, MAX_KEY_BYTES), Failure::Missing);
    for n in 0..512u16 {
        if n < 128 {
            load_keys.push(fat_key(n, MAX_KEY_BYTES));
        }
        if n > 0 {
            conflict.push(fat_key(n, MAX_KEY_BYTES), Failure::Present);
        }
    }
    let load = Load::new(&load_keys, NOW)?.to_frame()?;
    assert_eq!(load.len(), 262_412);
    assert_eq!(Load::<K>::from_frame(&load)?.keys().len(), 128);
    let outcome = Outcome::Conflict(conflict).to_frame()?;
    assert_eq!(outcome.len(), 1_050_117);
    assert_eq!(Outcome::<K>::from_frame(&outcome)?.to_frame()?, outcome);
    assert_eq!(
        Outcome::<K>::Applied(EffectId([0; 16])).to_frame()?.len(),
        19
    );

    let e = &mut Fill(0);
    let mut b = Effect::builder(e);
    for n in 0..256u16 {
        b = b.update(
            fat_key(n, MAX_KEY_BYTES),
            &row(1),
            big.clone(),
            Some(UnixTime::new(1)),
        );
    }
    let apply = b.build()?.to_frame(NOW)?;
    assert_eq!(apply.len(), MAX_FRAME_BYTES);
    let (decoded, _) = decode_apply(&apply)?;
    assert!(decoded.to_frame(NOW)? == apply);

    let past = alloc::vec![0u8; MAX_FRAME_BYTES + 1];
    let at = alloc::vec![0u8; MAX_FRAME_BYTES];
    all_refuse(&EVERY, "past the frame bound", &past, ErrorKind::TooLarge);
    all_refuse(
        &[LOAD, PURGE],
        "at the frame bound",
        &at,
        ErrorKind::Malformed,
    );

    assert_eq!(
        kind(Load::new(&[fat_key(0, MAX_KEY_BYTES + 1)], NOW)?.to_frame()),
        Some(ErrorKind::TooLarge)
    );
    let record = |n: usize| alloc::vec![1u8; n];
    let apply_with = |n: usize| Effect::created(&mut Fill(0), k(1), record(n), None).to_frame(NOW);
    assert_eq!(
        apply_with(MAX_RECORD_BYTES)?.len(),
        28 + 2 + 1 + 1 + 1 + 4 + MAX_RECORD_BYTES
    );
    assert_eq!(
        kind(apply_with(MAX_RECORD_BYTES + 1)),
        Some(ErrorKind::TooLarge)
    );
    let apply_key =
        |n: usize| Effect::created(&mut Fill(0), fat_key(0, n), alloc::vec![], None).to_frame(NOW);
    assert_eq!(
        apply_key(MAX_KEY_BYTES)?.len(),
        28 + 2 + MAX_KEY_BYTES + 1 + 1 + 4
    );
    assert_eq!(
        kind(apply_key(MAX_KEY_BYTES + 1)),
        Some(ErrorKind::TooLarge)
    );
    let rows_with = |n: usize| {
        let mut rows = Rows::<K, Vec<u8>>::new();
        rows.insert(k(1), Some(Row::new(record(n), Version::new(1))));
        rows.to_frame()
    };
    assert_eq!(
        rows_with(MAX_RECORD_BYTES)?.len(),
        4 + 2 + 1 + 1 + 8 + 4 + MAX_RECORD_BYTES
    );
    assert_eq!(
        kind(rows_with(MAX_RECORD_BYTES + 1)),
        Some(ErrorKind::TooLarge)
    );
    let rows_key = |n: usize| {
        let mut rows = Rows::<K, Vec<u8>>::new();
        rows.insert(fat_key(0, n), None);
        rows.to_frame()
    };
    assert_eq!(rows_key(MAX_KEY_BYTES)?.len(), 4 + 2 + MAX_KEY_BYTES + 1);
    assert_eq!(kind(rows_key(MAX_KEY_BYTES + 1)), Some(ErrorKind::TooLarge));
    let conflict_key =
        |n: usize| Outcome::Conflict(Conflict::new(fat_key(0, n), Failure::Missing)).to_frame();
    assert_eq!(
        conflict_key(MAX_KEY_BYTES)?.len(),
        5 + 2 + MAX_KEY_BYTES + 1
    );
    assert_eq!(
        kind(conflict_key(MAX_KEY_BYTES + 1)),
        Some(ErrorKind::TooLarge)
    );

    let keys = |n: u16| (0..n).map(|i| fat_key(i, 2)).collect::<Vec<_>>();
    assert_eq!(Load::new(&keys(128), NOW)?.keys().len(), 128);
    assert_eq!(kind(Load::new(&keys(129), NOW)), Some(ErrorKind::TooLarge));
    let mut many = Rows::<K, Vec<u8>>::new();
    for key in keys(128) {
        many.insert(key, None);
    }
    assert_eq!(many.to_frame()?.len(), 4 + 128 * 5);
    many.insert(fat_key(128, 2), None);
    assert_eq!(kind(many.to_frame()), Some(ErrorKind::TooLarge));

    let count = |kind_byte: u8, prefix: &[u8], n: u16| {
        [&[1u8, kind_byte][..], prefix, &n.to_be_bytes()].concat()
    };
    let before_ops = [&be(0)[..], &[0; 16]].concat();
    for (rows, ops) in [(129u16, 513u16), (1_000, 1_000), (u16::MAX, u16::MAX)] {
        let case = format!("a count of {rows} or {ops}");
        answer(
            Some(ErrorKind::TooLarge),
            &[
                (&case, LOAD, &count(1, &be(0), rows)),
                (&case, APPLY, &count(2, &before_ops, ops)),
                (&case, ROWS, &count(3, &[], rows)),
                (&case, OUTCOME, &count(4, &[2], ops)),
            ],
        );
    }
    answer(
        Some(ErrorKind::Malformed),
        &[
            ("a count of 128 and no key", LOAD, &count(1, &be(0), 128)),
            (
                "a count of 512 and no op",
                APPLY,
                &count(2, &before_ops, 512),
            ),
            ("a count of 128 and no row", ROWS, &count(3, &[], 128)),
        ],
    );
    answer(
        Some(ErrorKind::Empty),
        &[("a count of 0", LOAD, &count(1, &be(0), 0))],
    );
    assert_eq!(
        Rows::<K, Vec<u8>>::from_frame(&count(3, &[], 0))?
            .keys()
            .count(),
        0
    );
    assert_eq!((MAX_EFFECT_SIZE, MAX_LOAD_KEYS), (512, 128));

    let key_len = |len: u16| [&[1u8, 1][..], &be(0), &[0, 1], &len.to_be_bytes()].concat();
    let rec_len = |len: u32| [&[1u8, 3, 0, 1, 0, 1, 1, 1][..], &be(1), &len.to_be_bytes()].concat();
    let apply_rec = |len: u32| [&apply_head(1)[..], &[0, 1, 1, 1, 0], &len.to_be_bytes()].concat();
    let apply_key_len = |len: u16| [&apply_head(1)[..], &len.to_be_bytes()].concat();
    answer(
        Some(ErrorKind::TooLarge),
        &[
            ("a key of 2,049 bytes", LOAD, &key_len(2_049)),
            ("a key of 65,535 bytes", LOAD, &key_len(u16::MAX)),
            ("a key of 2,049 bytes", ROWS, &[1, 3, 0, 1, 8, 1]),
            ("a key of 65,535 bytes", ROWS, &[1, 3, 0, 1, 255, 255]),
            ("a key of 2,049 bytes", APPLY, &apply_key_len(2_049)),
            ("a record of 32,769 bytes", ROWS, &rec_len(32_769)),
            ("a record of u32::MAX bytes", ROWS, &rec_len(u32::MAX)),
            ("a record of 32,769 bytes", APPLY, &apply_rec(32_769)),
            ("a record of u32::MAX bytes", APPLY, &apply_rec(u32::MAX)),
        ],
    );
    answer(
        Some(ErrorKind::Malformed),
        &[
            ("a key of 2,048 bytes", LOAD, &key_len(2_048)),
            ("a key of 2,048 bytes", ROWS, &[1, 3, 0, 1, 8, 0]),
            ("a key of 2,048 bytes", APPLY, &apply_key_len(2_048)),
            ("a record of 32,768 bytes", ROWS, &rec_len(32_768)),
            ("a record of 32,768 bytes", APPLY, &apply_rec(32_768)),
        ],
    );
    Ok(())
}

#[test]
fn version_and_kind_come_first() {
    let garbage = [0xFFu8; 64];
    for version in [0u8, 2, 255] {
        let case = format!("version {version}");
        let garbled = format!("version {version} before garbage");
        let load = [&[version, 1][..], &be(0), &[0, 1, 0, 1, 9]].concat();
        let with = |frame: Vec<u8>| [&[version][..], &frame[1..]].concat();
        answer(
            Some(ErrorKind::Malformed),
            &[
                (&case, LOAD, &load),
                (&case, APPLY, &with(six_ops_frame())),
                (&case, ROWS, &with(rows_frame())),
                (&case, OUTCOME, &with(conflict_frame())),
                (&case, PURGE, &[version, 5]),
                (&garbled, LOAD, &[&[version, 1][..], &garbage].concat()),
            ],
        );
    }
    assert_eq!(kind(header_only(&[1, 5], KIND_PURGE)), None);
    assert_eq!(kind(header_only(&[1, 6], KIND_PURGED)), None);
    let bodies = [
        (KIND_LOAD, [&be(0)[..], &[0, 1, 0, 1, 9]].concat()),
        (KIND_APPLY, six_ops_frame()[2..].to_vec()),
        (KIND_ROWS, rows_frame()[2..].to_vec()),
        (KIND_OUTCOME, conflict_frame()[2..].to_vec()),
    ];
    for (own, body) in &bodies {
        for other in [0u8, 1, 2, 3, 4, 5, 6, 7, 255] {
            let frame = [&[WIRE_VERSION, other][..], body].concat();
            let results = [
                (KIND_LOAD, kind(Load::<K>::from_frame(&frame))),
                (KIND_APPLY, kind(decode_apply(&frame))),
                (KIND_ROWS, kind(Rows::<K, Vec<u8>>::from_frame(&frame))),
                (KIND_OUTCOME, kind(Outcome::<K>::from_frame(&frame))),
            ];
            for (reads, got) in results {
                if reads == other && reads == *own {
                    assert_eq!(got, None, "kind {own} frame read as kind {reads}");
                } else if reads == other {
                    assert!(got.is_some() || reads != *own);
                } else {
                    assert_eq!(
                        got,
                        Some(ErrorKind::Malformed),
                        "kind byte {other} read as {reads}"
                    );
                }
            }
        }
    }
    let junk = [&[WIRE_VERSION, 9][..], &garbage].concat();
    all_refuse(&WITH_A_BODY, "an unknown kind", &junk, ErrorKind::Malformed);
    let versionless = [&[2u8, 2][..], &apply_head(129)[2..]].concat();
    assert_eq!(kind(decode_apply(&versionless)), Some(ErrorKind::Malformed));
    for frame in [&[][..], &[1][..], &[1, 9][..]] {
        all_refuse(&EVERY, &format!("{frame:?}"), frame, ErrorKind::Malformed);
    }
}

#[test]
fn a_load_names_distinct_keys_in_order() -> Result<(), Error> {
    assert_eq!(kind(Load::<K>::new(&[], NOW)), Some(ErrorKind::Empty));
    let load = Load::new(&[k(3), k(1), k(3), k(2)], NOW)?;
    assert_eq!(load.keys(), [k(1), k(2), k(3)]);
    assert_eq!(load.now(), NOW);
    let frame = |keys: &[u8]| {
        let body: Vec<u8> = keys.iter().flat_map(|n| [0, 1, *n]).collect();
        [
            &[1u8, 1][..],
            &be(0),
            &u16::try_from(keys.len()).unwrap_or(0).to_be_bytes(),
            &body,
        ]
        .concat()
    };
    let longer = [&frame(&[1])[..], &[0]].concat();
    answer(None, &[("keys ascending", LOAD, &frame(&[1, 2]))]);
    answer(
        Some(ErrorKind::Overlap),
        &[("a key repeated", LOAD, &frame(&[2, 2]))],
    );
    answer(Some(ErrorKind::Empty), &[("no key", LOAD, &frame(&[]))]);
    answer(
        Some(ErrorKind::Malformed),
        &[
            ("keys descending", LOAD, &frame(&[2, 1])),
            ("a byte left over", LOAD, &longer),
        ],
    );
    assert_eq!(
        kind(Load::<OneByte>::from_frame(
            &[&[1u8, 1][..], &be(0), &[0, 1, 0, 2, 4, 4]].concat()
        )),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn rows_frames_keep_keys_in_order() {
    let ascending = |keys: &[u8]| {
        let body: Vec<u8> = keys.iter().flat_map(|n| [0, 1, *n, 0]).collect();
        [
            &[1u8, 3][..],
            &u16::try_from(keys.len()).unwrap_or(0).to_be_bytes(),
            &body,
        ]
        .concat()
    };
    let longer = [&ascending(&[1])[..], &[0]].concat();
    answer(None, &[("keys ascending", ROWS, &ascending(&[1, 2]))]);
    answer(
        Some(ErrorKind::Overlap),
        &[("a key repeated", ROWS, &ascending(&[1, 1]))],
    );
    answer(
        Some(ErrorKind::Malformed),
        &[
            ("keys descending", ROWS, &ascending(&[2, 1])),
            ("a byte left over", ROWS, &longer),
        ],
    );
}

#[test]
fn purge_and_purged_are_two_exact_bytes() {
    assert_eq!(PURGE_FRAME, [1, 5]);
    assert_eq!(PURGED_FRAME, [1, 6]);
    assert_eq!(purged_answer(&[1, 6]), Ok(()));
    for reply in [
        &[][..],
        &[1][..],
        &[1, 5][..],
        &[1, 6, 0][..],
        &[2, 6][..],
        &[0, 6][..],
        &[1, 7][..],
    ] {
        assert_eq!(
            kind(purged_answer(reply)),
            Some(ErrorKind::Malformed),
            "{reply:?}"
        );
    }
}

#[test]
fn a_rows_reply_that_does_not_decode_or_name_the_load_is_refused() -> Result<(), Error> {
    let load = Load::new(&[OneByte(1), OneByte(2)], UnixTime::new(5))?;
    let mut rows = Rows::<OneByte, Vec<u8>>::new();
    rows.insert(OneByte(1), None)
        .insert(OneByte(2), Some(Row::new(alloc::vec![4], Version::new(3))));
    let answered = rows_answer::<OneByte, Vec<u8>>(&load, &rows.to_frame()?)?;
    assert_eq!(
        answered.get(&OneByte(2)),
        Some(Slot::Row(&Row::new(alloc::vec![4], Version::new(3))))
    );
    let mut one = Rows::<OneByte, Vec<u8>>::new();
    one.insert(OneByte(1), None);
    assert_eq!(
        kind(rows_answer::<OneByte, Vec<u8>>(&load, &one.to_frame()?)),
        Some(ErrorKind::Malformed)
    );
    let mut other = Rows::<OneByte, Vec<u8>>::new();
    other.insert(OneByte(1), None).insert(OneByte(3), None);
    assert_eq!(
        kind(rows_answer::<OneByte, Vec<u8>>(&load, &other.to_frame()?)),
        Some(ErrorKind::Malformed)
    );
    rows.insert(OneByte(3), None);
    assert_eq!(
        kind(rows_answer::<OneByte, Vec<u8>>(&load, &rows.to_frame()?)),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(rows_answer::<OneByte, Vec<u8>>(&load, &[1, 3, 0])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(rows_answer::<OneByte, Vec<u8>>(&load, &[])),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn an_outcome_reply_that_does_not_decode_or_answer_the_effect_is_refused() -> Result<(), Error> {
    let effect = Effect::<OneByte, Vec<u8>>::created(&mut Fill(1), OneByte(1), alloc::vec![], None);
    let applied = |id: EffectId| Outcome::<OneByte>::Applied(id).to_frame();
    assert_eq!(
        outcome_answer(&effect, &applied(effect.id())?)?.ok(),
        Some(())
    );
    let other = Effect::<OneByte, Vec<u8>>::created(&mut Fill(2), OneByte(1), alloc::vec![], None);
    assert_eq!(
        kind(outcome_answer(&effect, &applied(other.id())?)),
        Some(ErrorKind::WrongReceipt)
    );
    let conflict = Outcome::Conflict(Conflict::new(OneByte(1), Failure::Present)).to_frame()?;
    assert_eq!(
        outcome_answer(&effect, &conflict)?
            .err()
            .map(|c| c.failures().to_vec()),
        Some(alloc::vec![(OneByte(1), Failure::Present)])
    );
    let stray = Outcome::Conflict(Conflict::new(OneByte(2), Failure::Present)).to_frame()?;
    assert_eq!(
        kind(outcome_answer(&effect, &stray)),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(outcome_answer(&effect, &[1, 4, 9])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(outcome_answer(&effect, &[])),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}
