use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestCaseError, TestRunner};

use super::canonical::{self, Quirk, encode, encode_with};
use crate::cbor::{Order, Value, decode};
use crate::error::ErrorKind;

static ZEROS: [u8; 65_536] = [0; 65_536];
const TEXT: &str = "the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes. the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes. the quick brown fox jumps over the lazy dog, then again: é, ü, 日本語, and so on past 255 bytes.";

fn argument() -> impl Strategy<Value = u64> {
    prop_oneof![
        0..30u64,
        Just(0xff),
        Just(0x100),
        Just(0xffff),
        Just(0x1_0000),
        Just(0xffff_ffff),
        Just(0x1_0000_0000),
        Just(u64::MAX),
        any::<u64>(),
    ]
}

fn leaf() -> impl Strategy<Value = Value<'static>> {
    let lengths = prop_oneof![0..30usize, Just(255), Just(256), Just(65_535), Just(65_536)];
    prop_oneof![
        argument().prop_map(Value::Unsigned),
        argument().prop_map(Value::Negative),
        lengths
            .clone()
            .prop_map(|n| Value::Bytes(ZEROS.get(..n).unwrap_or_default())),
        (0..TEXT.len()).prop_map(|n| Value::Text(
            (0..=n)
                .rev()
                .find_map(|m| TEXT.get(..m))
                .unwrap_or_default()
        )),
        Just(Value::False),
        Just(Value::True),
        Just(Value::Null),
    ]
}

fn value() -> impl Strategy<Value = Value<'static>> {
    leaf().prop_recursive(6, 40, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::vec((inner.clone(), inner), 0..4).prop_map(|mut entries| {
                entries.sort_by_cached_key(|(key, _)| {
                    let bytes = encode(key);
                    (bytes.len(), bytes)
                });
                entries.dedup_by_key(|(key, _)| encode(key));
                Value::Map(entries)
            }),
        ]
    })
}

fn runner(seed: u64) -> TestRunner {
    TestRunner::new(ProptestConfig {
        cases: 256,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    })
}

fn fail(message: String) -> TestCaseError {
    TestCaseError::fail(message)
}

fn kind(bytes: &[u8]) -> Option<ErrorKind> {
    decode(bytes, Order::Canonical).err().map(|e| e.kind())
}

#[test]
fn decode_then_encode_is_the_identity_on_canonical_encodings() {
    let outcome = runner(0x5eed_c0de).run(&value(), |value| {
        let bytes = encode(&value);
        let decoded = decode(&bytes, Order::Canonical)
            .map_err(|e| fail(format!("canonical bytes refused: {:?}", e.kind())))?;
        prop_assert_eq!(&decoded, &value);
        prop_assert_eq!(encode(&decoded), bytes);
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
}

fn refused(quirk: fn(usize) -> Quirk, sites: fn(canonical::Sites) -> usize) {
    let tried = std::cell::Cell::new(0_u32);
    let outcome = runner(0x5eed_0bad).run(&(value(), any::<usize>()), |(value, pick)| {
        let count = sites(encode_with(&value, Quirk::None).1);
        let Some(site) = pick.checked_rem(count) else {
            return Ok(());
        };
        tried.set(tried.get() + 1);
        let (bytes, _) = encode_with(&value, quirk(site));
        prop_assert_ne!(&bytes, &encode(&value));
        prop_assert_eq!(kind(&bytes), Some(ErrorKind::Malformed));
        Ok(())
    });
    assert_eq!(outcome, Ok(()));
    assert!(
        tried.get() > 64,
        "{} cases had a site to depart at",
        tried.get()
    );
}

#[test]
fn a_head_wider_than_shortest_is_refused() {
    refused(Quirk::Widen, |s| s.widen);
}

#[test]
fn map_entries_out_of_order_are_refused() {
    refused(Quirk::Swap, |s| s.swap);
}

#[test]
fn a_duplicate_key_is_refused() {
    refused(Quirk::Duplicate, |s| s.duplicate);
}
