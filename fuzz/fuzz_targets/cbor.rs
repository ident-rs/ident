//! `cargo +nightly fuzz run cbor`, from the root of the repository.
//!
//! The reader is not public, so its source is compiled in. The writer is the one of its tests, which shares no code with it.
#![no_main]
extern crate alloc;

#[allow(dead_code, reason = "the reader uses a part of it")]
#[path = "../../crates/ident-webauthn-rp/src/error.rs"]
mod error;

#[path = "../../crates/ident-webauthn-rp/src/cbor.rs"]
mod cbor;

#[allow(dead_code, reason = "the faults are for the tests")]
#[path = "../../crates/ident-webauthn-rp/src/tests/canonical.rs"]
mod canonical;

use ident_webauthn_rp::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};
use libfuzzer_sys::fuzz_target;

use canonical::encode;
use cbor::{Order, Value, decode, read};

/// Items, and how deep they nest.
fn size(value: &Value<'_>) -> (usize, usize) {
    let inner: Vec<_> = match value {
        Value::Array(items) => items.iter().map(size).collect(),
        Value::Map(entries) => entries
            .iter()
            .flat_map(|(k, v)| [size(k), size(v)])
            .collect(),
        _ => return (1, 0),
    };
    let items = inner.iter().map(|(n, _)| n).sum::<usize>();
    let depth = inner.iter().map(|(_, d)| *d).max().unwrap_or(0);
    (items + 1, depth + 1)
}

fuzz_target!(|bytes: &[u8]| {
    let strict = read(bytes, Order::Canonical);
    let tolerant = read(bytes, Order::TopTolerant);

    for (value, rest) in [&strict, &tolerant].into_iter().flatten() {
        // one value has one encoding, so what was read is what the writer writes
        let taken = &bytes[..bytes.len() - rest.len()];
        assert_eq!(encode(value), taken);
        assert!(bytes.ends_with(rest));

        let (items, depth) = size(value);
        assert!(items <= MAX_CBOR_ITEMS && depth <= MAX_CBOR_DEPTH);
    }

    // the tolerant order takes all that the strict one takes, and reads it the same
    if strict.is_ok() {
        assert_eq!(strict, tolerant);
    }

    // `decode` is `read` with nothing left over
    for (order, read) in [(Order::Canonical, strict), (Order::TopTolerant, tolerant)] {
        let whole = read
            .ok()
            .filter(|(_, rest)| rest.is_empty())
            .map(|(value, _)| value);
        assert_eq!(decode(bytes, order).ok(), whole);
    }
});
