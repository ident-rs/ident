use alloc::vec;

use crate::cbor::{Order, Value, decode};
use crate::error::ErrorKind;

fn kind(bytes: &[u8], order: Order) -> Option<ErrorKind> {
    decode(bytes, order).err().map(|e| e.kind())
}

fn refused(bytes: &[u8]) -> Option<ErrorKind> {
    kind(bytes, Order::Canonical)
}

fn majors(head: &[u8], value: u64, shortest: bool) {
    let mut negative = head.to_vec();
    if let Some(first) = negative.first_mut() {
        *first |= 0x20;
    }
    for (bytes, item) in [
        (head.to_vec(), Value::Unsigned(value)),
        (negative, Value::Negative(value)),
    ] {
        let got = decode(&bytes, Order::Canonical);
        if shortest {
            assert_eq!(got, Ok(item), "{bytes:02x?}");
        } else {
            assert_eq!(
                got.err().map(|e| e.kind()),
                Some(ErrorKind::Malformed),
                "{bytes:02x?}"
            );
        }
    }
}

#[test]
fn argument_in_the_head_byte_up_to_23() {
    majors(&[0x17], 23, true);
    majors(&[0x18, 0x17], 23, false);
    majors(&[0x18, 0x00], 0, false);
    majors(&[0x18, 0x18], 24, true);
}

#[test]
fn argument_up_to_255_in_one_byte() {
    majors(&[0x18, 0xff], 255, true);
    majors(&[0x19, 0x00, 0xff], 255, false);
    majors(&[0x19, 0x00, 0x18], 24, false);
    majors(&[0x19, 0x01, 0x00], 256, true);
}

#[test]
fn argument_up_to_65535_in_two_bytes() {
    majors(&[0x19, 0xff, 0xff], 65_535, true);
    majors(&[0x1a, 0x00, 0x00, 0xff, 0xff], 65_535, false);
    majors(&[0x1a, 0x00, 0x00, 0x01, 0x00], 256, false);
    majors(&[0x1a, 0x00, 0x01, 0x00, 0x00], 65_536, true);
}

#[test]
fn argument_up_to_4294967295_in_four_bytes() {
    majors(&[0x1a, 0xff, 0xff, 0xff, 0xff], 4_294_967_295, true);
    majors(
        &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
        4_294_967_295,
        false,
    );
    majors(&[0x1b, 0, 0, 0, 0, 0, 0, 0, 0x18], 24, false);
    majors(&[0x1b, 0, 0, 0, 1, 0, 0, 0, 0], 4_294_967_296, true);
}

#[test]
fn lengths_of_strings_arrays_and_maps_are_shortest() {
    for (long, short) in [
        (&[0x58, 0x01, 0xaa][..], &[0x41, 0xaa][..]),
        (&[0x78, 0x01, b'a'], &[0x61, b'a']),
        (&[0x98, 0x01, 0x00], &[0x81, 0x00]),
        (&[0xb8, 0x01, 0x00, 0x00], &[0xa1, 0x00, 0x00]),
        (&[0x59, 0x00, 0x01, 0xaa], &[0x41, 0xaa]),
    ] {
        assert_eq!(refused(long), Some(ErrorKind::Malformed), "{long:02x?}");
        assert_eq!(refused(short), None, "{short:02x?}");
    }
}

#[test]
fn indefinite_length_items_are_refused() {
    for bytes in [
        &[0x5f, 0xff][..],
        &[0x7f, 0xff],
        &[0x9f, 0xff],
        &[0xbf, 0xff],
        &[0x5f, 0x41, 0xaa, 0xff],
        &[0x9f, 0x01, 0xff],
        &[0xff],
        &[0x1f],
        &[0x3f],
        &[0x1c],
        &[0x1e],
    ] {
        assert_eq!(refused(bytes), Some(ErrorKind::Malformed), "{bytes:02x?}");
    }
    assert_eq!(
        refused(&[0x40]),
        None,
        "an empty definite byte string is read"
    );
    assert_eq!(refused(&[0x80]), None, "an empty definite array is read");
}

#[test]
fn input_that_is_not_well_formed_returns_no_item() {
    for bytes in [
        &[][..],
        &[0x18],
        &[0x19, 0x01],
        &[0x42, 0x01],
        &[0x82, 0x01],
        &[0xa1, 0x01],
        &[0x62, 0xc3, 0x28],
        &[0xc0, 0x00],
        &[0xf9, 0x3e, 0x00],
        &[0x01, 0x02],
    ] {
        assert_eq!(refused(bytes), Some(ErrorKind::Malformed), "{bytes:02x?}");
    }
    assert_eq!(
        decode(&[0x62, b'h', b'i'], Order::Canonical),
        Ok(Value::Text("hi"))
    );
}

#[test]
fn a_map_with_a_repeated_key_is_malformed() {
    for bytes in [
        &[0xa2, 0x01, 0x00, 0x01, 0x01][..],
        &[0xa3, 0x02, 0x00, 0x01, 0x00, 0x02, 0x01],
        &[0xa1, 0x01, 0xa2, 0x01, 0x00, 0x01, 0x01],
        &[0xa2, 0x61, b'a', 0x00, 0x61, b'a', 0x00],
    ] {
        for order in [Order::Canonical, Order::TopTolerant] {
            assert_eq!(
                kind(bytes, order),
                Some(ErrorKind::Malformed),
                "{bytes:02x?}"
            );
        }
    }
    assert_eq!(
        decode(&[0xa2, 0x01, 0x00, 0x02, 0x01], Order::TopTolerant),
        Ok(Value::Map(vec![
            (Value::Unsigned(1), Value::Unsigned(0)),
            (Value::Unsigned(2), Value::Unsigned(1))
        ])),
        "two keys are read"
    );
}

#[test]
fn map_keys_are_sorted_length_first_not_bytewise() {
    assert_eq!(
        decode(&[0xa2, 0x20, 0x00, 0x18, 0x18, 0x00], Order::Canonical),
        Ok(Value::Map(vec![
            (Value::Negative(0), Value::Unsigned(0)),
            (Value::Unsigned(24), Value::Unsigned(0))
        ]))
    );
    assert_eq!(
        refused(&[0xa2, 0x18, 0x18, 0x00, 0x20, 0x00]),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(refused(&[0xa2, 0x01, 0x00, 0x02, 0x00]), None);
    assert_eq!(
        refused(&[0xa2, 0x02, 0x00, 0x01, 0x00]),
        Some(ErrorKind::Malformed)
    );
}
