//! Written apart from the reader, so that the two can disagree.
use alloc::vec::Vec;

use crate::cbor::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Quirk {
    None,
    Widen(usize),
    Swap(usize),
    Duplicate(usize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sites {
    pub(crate) widen: usize,
    pub(crate) swap: usize,
    pub(crate) duplicate: usize,
}

struct Encoder {
    out: Vec<u8>,
    quirk: Quirk,
    sites: Sites,
}

const fn width(arg: u64) -> usize {
    match arg {
        0..=23 => 0,
        24..=0xff => 1,
        0x100..=0xffff => 2,
        0x1_0000..=0xffff_ffff => 4,
        _ => 8,
    }
}

impl Encoder {
    fn head(&mut self, major: u8, arg: u64) {
        let widen = arg <= u64::from(u32::MAX) && {
            self.sites.widen += 1;
            self.quirk == Quirk::Widen(self.sites.widen - 1)
        };
        let width = match (width(arg), widen) {
            (0, true) => 1,
            (1, true) => 2,
            (2, true) => 4,
            (_, true) => 8,
            (w, false) => w,
        };
        let info = match width {
            0 => u8::try_from(arg).unwrap_or_default(),
            1 => 24,
            2 => 25,
            4 => 26,
            _ => 27,
        };
        self.out.push(major << 5 | info);
        if width > 0 {
            self.out
                .extend(arg.to_be_bytes().iter().skip(8 - width).copied());
        }
    }

    fn length(&mut self, major: u8, len: usize) {
        self.head(major, u64::try_from(len).unwrap_or(u64::MAX));
    }

    fn site(&mut self, here: bool, swap: bool) -> bool {
        if !here {
            return false;
        }
        let count = if swap {
            &mut self.sites.swap
        } else {
            &mut self.sites.duplicate
        };
        let at = *count;
        *count += 1;
        self.quirk
            == if swap {
                Quirk::Swap(at)
            } else {
                Quirk::Duplicate(at)
            }
    }

    fn item(&mut self, value: &Value<'_>) {
        match value {
            Value::Unsigned(n) => self.head(0, *n),
            Value::Negative(n) => self.head(1, *n),
            Value::Bytes(b) => {
                self.length(2, b.len());
                self.out.extend_from_slice(b);
            }
            Value::Text(t) => {
                self.length(3, t.len());
                self.out.extend_from_slice(t.as_bytes());
            }
            Value::Array(items) => {
                self.length(4, items.len());
                for item in items {
                    self.item(item);
                }
            }
            Value::Map(entries) => {
                let swap = self.site(entries.len() >= 2, true);
                let twice = self.site(!entries.is_empty(), false);
                self.length(5, entries.len() + usize::from(twice));
                let mut order: Vec<_> = entries.iter().collect();
                if swap {
                    order.swap(0, 1);
                }
                if twice && let Some(first) = order.first().copied() {
                    order.insert(0, first);
                }
                for (key, member) in order {
                    self.item(key);
                    self.item(member);
                }
            }
            Value::False => self.out.push(0xf4),
            Value::True => self.out.push(0xf5),
            Value::Null => self.out.push(0xf6),
        }
    }
}

pub(crate) fn encode_with(value: &Value<'_>, quirk: Quirk) -> (Vec<u8>, Sites) {
    let mut encoder = Encoder {
        out: Vec::new(),
        quirk,
        sites: Sites::default(),
    };
    encoder.item(value);
    (encoder.out, encoder.sites)
}

pub(crate) fn encode(value: &Value<'_>) -> Vec<u8> {
    encode_with(value, Quirk::None).0
}
