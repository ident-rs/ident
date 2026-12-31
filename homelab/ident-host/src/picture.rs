use ident_base::MAX_RECORD_BYTES;

use crate::logo::png;

pub(crate) const MAX_PICTURES: usize = 12;
pub(crate) const MAX_PARTS: u8 = 5;
pub(crate) const PART: usize = MAX_RECORD_BYTES - 1;
pub(crate) const MAX_PICTURE: usize = 5 * PART;
const MAX_WIDTH: u16 = 1_600;
const MAX_HEIGHT: u16 = 4_800;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Png,
    Jpeg,
}

impl Kind {
    pub(crate) const fn media(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

pub(crate) fn judged(bytes: &[u8]) -> Option<(Kind, u16, u16)> {
    let (kind, width, height) = match png(bytes) {
        Some((width, height)) => (
            Kind::Png,
            u16::try_from(width).ok()?,
            u16::try_from(height).ok()?,
        ),
        None => {
            let (width, height) = jpeg(bytes)?;
            (Kind::Jpeg, width, height)
        }
    };
    let within = (1..=MAX_WIDTH).contains(&width) && (1..=MAX_HEIGHT).contains(&height);
    within.then_some((kind, width, height))
}

/// ITU-T T.81 B.1 and B.2, without the segments where a camera writes.
fn jpeg(bytes: &[u8]) -> Option<(u16, u16)> {
    let mut rest = bytes.strip_prefix(b"\xff\xd8")?;
    let mut size = None;
    while let [0xff, marker, high, low, more @ ..] = rest {
        let length = usize::from(u16::from_be_bytes([*high, *low])).checked_sub(2)?;
        let (segment, after) = more.split_at_checked(length)?;
        match (marker, segment) {
            (0xdb | 0xc4 | 0xdd, [_, ..]) => {}
            (0xc0, [8, h1, h0, w1, w0, 3, components @ ..])
                if size.is_none() && components.len() == 9 =>
            {
                size = Some((
                    u16::from_be_bytes([*w1, *w0]),
                    u16::from_be_bytes([*h1, *h0]),
                ));
            }
            (0xda, [3, components @ ..]) if components.len() == 9 => {
                return size.filter(|_| scan(after));
            }
            _ => return None,
        }
        rest = after;
    }
    None
}

fn scan(bytes: &[u8]) -> bool {
    let Some(data) = bytes.strip_suffix(b"\xff\xd9") else {
        return false;
    };
    let marked = |pair: &[u8]| matches!(pair, [0xff, next] if !matches!(next, 0 | 0xd0..=0xd7));
    !data.is_empty() && data.last() != Some(&0xff) && !data.windows(2).any(marked)
}
