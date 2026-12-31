use ident_base::MAX_RECORD_BYTES;

pub(crate) const MAX_LOGO: usize = MAX_RECORD_BYTES - 1;

/// PNG 5.2 and 11.2.1.
const HEAD: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR";

pub(crate) fn is_logo(bytes: &[u8]) -> bool {
    png(bytes) == Some((192, 192))
}

pub(crate) fn png(bytes: &[u8]) -> Option<(u32, u32)> {
    let (width, rest) = bytes.strip_prefix(HEAD)?.split_first_chunk()?;
    let (height, rest) = rest.split_first_chunk()?;
    let [8, 2 | 6, 0, 0, 0, _, _, _, _, chunks @ ..] = rest else {
        return None;
    };
    let mut rest = chunks;
    let mut data = false;
    while let Some((length, more)) = rest.split_first_chunk() {
        let length = usize::try_from(u32::from_be_bytes(*length)).unwrap_or(usize::MAX);
        let after = more
            .get(4..)
            .and_then(|more| more.get(length..))
            .and_then(|more| more.get(4..));
        match (more.get(..4), after) {
            (Some(b"IDAT"), Some(after)) if length > 0 => (rest, data) = (after, true),
            (Some(b"IEND"), Some([])) if data && length == 0 => {
                return Some((u32::from_be_bytes(*width), u32::from_be_bytes(*height)));
            }
            _ => return None,
        }
    }
    None
}
