use alloc::vec::Vec;

use super::{
    Codec, MAX_LOAD_KEYS, Reader, WIRE_VERSION, malformed, put_count, put_expiry, put_key,
    put_record, start, too_large,
};
use crate::{Error, Row, StoreKey, UnixTime};

pub(super) const KIND_LIST: u8 = 7;
pub(super) const KIND_PAGE: u8 = 8;

pub const MAX_PAGE_BYTES: usize = 1_048_576;

const HEAD: usize = 5;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct After<K> {
    key: Option<K>,
    now: UnixTime,
}

impl<K: StoreKey + Codec> After<K> {
    pub const fn new(key: Option<K>, now: UnixTime) -> Self {
        Self { key, now }
    }

    pub const fn key(&self) -> Option<&K> {
        self.key.as_ref()
    }

    pub const fn now(&self) -> UnixTime {
        self.now
    }

    pub fn to_frame(&self) -> Result<Vec<u8>, Error> {
        let mut out = start(KIND_LIST);
        out.extend_from_slice(&self.now.secs().to_be_bytes());
        match &self.key {
            None => out.push(0),
            Some(key) => {
                out.push(1);
                put_key(&mut out, key)?;
            }
        }
        Ok(out)
    }

    pub(crate) fn from_frame(frame: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::open(frame, KIND_LIST)?;
        let now = UnixTime::new(reader.u64()?);
        let key = match reader.u8()? {
            0 => None,
            1 => Some(reader.key(None)?),
            _ => return Err(malformed()),
        };
        reader.finish()?;
        Ok(Self { key, now })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed<K> {
    key: K,
    row: Row<Vec<u8>>,
    expiry: Option<UnixTime>,
}

impl<K> Listed<K> {
    pub const fn new(key: K, row: Row<Vec<u8>>, expiry: Option<UnixTime>) -> Self {
        Self { key, row, expiry }
    }

    pub const fn key(&self) -> &K {
        &self.key
    }

    pub const fn row(&self) -> &Row<Vec<u8>> {
        &self.row
    }

    pub const fn expiry(&self) -> Option<UnixTime> {
        self.expiry
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<K> {
    rows: Vec<Listed<K>>,
    more: bool,
    bytes: usize,
}

impl<K> Page<K> {
    pub const fn new() -> Self {
        Self {
            rows: Vec::new(),
            more: false,
            bytes: HEAD,
        }
    }

    pub fn rows(&self) -> &[Listed<K>] {
        &self.rows
    }

    pub fn next(&self) -> Option<&K> {
        self.rows.last().filter(|_| self.more).map(Listed::key)
    }
}

impl<K> Default for Page<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Codec> Page<K> {
    /// Adds the next row; `false` when the page is full.
    pub fn push(&mut self, row: Listed<K>) -> bool {
        let expiry = if row.expiry.is_some() { 9 } else { 1 };
        let bytes = [row.key.encode().len(), expiry, row.row.record().len()]
            .into_iter()
            .fold(self.bytes + 2 + 8 + 4, usize::saturating_add);
        let room = self.rows.len() < MAX_LOAD_KEYS && bytes <= MAX_PAGE_BYTES;
        if self.more || !(room || self.rows.is_empty()) {
            self.more = true;
            return false;
        }
        self.bytes = bytes;
        self.rows.push(row);
        true
    }

    pub(crate) fn to_frame(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::with_capacity(self.bytes);
        out.extend_from_slice(&[WIRE_VERSION, KIND_PAGE, u8::from(self.more)]);
        put_count(&mut out, self.rows.len(), MAX_LOAD_KEYS)?;
        for Listed { key, row, expiry } in &self.rows {
            put_key(&mut out, key)?;
            out.extend_from_slice(&row.version().get().to_be_bytes());
            put_expiry(&mut out, *expiry);
            put_record(&mut out, row.record())?;
        }
        Ok(out)
    }

    fn from_frame(frame: &[u8], after: Option<&[u8]>) -> Result<Self, Error> {
        if frame.len() > MAX_PAGE_BYTES {
            return Err(too_large());
        }
        let mut reader = Reader::open(frame, KIND_PAGE)?;
        let more = match reader.u8()? {
            0 => false,
            1 => true,
            _ => return Err(malformed()),
        };
        let n = reader.count(MAX_LOAD_KEYS)?;
        let mut rows = Vec::with_capacity(n);
        let mut before = after;
        for _ in 0..n {
            let bytes = reader.key_bytes()?;
            if before.is_some_and(|before| bytes <= before) {
                return Err(malformed());
            }
            before = Some(bytes);
            let key = super::canonical(bytes).ok_or(malformed())?;
            let version = reader.version()?;
            let expiry = reader.expiry()?;
            let row = Row::new(reader.record_bytes()?.to_vec(), version);
            rows.push(Listed { key, row, expiry });
        }
        reader.finish()?;
        if more && rows.is_empty() {
            return Err(malformed());
        }
        Ok(Self {
            rows,
            more,
            bytes: frame.len(),
        })
    }
}

pub fn page_answer<K: StoreKey + Codec>(after: &After<K>, reply: &[u8]) -> Result<Page<K>, Error> {
    let key = after.key().map(Codec::encode);
    Page::from_frame(reply, key.as_deref())
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::{After, Listed, MAX_PAGE_BYTES, Page, page_answer};
    use crate::testing::{OneByte as K, kind};
    use crate::{Error, ErrorKind, Row, UnixTime, Version};

    const NOW: UnixTime = UnixTime::new(0x0102);

    fn listed(key: u8, record: Vec<u8>, expiry: Option<UnixTime>) -> Listed<K> {
        Listed::new(K(key), Row::new(record, Version::new(5)), expiry)
    }

    fn page() -> Vec<u8> {
        [
            &[1, 8, 1, 0, 2][..],
            &[0, 1, 3, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0, 2, 7, 7],
            &[0, 1, 4, 0, 0, 0, 0, 0, 0, 0, 5],
            &[1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0],
        ]
        .concat()
    }

    #[test]
    fn the_frames_of_a_walk_byte_for_byte() -> Result<(), Error> {
        let first = After::<K>::new(None, NOW);
        let next = After::new(Some(K(3)), NOW);
        let head = [1, 7, 0, 0, 0, 0, 0, 0, 1, 2];
        for (after, tail) in [(&first, &[0][..]), (&next, &[1, 0, 1, 3])] {
            let frame = [&head[..], tail].concat();
            assert_eq!(after.to_frame()?, frame);
            assert_eq!(&After::from_frame(&frame)?, after);
            let longer = [&frame[..], &[0]].concat();
            assert_eq!(
                kind(After::<K>::from_frame(&longer)),
                Some(ErrorKind::Malformed)
            );
        }
        let tagged = [&head[..], &[2]].concat();
        assert_eq!(
            kind(After::<K>::from_frame(&tagged)),
            Some(ErrorKind::Malformed)
        );

        let rows = [
            listed(3, alloc::vec![7, 7], None),
            listed(4, Vec::new(), Some(UnixTime::new(9))),
        ];
        let read = page_answer(&first, &page())?;
        assert_eq!(read.rows(), rows);
        assert_eq!(read.next(), Some(&K(4)));
        assert_eq!(read.to_frame()?, page());
        let last = page_answer(&first, &[1, 8, 0, 0, 0])?;
        assert_eq!((last.rows(), last.next()), (&[][..], None));
        Ok(())
    }

    #[test]
    fn a_page_that_does_not_go_on_from_its_request_is_refused() {
        let after = |key| After::new(key, NOW);
        let edited = |at: usize, byte: u8| {
            let mut frame = page();
            if let Some(held) = frame.get_mut(at) {
                *held = byte;
            }
            frame
        };
        let whole = page();
        let longer = [&whole[..], &[0]].concat();
        let malformed = [
            ("the key asked after", Some(K(3)), whole.clone()),
            ("a key twice", None, edited(25, 3)),
            ("keys that descend", None, edited(25, 2)),
            ("more after no row", None, alloc::vec![1, 8, 1, 0, 0]),
            ("another word for more", None, edited(2, 2)),
            ("a byte left over", None, longer),
            (
                "a key its codec refuses",
                None,
                [&[1, 8, 0, 0, 1, 0, 2, 3, 3][..], &[0; 13]].concat(),
            ),
        ];
        assert_eq!(kind(page_answer(&after(Some(K(2))), &whole)), None);
        for (case, key, frame) in malformed {
            let got = kind(page_answer(&after(key), &frame));
            assert_eq!(got, Some(ErrorKind::Malformed), "{case}");
        }
        for frame in [alloc::vec![1, 8, 0, 0, 129], alloc::vec![1; 1_048_577]] {
            let got = kind(page_answer(&after(None), &frame));
            assert_eq!(got, Some(ErrorKind::TooLarge));
        }
    }

    #[test]
    fn a_page_is_full_at_128_rows_or_at_its_bytes() -> Result<(), Error> {
        assert_eq!(MAX_PAGE_BYTES, 1_048_576);
        // a row here is 16 bytes and its record: 31 of 32,768 leave 32,267 of the page's 1,048,571
        let filled = |sizes: &[usize]| {
            let mut page = Page::new();
            let taken = sizes.iter().zip(0..).filter(|(size, key)| {
                let record = alloc::vec![0; **size];
                page.push(listed(*key, record, None))
            });
            (taken.count(), page)
        };
        let mut wide = alloc::vec![32_768; 31];
        wide.push(32_251);
        let (taken, page) = filled(&wide);
        assert_eq!((taken, page.next()), (32, None));
        assert_eq!(page.to_frame()?.len(), 1_048_576);
        wide.pop();
        wide.push(32_252);
        let (taken, page) = filled(&wide);
        assert_eq!((taken, page.next()), (31, Some(&K(30))));

        assert_eq!(filled(&[0; 128]).1.next(), None);
        let (taken, page) = filled(&[0; 130]);
        assert_eq!((taken, page.next()), (128, Some(&K(127))));

        let (taken, page) = filled(&[1_048_576]);
        assert_eq!(taken, 1);
        assert_eq!(kind(page.to_frame()), Some(ErrorKind::TooLarge));
        Ok(())
    }
}
