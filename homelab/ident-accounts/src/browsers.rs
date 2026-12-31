use ident_base::{Builder, Digest, Rows, UnixTime};

use crate::names::SessionId;
use crate::recovery::{Day, one_more, today};
use crate::session::Held;
use crate::store::{BrowserEntry, BrowsersRow, Key, Record, Row, SessionEntry};
use crate::{MAX_BROWSERS, NEW_BROWSER_MAIL_PER_DAY};

#[derive(Clone, Copy)]
pub(crate) enum Browsers<'a> {
    Absent,
    Held(Held<'a, BrowsersRow>),
    Unreadable(Seen<'a>),
}

#[derive(Clone, Copy)]
pub(crate) enum Seen<'a> {
    Other(&'a ident_base::Row<Record>),
    Undecoded(&'a ident_base::Row<()>),
    Unknown,
}

impl<'a> Browsers<'a> {
    pub(crate) fn of(rows: &'a Rows<Key, Record>, key: &Key) -> Self {
        match rows.get(key) {
            Some(ident_base::Slot::Absent) => Self::Absent,
            Some(ident_base::Slot::Row(row)) => match row.record().row() {
                Row::Browsers(browsers) => Self::Held((row, browsers)),
                _ => Self::Unreadable(Seen::Other(row)),
            },
            _ => Self::Unreadable(rows.unread(key).map_or(Seen::Unknown, Seen::Undecoded)),
        }
    }

    const fn row(self) -> Option<&'a BrowsersRow> {
        match self {
            Self::Held((_, row)) => Some(row),
            Self::Absent | Self::Unreadable(_) => None,
        }
    }

    fn count(self, today: u32) -> Day {
        match self {
            Self::Absent => Day { day: 0, sent: 0 },
            Self::Held((_, row)) => Day {
                day: row.day,
                sent: row.mailed,
            },
            Self::Unreadable(_) => Day {
                day: today,
                sent: NEW_BROWSER_MAIL_PER_DAY,
            },
        }
    }

    pub(crate) fn kept(self, builder: Builder<Key, Record>, key: Key) -> Builder<Key, Record> {
        match self {
            Self::Absent => builder.expect_absent(key),
            Self::Held((seen, _)) | Self::Unreadable(Seen::Other(seen)) => {
                builder.expect(key, seen)
            }
            Self::Unreadable(Seen::Undecoded(seen)) => builder.expect(key, seen),
            Self::Unreadable(Seen::Unknown) => builder,
        }
    }

    pub(crate) fn placed(
        self,
        builder: Builder<Key, Record>,
        key: Key,
        next: BrowsersRow,
    ) -> Builder<Key, Record> {
        let next = Record::from_row(Row::Browsers(next));
        match self {
            Self::Absent => builder.create(key, next, None),
            Self::Held((seen, _)) | Self::Unreadable(Seen::Other(seen)) => {
                builder.update(key, seen, next, None)
            }
            Self::Unreadable(Seen::Undecoded(seen)) => builder.update(key, seen, next, None),
            Self::Unreadable(Seen::Unknown) => builder,
        }
    }

    pub(crate) fn entered(
        self,
        epoch: u64,
        browser: Digest,
        listed: &[SessionEntry],
        now: UnixTime,
    ) -> (BrowsersRow, bool) {
        let today = today(now).unwrap_or(u32::MAX);
        let count = self.count(today);
        let mut known = self
            .row()
            .filter(|row| row.epoch == epoch)
            .map_or_else(Vec::new, |row| row.known.clone());
        for entry in &mut known {
            entry
                .sessions
                .retain(|id| listed.iter().any(|session| session.id == *id));
        }
        let at = known.iter().position(|entry| entry.browser.ct_eq(&browser));
        let held = at.map(|at| known.remove(at));
        let told = match self {
            _ if held.is_some() => None,
            Self::Absent => None,
            Self::Held(_) => one_more(Some(count), today, NEW_BROWSER_MAIL_PER_DAY),
            Self::Unreadable(_) => Some(count),
        };
        if held.is_some() || told.is_some() || matches!(self, Self::Absent) {
            let spare = known.len().saturating_sub(MAX_BROWSERS - 1);
            known.drain(..spare);
            let mut sessions = held.map_or_else(Vec::new, |entry| entry.sessions);
            sessions.extend(listed.last().map(|session| session.id.clone()));
            known.push(BrowserEntry { browser, sessions });
        }
        let Day { day, sent } = told.unwrap_or(count);
        let row = BrowsersRow {
            epoch,
            day,
            mailed: sent,
            known,
        };
        (row, told.is_some())
    }

    pub(crate) fn enrolled(self, epoch: u64, browser: Digest, now: UnixTime) -> BrowsersRow {
        let Day { day, sent } = self.count(today(now).unwrap_or(u32::MAX));
        BrowsersRow {
            epoch,
            day,
            mailed: sent,
            known: vec![BrowserEntry {
                browser,
                sessions: Vec::new(),
            }],
        }
    }

    pub(crate) fn without(self, ended: &[SessionId]) -> Option<BrowsersRow> {
        let held = self.row()?;
        let mut left = held.clone();
        left.known
            .retain(|entry| !entry.sessions.iter().any(|id| ended.contains(id)));
        (left != *held).then_some(left)
    }
}
