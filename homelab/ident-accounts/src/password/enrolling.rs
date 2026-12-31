pub(super) const SUFFIX: usize = 35;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Corpus {
    Breached,
    /// A count of 0 is padding by the service.
    Clear,
    Unread,
}

#[derive(Clone, Copy)]
struct Line {
    at: usize,
    same: bool,
    counted: bool,
    ended: bool,
    fault: bool,
}

impl Line {
    const NEW: Self = Self {
        at: 0,
        same: true,
        counted: false,
        ended: false,
        fault: false,
    };

    fn read(self, byte: u8, suffix: &[u8; SUFFIX]) -> Self {
        let mut next = self;
        next.at = self.at.saturating_add(1);
        next.fault |= self.ended;
        if let Some(digit) = suffix.get(self.at) {
            next.fault |= !byte.is_ascii_hexdigit();
            next.same &= byte.eq_ignore_ascii_case(digit);
        } else if self.at == SUFFIX {
            next.fault |= byte != b':';
        } else if byte == b'\r' {
            next.fault |= self.at == SUFFIX + 1;
            next.ended = true;
        } else {
            next.fault |= !byte.is_ascii_digit();
            next.counted |= byte != b'0';
        }
        next
    }

    const fn whole(self) -> bool {
        !self.fault && self.at > SUFFIX + 1
    }
}

pub(super) fn corpus(body: &[u8], suffix: &[u8; SUFFIX]) -> Corpus {
    let (mut line, mut listed, mut whole) = (Line::NEW, false, !body.is_empty());
    for &byte in body {
        if byte == b'\n' {
            whole &= line.whole();
            listed |= line.same && line.counted;
            line = Line::NEW;
        } else {
            line = line.read(byte, suffix);
        }
    }
    if line.at > 0 {
        whole &= line.whole();
        listed |= line.same && line.counted;
    }
    match (whole, listed) {
        (false, _) => Corpus::Unread,
        (true, true) => Corpus::Breached,
        (true, false) => Corpus::Clear,
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub(super) matched: bool,
    pub(super) pair: bool,
    pub(super) step: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Write {
    Create,
    Replace,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Activate { pair: Write, step: Write },
    Reject,
}

const fn write(held: bool) -> Write {
    if held { Write::Replace } else { Write::Create }
}

pub(super) const fn decide(facts: &Facts) -> Verdict {
    if facts.matched {
        Verdict::Activate {
            pair: write(facts.pair),
            step: write(facts.step),
        }
    } else {
        Verdict::Reject
    }
}

#[cfg(test)]
mod tests {
    use super::{Corpus, Facts, SUFFIX, Verdict, Write, corpus, decide};

    const OURS: &[u8; SUFFIX] = b"003D68EB55068C33ACE09247EE4C639306B";
    const OTHER: &str = "0018A45C4D1DEF81644B54AB7F969B88D65";

    fn ours() -> String {
        String::from_utf8_lossy(OURS).into_owned()
    }

    #[test]
    fn a_range_lists_a_password_by_its_whole_suffix_and_a_count() {
        let ours = ours();
        let lower = ours.to_lowercase();
        let short = &ours[1..];
        let near = format!("{}C", &ours[..34]);
        for (body, says) in [
            (format!("{ours}:3"), Corpus::Breached),
            (format!("{lower}:3\n"), Corpus::Breached),
            (format!("{OTHER}:1\r\n{ours}:10\r\n"), Corpus::Breached),
            (format!("{ours}:10\r\n{OTHER}:1"), Corpus::Breached),
            (format!("{OTHER}:1\r\n"), Corpus::Clear),
            (format!("{OTHER}:1\n{near}:2"), Corpus::Clear),
            (format!("{ours}:0\r\n{OTHER}:4"), Corpus::Clear),
            (format!("{ours}:000"), Corpus::Clear),
            (String::new(), Corpus::Unread),
            ("\r\n".into(), Corpus::Unread),
            ("\n".into(), Corpus::Unread),
            ("<html>".into(), Corpus::Unread),
            (format!("{OTHER}:1\n\n{OTHER}:1"), Corpus::Unread),
            (OTHER.into(), Corpus::Unread),
            (format!("{OTHER}:"), Corpus::Unread),
            (format!("{OTHER}:\r\n"), Corpus::Unread),
            (format!("{OTHER};1"), Corpus::Unread),
            (format!("{OTHER}:1x"), Corpus::Unread),
            (format!("{OTHER}:1\r1"), Corpus::Unread),
            (format!("{OTHER}:1\r\r\n"), Corpus::Unread),
            (format!("{short}:3"), Corpus::Unread),
            (format!("{short}G:3"), Corpus::Unread),
            (format!("{ours}0:3"), Corpus::Unread),
            (format!("{ours}:3\n{OTHER}"), Corpus::Unread),
            (format!("{OTHER}\n{ours}:3"), Corpus::Unread),
        ] {
            assert_eq!(corpus(body.as_bytes(), OURS), says, "{body:?}");
        }
    }

    #[test]
    fn only_a_matched_code_activates_and_both_rows_are_replaced_together() {
        let on = |matched, pair, step| {
            decide(&Facts {
                matched,
                pair,
                step,
            })
        };
        for (pair, step) in [(false, false), (false, true), (true, false), (true, true)] {
            assert_eq!(on(false, pair, step), Verdict::Reject);
        }
        for (held, write) in [(false, Write::Create), (true, Write::Replace)] {
            for (other, beside) in [(false, Write::Create), (true, Write::Replace)] {
                let verdict = Verdict::Activate {
                    pair: write,
                    step: beside,
                };
                assert_eq!(on(true, held, other), verdict);
            }
        }
    }
}
