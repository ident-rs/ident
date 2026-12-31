use crate::common::Boxed;
use ident_base::{Row, UnixTime, Version};
use ident_factor::{
    Attempts, Backoff, Cap, Closed, ErrorKind, FreeAttempts, Record, Throttle, Wait,
};

fn out_of_range<T>(r: Result<T, ident_factor::Error>) -> bool {
    matches!(r, Err(e) if e.kind() == ErrorKind::OutOfRange)
}

const LAST: u64 = 10_000;

fn attempts(count: u32, last: u64) -> Result<Attempts, Boxed> {
    let bytes = [&[1, 0][..], &count.to_be_bytes(), &last.to_be_bytes()].concat();
    let Record::Attempts(a) = Record::decode(&bytes)? else {
        return Err("not an attempts row".into());
    };
    Ok(a)
}

fn reopens(
    free: FreeAttempts,
    wait: Wait,
    cap: Cap,
    count: u32,
) -> Result<Option<UnixTime>, Boxed> {
    let a = attempts(count, LAST)?;
    let t = Throttle::new(Backoff::new(free, wait, cap));
    Ok(
        t.check(Some(Row::new(&a, Version::new(1))), UnixTime::new(LAST))
            .err()
            .map(|closed| match closed {
                Closed::Wait(until) => until,
                _ => UnixTime::new(0),
            }),
    )
}

#[test]
fn policy_bounds() -> Result<(), Boxed> {
    assert!(out_of_range(FreeAttempts::new(0)));
    assert!(out_of_range(FreeAttempts::new(11)));
    assert!(out_of_range(Wait::new(0)));
    assert!(out_of_range(Wait::new(3_601)));
    assert!(out_of_range(Cap::new(3_599)));
    assert!(out_of_range(Cap::new(86_401)));
    let (wait, cap) = (Wait::new(60)?, Cap::new(3_600)?);
    for free in [1, 10] {
        let f = FreeAttempts::new(free)?;
        assert_eq!(reopens(f, wait, cap, free - 1)?, None, "{free} free");
        assert_eq!(
            reopens(f, wait, cap, free)?,
            Some(UnixTime::new(LAST + 60)),
            "{free} free"
        );
    }
    for secs in [1, 3_600] {
        assert_eq!(
            reopens(FreeAttempts::new(1)?, Wait::new(secs)?, cap, 1)?,
            Some(UnixTime::new(LAST + secs)),
            "wait {secs}"
        );
    }
    for secs in [3_600, 86_400] {
        assert_eq!(
            reopens(
                FreeAttempts::new(1)?,
                Wait::new(3_600)?,
                Cap::new(secs)?,
                40
            )?,
            Some(UnixTime::new(LAST + secs)),
            "cap {secs}"
        );
    }
    Ok(())
}

#[test]
fn no_row_permits() -> Result<(), ident_factor::Error> {
    let strict = Throttle::new(Backoff::new(
        FreeAttempts::new(1)?,
        Wait::new(1)?,
        Cap::new(3_600)?,
    ));
    for now in [0, 1, u64::MAX].map(UnixTime::new) {
        assert_eq!(strict.check(None, now).map(|p| p.clock_fault()), Ok(false));
    }
    Ok(())
}

#[test]
fn a_row_from_a_fast_clock_is_released() -> Result<(), Boxed> {
    let t = Throttle::new(Backoff::new(
        FreeAttempts::new(2)?,
        Wait::new(60)?,
        Cap::new(3_600)?,
    ));
    let now = 1_000u64;
    let at = |count: u32, last: u64| -> Result<Result<bool, Closed>, Boxed> {
        let a = attempts(count, last)?;
        let row = Row::new(&a, Version::new(7));
        Ok(t.check(Some(row), UnixTime::new(now))
            .map(|p| p.clock_fault()))
    };
    let wait = |until: u64| Err(Closed::Wait(UnixTime::new(until)));
    assert_eq!(at(9, now + 100 * 365 * 86_400)?, Ok(true));
    assert_eq!(at(9, now + 3_600)?, wait(now + 7_200));
    assert_eq!(at(9, now + 3_601)?, wait(now + 7_201));
    let day = now + 86_400;
    assert_eq!(at(9, day)?, wait(day + 3_600));
    assert_eq!(at(9, day + 1)?, Ok(true));
    assert_eq!(at(0, now)?, Ok(false));
    Ok(())
}
