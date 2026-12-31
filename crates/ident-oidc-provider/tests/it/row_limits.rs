use ident_oidc_provider::{
    ErrorKind, Lifetimes, LifetimesBuilder, MAX_CODE_SECS, MAX_DEVICE_SECS, MAX_MACHINE_TOKEN_SECS,
    MAX_REFRESH_SECS, MAX_TICKET_SECS, MAX_TOKEN_SECS,
};

fn full() -> LifetimesBuilder {
    Lifetimes::builder()
        .code(60)
        .access_token(3_600)
        .id_token(600)
        .ticket(300)
        .refresh(86_400)
        .machine_token(240)
        .device_code(900)
}

fn kind(b: LifetimesBuilder) -> Result<Lifetimes, ErrorKind> {
    b.build().map_err(|e| e.kind())
}

#[test]
fn a_complete_set_reads_back() -> Result<(), ErrorKind> {
    let l = kind(full())?;
    assert_eq!(
        (
            l.code(),
            l.access_token(),
            l.id_token(),
            l.ticket(),
            l.refresh(),
            l.machine_token(),
            l.device_code()
        ),
        (60, 3_600, 600, 300, 86_400, 240, 900)
    );
    Ok(())
}

#[test]
fn each_unset_lifetime_is_missing() {
    let none = Lifetimes::builder().machine_token(1).device_code(1);
    assert_eq!(
        kind(none.access_token(1).id_token(1).ticket(1).refresh(1)),
        Err(ErrorKind::Missing)
    );
    assert_eq!(
        kind(none.code(1).id_token(1).ticket(1).refresh(1)),
        Err(ErrorKind::Missing)
    );
    assert_eq!(
        kind(none.code(1).access_token(1).ticket(1).refresh(1)),
        Err(ErrorKind::Missing)
    );
    assert_eq!(
        kind(none.code(1).access_token(1).id_token(1).refresh(1)),
        Err(ErrorKind::Missing)
    );
    assert_eq!(
        kind(none.code(1).access_token(1).id_token(1).ticket(1)),
        Err(ErrorKind::Missing)
    );
    let five = Lifetimes::builder().code(1).access_token(1).id_token(1);
    let rest = five.ticket(1).refresh(1);
    assert_eq!(kind(rest.machine_token(1)), Err(ErrorKind::Missing));
    assert_eq!(kind(rest.device_code(1)), Err(ErrorKind::Missing));
    let all = kind(rest.machine_token(1).device_code(1));
    assert_eq!(
        all.map(|l| (l.machine_token(), l.device_code())),
        Ok((1, 1))
    );
}

#[test]
fn zero_is_malformed_and_each_bound_is_inclusive() {
    type Set = fn(LifetimesBuilder, u64) -> LifetimesBuilder;
    type Get = fn(&Lifetimes) -> u64;
    assert_eq!(MAX_MACHINE_TOKEN_SECS, 300);
    let each: [(Set, Get, u64); 7] = [
        (LifetimesBuilder::code, Lifetimes::code, MAX_CODE_SECS),
        (
            LifetimesBuilder::access_token,
            Lifetimes::access_token,
            MAX_TOKEN_SECS,
        ),
        (
            LifetimesBuilder::id_token,
            Lifetimes::id_token,
            MAX_TOKEN_SECS,
        ),
        (LifetimesBuilder::ticket, Lifetimes::ticket, MAX_TICKET_SECS),
        (
            LifetimesBuilder::refresh,
            Lifetimes::refresh,
            MAX_REFRESH_SECS,
        ),
        (
            LifetimesBuilder::machine_token,
            Lifetimes::machine_token,
            MAX_MACHINE_TOKEN_SECS,
        ),
        (
            LifetimesBuilder::device_code,
            Lifetimes::device_code,
            MAX_DEVICE_SECS,
        ),
    ];
    for (row, (set, get, bound)) in each.into_iter().enumerate() {
        let built = |secs: u64| kind(set(full(), secs)).map(|l| get(&l));
        assert_eq!(built(0), Err(ErrorKind::Malformed), "row {row}");
        assert_eq!(built(bound), Ok(bound), "row {row}");
        assert_eq!(built(bound + 1), Err(ErrorKind::TooLarge), "row {row}");
    }
}
