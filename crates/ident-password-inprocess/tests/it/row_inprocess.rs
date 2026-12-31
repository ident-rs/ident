use crate::common;

use argon2::{
    Algorithm, Argon2, AssociatedData, KeyId, ParamsBuilder, PasswordHasher, PasswordVerifier,
    Version,
};
use common::{Mem, PEPPER_KEY, RETIRED_KEY, applied, pepper, peppers};
use ident_base::{Entropy, SecretBytes, UnixTime};
use ident_factor::{
    Cost, Digits, ErrorKind, Lanes, LoginMatch, Memory, OtpAlg, OtpCode, OtpKey, Passes, PepperId,
    Period, Phc, Rehash, Rejected, Skew, Totp, password_tag,
};
use ident_password_inprocess::{
    Error, Kept, Minimum, NewPassword, Password, Peppers, Presented, login_verify, password_hash,
    password_rehash,
};
use ident_testkit::seeded;

type Boxed = Box<dyn std::error::Error>;

const PASSWORD: &str = "correct horse battery";
const NOW: UnixTime = UnixTime::new(59);
/// RFC 6238 appendix B: the last six digits at time 59
const RIGHT: &str = "287082";

fn cost() -> Result<Cost, ident_factor::Error> {
    Cost::new(Memory::kib(7_168), Passes::new(5), Lanes::new(1))
}

fn kind<T>(r: Result<T, Error>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

fn independent(salt: &[u8], key: &[u8], id: Option<u8>) -> Result<String, Boxed> {
    let ids = id.map(|i| [i]);
    let params = ParamsBuilder::new()
        .m_cost(7_168)
        .t_cost(5)
        .p_cost(1)
        .output_len(32)
        .keyid(KeyId::new(ids.as_ref().map_or(&[][..], |i| &i[..]))?)
        .data(AssociatedData::new(&[])?)
        .build()?;
    Ok(
        Argon2::new_with_secret(key, Algorithm::Argon2id, Version::V0x13, params)?
            .hash_password_with_salt(PASSWORD.as_bytes(), salt)?
            .to_string(),
    )
}

fn hashed(under: &Peppers) -> Result<Phc, Boxed> {
    Ok(password_hash(
        &NewPassword::new(PASSWORD, Minimum::SingleFactor)?,
        cost()?,
        under,
        &mut seeded(1),
    )?)
}

fn login(
    stored: &Phc,
    (password, code): (&str, &str),
    under: &Peppers,
    wanted: Cost,
) -> Result<Result<LoginMatch, Rejected>, Boxed> {
    let mut store = Mem::new();
    let totp = Totp::new(
        OtpKey::import(b"12345678901234567890".to_vec())?,
        OtpAlg::Sha1,
        Digits::Six,
        Period::new(30)?,
        Skew::Exact,
    );
    let (password, code) = (Password::presented(password)?, OtpCode::parse(code)?);
    let kept = Kept {
        phc: stored,
        totp: &totp,
        last: None,
    };
    let pending = login_verify(
        common::permit(None, NOW).ok_or("permit")?,
        &Presented::new(&password, &code),
        kept,
        under,
        wanted,
        &mut seeded(4),
    )?;
    let receipt = applied(&mut store, pending.effect(), NOW).ok_or("apply")?;
    Ok(pending.settle(receipt)?)
}

fn unsupported_whatever_the_secrets(stored: &Phc) -> Result<(), Boxed> {
    for secrets in [
        (PASSWORD, RIGHT),
        ("correct horse batterz", RIGHT),
        (PASSWORD, "000000"),
        ("x", "000000"),
    ] {
        let Err(e) = login(stored, secrets, &peppers()?, cost()?) else {
            return Err("a verdict".into());
        };
        assert_eq!(
            e.downcast_ref::<Error>().map(Error::kind),
            Some(ErrorKind::Unsupported),
            "{secrets:?}"
        );
    }
    Ok(())
}

#[test]
fn new_password_lengths() {
    let make = |n: usize, c: char, m| NewPassword::new(&c.to_string().repeat(n), m);
    for (min, minimum) in [(15, Minimum::SingleFactor), (8, Minimum::MultiFactor)] {
        assert_eq!(
            kind(make(min - 1, 'a', minimum)),
            Some(ErrorKind::PasswordLength)
        );
        for n in min..=64 {
            assert_eq!(kind(make(n, 'a', minimum)), None);
        }
        assert_eq!(
            kind(make(min - 1, 'é', minimum)),
            Some(ErrorKind::PasswordLength)
        );
        assert_eq!(kind(make(min, 'é', minimum)), None);
    }
    let big = |n| make(n, 'a', Minimum::SingleFactor);
    assert_eq!(kind(big(4_096)), None);
    assert_eq!(kind(big(4_097)), Some(ErrorKind::TooLarge));
    assert_eq!(
        kind(NewPassword::new(&"é".repeat(2_049), Minimum::SingleFactor)),
        Some(ErrorKind::TooLarge)
    );
}

#[test]
fn presented_passwords() {
    assert_eq!(
        kind(Password::presented("")),
        Some(ErrorKind::PasswordLength)
    );
    assert_eq!(kind(Password::presented("x")), None);
    assert_eq!(kind(Password::presented(&"x".repeat(4_096))), None);
    assert_eq!(
        kind(Password::presented(&"x".repeat(4_097))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(Password::presented(&"é".repeat(2_049))),
        Some(ErrorKind::TooLarge)
    );
    let tag = |password: Vec<u8>| -> Result<(), Error> {
        let pepper = pepper(1, &PEPPER_KEY)?;
        password_tag(&SecretBytes::new(password), &[7; 16], cost()?, &pepper)?;
        Ok(())
    };
    assert_eq!(kind(tag(Vec::new())), Some(ErrorKind::PasswordLength));
    assert_eq!(kind(tag(vec![b'x'; 4_097])), Some(ErrorKind::TooLarge));
}

#[test]
fn ids_are_distinct_across_current_and_retired() -> Result<(), Boxed> {
    let make = |ids: &[u8]| -> Result<Option<ErrorKind>, Boxed> {
        let (first, rest) = ids.split_first().ok_or("ids")?;
        let retired = rest
            .iter()
            .map(|i| pepper(*i, &RETIRED_KEY))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(kind(Peppers::new(pepper(*first, &PEPPER_KEY)?, retired)))
    };
    assert_eq!(make(&[1])?, None);
    assert_eq!(make(&[1, 2, 3])?, None);
    assert_eq!(make(&[1, 1])?, Some(ErrorKind::OutOfRange));
    assert_eq!(make(&[1, 2, 1])?, Some(ErrorKind::OutOfRange));
    assert_eq!(make(&[1, 2, 3, 2])?, Some(ErrorKind::OutOfRange));
    assert_eq!(make(&[1, 2, 2])?, Some(ErrorKind::OutOfRange));
    Ok(())
}

#[test]
fn the_hash_is_argon2id_keyed_by_the_current_pepper() -> Result<(), Boxed> {
    let mut salt = [0; 16];
    seeded(1).fill(&mut salt);
    let made = hashed(&peppers()?)?;
    assert_eq!(
        made.as_str(),
        independent(&salt, &PEPPER_KEY, Some(1))?,
        "RFC 9106 section 3.1: K is the secret input, named by keyid"
    );
    assert_ne!(
        made.as_str(),
        independent(&salt, &RETIRED_KEY, Some(1))?,
        "another key makes another tag"
    );
    assert_ne!(made.as_str(), independent(&salt, &[], None)?);
    assert_eq!(made.pepper(), Some(PepperId::new(1)));
    let other = Peppers::new(pepper(2, &RETIRED_KEY)?, Vec::new())?;
    let under_other = hashed(&other)?;
    assert_eq!(
        under_other.as_str(),
        independent(&salt, &RETIRED_KEY, Some(2))?
    );
    assert_eq!(under_other.pepper(), Some(PepperId::new(2)));
    Ok(())
}

#[test]
fn a_hash_under_the_current_pepper_matches_and_stays() -> Result<(), Boxed> {
    let stored = hashed(&peppers()?)?;
    let hit = login(&stored, (PASSWORD, RIGHT), &peppers()?, cost()?)?;
    assert!(matches!(&hit, Ok(m) if matches!(m.password().rehash(), Rehash::Current)));
    assert!(matches!(
        login(
            &stored,
            ("correct horse batterz", RIGHT),
            &peppers()?,
            cost()?
        )?,
        Err(Rejected::Wrong)
    ));
    Ok(())
}

#[test]
fn the_same_id_with_another_key_is_wrong() -> Result<(), Boxed> {
    let stored = hashed(&peppers()?)?;
    let swapped = Peppers::new(pepper(1, &RETIRED_KEY)?, Vec::new())?;
    assert!(matches!(
        login(&stored, (PASSWORD, RIGHT), &swapped, cost()?)?,
        Err(Rejected::Wrong)
    ));
    Ok(())
}

#[test]
fn a_retired_pepper_still_verifies_and_the_hash_moves_to_the_current_one() -> Result<(), Boxed> {
    let old = Peppers::new(pepper(2, &RETIRED_KEY)?, Vec::new())?;
    let stored = hashed(&old)?;
    assert_eq!(stored.pepper(), Some(PepperId::new(2)));
    let wanted = Cost::new(Memory::kib(9_216), Passes::new(5), Lanes::new(1))?;
    for given in [cost()?, wanted] {
        let Ok(m) = login(&stored, (PASSWORD, RIGHT), &peppers()?, given)? else {
            return Err("rejected".into());
        };
        assert!(matches!(m.password().rehash(), Rehash::Behind(at) if *at == given));
    }
    let fresh = password_rehash(
        &Password::presented(PASSWORD)?,
        wanted,
        &peppers()?,
        &mut seeded(5),
    )?;
    assert!(
        fresh
            .as_str()
            .starts_with("$argon2id$v=19$m=9216,t=5,p=1,keyid=AQ$"),
        "{}",
        fresh.as_str()
    );
    assert_eq!(fresh.pepper(), Some(PepperId::new(1)));
    let current = Argon2::new_with_secret(
        &PEPPER_KEY,
        Algorithm::Argon2id,
        Version::V0x13,
        argon2::Params::default(),
    )?;
    assert_eq!(
        current.verify_password(PASSWORD.as_bytes(), fresh.as_str()),
        Ok(())
    );
    assert!(matches!(
        login(
            &stored,
            ("correct horse batterz", RIGHT),
            &peppers()?,
            wanted
        )?,
        Err(Rejected::Wrong)
    ));
    Ok(())
}

#[test]
fn a_hash_with_no_recipe_is_unsupported_whatever_the_secrets() -> Result<(), Boxed> {
    let mut salt = [0; 16];
    seeded(1).fill(&mut salt);
    let bare = Phc::parse(&independent(&salt, &[], None)?)?;
    assert_eq!(bare.pepper(), None);
    unsupported_whatever_the_secrets(&bare)
}

#[test]
fn a_pepper_not_held_is_an_error_whatever_the_secrets() -> Result<(), Boxed> {
    let third = Peppers::new(pepper(3, &PEPPER_KEY)?, Vec::new())?;
    unsupported_whatever_the_secrets(&hashed(&third)?)
}

#[test]
fn debug_names_the_type_only() -> Result<(), Boxed> {
    let new = NewPassword::new("a password of length", Minimum::SingleFactor)?;
    assert_eq!(format!("{new:?}"), "NewPassword { .. }");
    assert_eq!(
        format!("{:?}", Password::presented("secret")?),
        "Password { .. }"
    );
    assert_eq!(format!("{:?}", peppers()?), "Peppers { .. }");
    Ok(())
}
