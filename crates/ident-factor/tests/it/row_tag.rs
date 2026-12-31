//! The expected tags are node's `crypto.argon2Sync`, not this crate's.
use crate::common;

use argon2::{Algorithm, Argon2, AssociatedData, KeyId, ParamsBuilder, PasswordHasher, Version};
use common::{
    Boxed, Mem, PEPPER_KEY, RETIRED_KEY, applied, attempts_row, cost, count, last, pepper, permit,
    seed_step, seen, step_record, stored,
};
use ident_base::{Entropy, Secret, SecretBytes, UnixTime};
use ident_expose::Expose as _;
use ident_factor::{
    Cost, Digits, Error, ErrorKind, Held, Key, LoginMatch, NewHash, OtpAlg, OtpCode, OtpKey,
    Pepper, PepperId, Period, Phc, Rehash, Rejected, Skew, Totp, login_settle, password_tag,
};
use ident_testkit::seeded;

const PASSWORD: &str = "correct horse battery staple";
const NOW: UnixTime = UnixTime::new(59);
/// RFC 6238 appendix B: the last six digits at time 59
const RIGHT: &str = "287082";
const TAG: [u8; 32] = [0xa5; 32];
const CURRENT: PepperId = PepperId::new(1);

fn cheap() -> Result<Cost, Error> {
    cost(7_168, 5, 1)
}

fn secret(password: &str) -> SecretBytes {
    SecretBytes::new(password.as_bytes().to_vec())
}

fn totp() -> Result<Totp, Boxed> {
    Ok(Totp::new(
        OtpKey::import(b"12345678901234567890".to_vec())?,
        OtpAlg::Sha1,
        Digits::Six,
        Period::new(30)?,
        Skew::Exact,
    ))
}

fn made(cost: Cost, pepper: PepperId) -> Result<Phc, Error> {
    NewHash::draw(cost, pepper, &mut seeded(1)).phc(&Secret::new(TAG))
}

fn settle(
    store: &mut Mem,
    phc: &Phc,
    tag: [u8; 32],
    code: &str,
    cost: Cost,
) -> Result<Result<LoginMatch, Rejected>, Boxed> {
    let (attempts, step) = (attempts_row(store), last(store));
    let permit = permit(attempts.as_ref().map(seen), NOW).ok_or("permit")?;
    let totp = totp()?;
    let pending = login_settle(
        permit,
        &Secret::new(tag),
        &OtpCode::parse(code)?,
        &Held::new(phc, &totp, step.as_ref().map(seen)),
        cost,
        CURRENT,
        &mut seeded(100 + u64::from(count(store).unwrap_or(0))),
    )?;
    let receipt = applied(store, pending.effect(), NOW).ok_or("apply")?;
    Ok(pending.settle(receipt)?)
}

fn step_row(store: &mut Mem) -> Option<Vec<u8>> {
    stored(store, Key::TotpStep).map(|r| r.record().encode())
}

fn flipped(at: usize) -> [u8; 32] {
    let mut tag = TAG;
    if let Some(byte) = tag.get_mut(at) {
        *byte ^= 1;
    }
    tag
}

type Written = (Vec<Key>, Vec<(Key, Vec<u8>, bool)>, usize);

fn written(
    phc: &Phc,
    tag: [u8; 32],
    code: &str,
    before: Option<u64>,
) -> Result<(Result<u64, Rejected>, Written), Boxed> {
    let mut store = Mem::new();
    if let Some(step) = before {
        seed_step(&mut store, &mut seeded(2), step).ok_or("seed")?;
    }
    let (step, totp) = (last(&mut store), totp()?);
    let pending = login_settle(
        permit(None, NOW).ok_or("permit")?,
        &Secret::new(tag),
        &OtpCode::parse(code)?,
        &Held::new(phc, &totp, step.as_ref().map(seen)),
        cheap()?,
        CURRENT,
        &mut seeded(3),
    )?;
    let effect = pending.effect();
    let shape = (
        effect.guards().map(|g| **g.key()).collect(),
        effect
            .puts()
            .map(|(k, r, x)| (*k, r.encode(), x.is_none()))
            .collect(),
        effect.deletes().count(),
    );
    let receipt = applied(&mut store, effect, NOW).ok_or("apply")?;
    Ok((pending.settle(receipt)?.map(|m| m.otp().step()), shape))
}

const COUNTED: [u8; 14] = [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 59];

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

#[test]
fn a_tag_is_the_password_salt_cost_and_pepper_and_needs_no_permit() -> Result<(), Boxed> {
    let base = (PASSWORD, 7, (12_288, 3, 2), 0x50);
    for ((password, salt, (kib, passes, lanes), key), tag) in [
        (
            (PASSWORD, 7, (65_536, 3, 4), 0x50),
            "afe1380479b8977a09dd07bd7de43487a5ffaeb3aeb3328b9bfc5b1e360207cd",
        ),
        (
            base,
            "76508fa374e1148c1bf91aad0cab279d8f00b0136a174c2d08cbc741429784ea",
        ),
        (
            ("correct horse battery stapld", 7, (12_288, 3, 2), 0x50),
            "7dba0ad412f3f2dfb10f3929a79812921fd8b8e6c0c97d5e58a8c1bb8bd727ab",
        ),
        (
            (PASSWORD, 8, (12_288, 3, 2), 0x50),
            "edc859c61a5f8e5e2a77b4143b6827fa2bd23c29defb95fdd7934dd85f66cdc2",
        ),
        (
            (PASSWORD, 7, (12_296, 3, 2), 0x50),
            "7dc6207615075c07b458ce61f5fb305a417544c1b81f47fe20997200b716462d",
        ),
        (
            (PASSWORD, 7, (12_288, 4, 2), 0x50),
            "fc02110b5c96aca1f1b959b28122aad51f3dc420d04a08fd1d84b21603c226e2",
        ),
        (
            (PASSWORD, 7, (12_288, 3, 3), 0x50),
            "b7c950f8c8d89d390ba67a9f88a0a30e9a76e00496cd65116f12e341f7aa72a5",
        ),
        (
            (PASSWORD, 7, (12_288, 3, 2), 0x51),
            "f649af873777f89060ee8c36f63bf7fe796df7043e585268529b93fdd2082034",
        ),
    ] {
        let pepper = Pepper::new(PepperId::new(3), vec![key; 32])?;
        let computed = password_tag(
            &secret(password),
            &[salt; 16],
            cost(kib, passes, lanes)?,
            &pepper,
        )?;
        assert_eq!(computed.expose().to_vec(), ident_testkit::unhex(tag));
    }
    Ok(())
}

#[test]
fn a_password_of_no_byte_or_too_many_has_no_tag() -> Result<(), Boxed> {
    let pepper = pepper(1, &PEPPER_KEY)?;
    let tag = |bytes: Vec<u8>| {
        password_tag(&SecretBytes::new(bytes), &[7; 16], cheap()?, &pepper).map(drop)
    };
    let kind = |bytes| tag(bytes).err().map(|e| e.kind());
    assert_eq!(kind(vec![]), Some(ErrorKind::PasswordLength));
    assert_eq!(kind(vec![0xff]), None);
    assert_eq!(kind(vec![b'x'; 4_096]), None);
    assert_eq!(kind(vec![b'x'; 4_097]), Some(ErrorKind::TooLarge));
    for (last, tag) in [
        (
            b'a',
            "b872470578c4e8ed6fd9d25c17d56167c7b1efff237940af9e99426e55530615",
        ),
        (
            b'b',
            "73a2da52591dbdbda3007527ea5cfc9a3e2835c0c0c2dcd780446051ea2831c2",
        ),
    ] {
        let password = SecretBytes::new([vec![b'a'; 4_095], vec![last]].concat());
        let computed = password_tag(&password, &[7; 16], cheap()?, &pepper)?;
        assert_eq!(computed.expose().to_vec(), ident_testkit::unhex(tag));
    }
    Ok(())
}

#[test]
fn a_login_is_settled_from_a_tag_and_no_hash_is_computed() -> Result<(), Boxed> {
    let (mut store, phc) = (Mem::new(), made(cheap()?, CURRENT)?);
    let Ok(m) = settle(&mut store, &phc, TAG, RIGHT, cheap()?)? else {
        return Err("rejected".into());
    };
    assert_eq!(m.otp().step(), 1);
    assert!(matches!(m.password().rehash(), Rehash::Current));
    assert_eq!(step_row(&mut store), step_record(1).map(|r| r.encode()));
    assert_eq!(count(&mut store), Some(1));
    Ok(())
}

#[test]
fn every_other_tag_or_code_is_wrong_counts_once_and_leaves_the_step() -> Result<(), Boxed> {
    let phc = made(cheap()?, CURRENT)?;
    let short = Phc::parse(
        "$argon2id$v=19$m=7168,t=5,p=1,keyid=AQ$BwcHBwcHBwcHBwcHBwcHBw$paWlpaWlpaWlpaWlpaWlpQ",
    )?;
    let mut cases: Vec<_> = (0..32).map(|at| (&phc, flipped(at), RIGHT, None)).collect();
    cases.extend([
        (&phc, TAG, "000000", None),
        (&phc, flipped(0), "000000", None),
        // RFC 6238 section 5.2
        (&phc, TAG, RIGHT, Some(1)),
        (&phc, TAG, RIGHT, Some(5)),
        (&phc, TAG, "000000", Some(0)),
        (&phc, flipped(0), RIGHT, Some(0)),
        (&short, TAG, RIGHT, None),
    ]);
    for (phc, tag, code, before) in cases {
        let mut store = Mem::new();
        if let Some(step) = before {
            seed_step(&mut store, &mut seeded(2), step).ok_or("seed")?;
        }
        for attempt in 1..=2 {
            let verdict = settle(&mut store, phc, tag, code, cheap()?)?;
            assert_eq!(verdict.err(), Some(Rejected::Wrong), "{code} {before:?}");
            assert_eq!(count(&mut store), Some(attempt), "{code} {before:?}");
        }
        assert_eq!(
            step_row(&mut store),
            before.and_then(step_record).map(|r| r.encode())
        );
    }
    Ok(())
}

#[test]
fn a_wrong_tag_and_a_wrong_code_leave_the_same_effect() -> Result<(), Boxed> {
    let phc = made(cheap()?, CURRENT)?;
    let refused = (
        Err(Rejected::Wrong),
        (
            vec![Key::Attempts, Key::TotpStep],
            vec![(Key::Attempts, COUNTED.to_vec(), true)],
            0,
        ),
    );
    for before in [Some(0), None] {
        assert_eq!(written(&phc, flipped(0), RIGHT, before)?, refused);
        assert_eq!(written(&phc, TAG, "000000", before)?, refused);
    }
    Ok(())
}

#[test]
fn a_match_moves_a_stored_step_and_guards_both_rows() -> Result<(), Boxed> {
    let phc = made(cheap()?, CURRENT)?;
    let puts = vec![
        (Key::Attempts, COUNTED.to_vec(), true),
        (Key::TotpStep, vec![1, 1, 0, 0, 0, 0, 0, 0, 0, 1], true),
    ];
    let guards = vec![Key::Attempts, Key::TotpStep];
    assert_eq!(
        written(&phc, TAG, RIGHT, Some(0))?,
        (Ok(1), (guards, puts, 0))
    );
    Ok(())
}

#[test]
fn one_counter_across_the_pair() -> Result<(), Boxed> {
    let (mut store, phc) = (Mem::new(), made(cheap()?, CURRENT)?);
    for (tag, code, counted) in [
        (TAG, "000000", 1),
        (flipped(0), RIGHT, 2),
        (TAG, "111111", 3),
    ] {
        let verdict = settle(&mut store, &phc, tag, code, cheap()?)?;
        assert_eq!(verdict.err(), Some(Rejected::Wrong));
        assert_eq!(count(&mut store), Some(counted));
    }
    assert_eq!(step_row(&mut store), None);
    let Ok(m) = settle(&mut store, &phc, TAG, RIGHT, cheap()?)? else {
        return Err("rejected".into());
    };
    assert_eq!(m.otp().step(), 1);
    assert_eq!(count(&mut store), Some(4));
    Ok(())
}

#[test]
fn a_match_behind_says_at_what_cost_to_hash_again() -> Result<(), Boxed> {
    let wanted = cost(12_288, 3, 2)?;
    for (stored, pepper, again) in [
        (wanted, CURRENT, None),
        (cost(12_289, 4, 3)?, CURRENT, None),
        (wanted, PepperId::new(2), Some((12_288, 3, 2))),
        (cost(7_168, 5, 1)?, CURRENT, Some((12_288, 5, 2))),
        (cost(47_104, 1, 2)?, CURRENT, Some((47_104, 3, 2))),
    ] {
        let phc = made(stored, pepper)?;
        let Ok(m) = settle(&mut Mem::new(), &phc, TAG, RIGHT, wanted)? else {
            return Err("rejected".into());
        };
        let found = match m.password().rehash() {
            Rehash::Current => None,
            Rehash::Behind(at) => Some((at.memory_kib(), at.passes(), at.lanes())),
            _ => return Err("a hash was computed".into()),
        };
        assert_eq!(found, again);
        let mut store = Mem::new();
        let verdict = settle(&mut store, &phc, flipped(0), RIGHT, wanted)?;
        assert_eq!(verdict.err(), Some(Rejected::Wrong));
        assert_eq!((count(&mut store), step_row(&mut store)), (Some(1), None));
    }
    let short = Phc::parse(
        "$argon2id$v=19$m=12288,t=3,p=2,keyid=AQ$BwcHBwcHBwcHBwcHBwcH$paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU",
    )?;
    let Ok(m) = settle(&mut Mem::new(), &short, TAG, RIGHT, wanted)? else {
        return Err("rejected".into());
    };
    assert!(matches!(m.password().rehash(), Rehash::Behind(at) if *at == wanted));
    Ok(())
}

#[test]
fn a_new_hash_is_the_text_argon2_itself_writes() -> Result<(), Boxed> {
    let mut e = seeded(1);
    let (new, next) = (
        NewHash::draw(cheap()?, CURRENT, &mut e),
        NewHash::draw(cheap()?, CURRENT, &mut e),
    );
    let mut salt = [0; 16];
    seeded(1).fill(&mut salt);
    let recipe = *new.recipe();
    assert_eq!(recipe.salt(), &salt);
    assert_ne!(next.recipe().salt(), &salt);
    assert_eq!((recipe.cost(), recipe.pepper()), (cheap()?, CURRENT));
    let tag = |key: &[u8; 32]| password_tag(&secret(PASSWORD), &salt, cheap()?, &pepper(1, key)?);
    let phc = new.phc(&tag(&PEPPER_KEY)?)?;
    assert_eq!(
        phc.as_str(),
        independent(&salt, &PEPPER_KEY, Some(1))?,
        "RFC 9106 section 3.1: K is the secret input, named by keyid"
    );
    assert_ne!(
        phc.as_str(),
        independent(&salt, &RETIRED_KEY, Some(1))?,
        "another key makes another tag"
    );
    assert_ne!(phc.as_str(), independent(&salt, &[], None)?);
    let other = NewHash::draw(cheap()?, PepperId::new(2), &mut seeded(1));
    assert_eq!(
        other.phc(&tag(&RETIRED_KEY)?)?.as_str(),
        independent(&salt, &RETIRED_KEY, Some(2))?
    );
    assert_eq!(phc.pepper(), Some(CURRENT));
    assert_eq!(phc.recipe(), Some(recipe));
    let read = Phc::parse(phc.as_str())?;
    assert_eq!((read.as_str(), read.recipe()), (phc.as_str(), Some(recipe)));
    let shown = format!("{recipe:?}");
    assert_eq!(
        shown,
        "Recipe { cost: Cost { memory: Memory(7168), passes: Passes(5), lanes: Lanes(1) }, pepper: PepperId(1), .. }"
    );
    Ok(())
}

#[test]
fn a_hash_no_tag_is_made_for_has_no_recipe() -> Result<(), Boxed> {
    let (salt, tag) = (
        "BwcHBwcHBwcHBwcHBwcHBw",
        "paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaU",
    );
    let asked = |params: &str, salt: &str, tag: &str| -> Result<bool, Error> {
        let text = format!("$argon2id$v=19${params}${salt}${tag}");
        Ok(Phc::parse(&text)?.recipe().is_some())
    };
    assert!(asked("m=7168,t=5,p=1,keyid=AQ", salt, tag)?);
    assert!(!asked("m=7168,t=5,p=1", salt, tag)?);
    assert!(!asked("m=7167,t=5,p=1,keyid=AQ", salt, tag)?);
    assert!(!asked(
        "m=7168,t=5,p=1,keyid=AQ",
        "BwcHBwcHBwcHBwcHBwcH",
        tag
    )?);
    assert!(!asked(
        "m=7168,t=5,p=1,keyid=AQ",
        "BwcHBwcHBwcHBwcHBwcHBwc",
        tag
    )?);
    let short = "paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpQ";
    let long = "paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWl";
    assert!(!asked("m=7168,t=5,p=1,keyid=AQ", salt, short)?);
    assert!(!asked("m=7168,t=5,p=1,keyid=AQ", salt, long)?);
    Ok(())
}
