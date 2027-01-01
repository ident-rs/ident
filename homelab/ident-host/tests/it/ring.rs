use crate::common;

use common::ring::{access as ra, es, id_token as ri, jwk, jwk_text, rsa_jwk, wrapped};
use common::ring::{head_key, loads, row_of};
use common::{Check, Keyed, Mem, Object0, Script, T0, address, at, block_on, keyed, ok};
use ident_accounts::KeyVersion;
use ident_base::{Effect, Entropy, Failure, Guard, MAX_RECORD_BYTES, Slot, Store, Version};
use ident_host::{
    Asked, Change, CustodyError, Generated, KeyCustody, Object, ProviderKey, RETIRE_AFTER_SECS,
    ROTATE_SECS, Ring, RingEntry, RingError, RingKey, RpcError, Run, RunError, Shell, SoftCustody,
    WrappedKey, public_metadata, run_schedule,
};
use ident_jose::{AnyVerifyKey, ErrorKind as Refused, Jwk, JwkEntry, JwkSet, Jws, Kid};
use ident_oidc_provider::{
    EMERGENCY_LEAD_SECS, ErrorKind, IssuerUrl, KeyLead, KeyPurpose, Lifetimes, LogoutNotice,
    Outcome, Provider, STANDARD_LEAD_SECS, SigningKeys, TokenAlg, drive,
};
use ident_testkit::vectors::Vector;
use ident_testkit::{MemStore, seeded, vector};
use serde::Deserialize;

fn entry_key(entry: &RingEntry) -> ProviderKey {
    ProviderKey::Ring(RingKey::Entry(entry.kid().clone()))
}

fn head_of(entries: &[&RingEntry]) -> Result<Vec<u8>, String> {
    let mut out = vec![
        0x01,
        u8::try_from(entries.len()).map_err(|e| e.to_string())?,
    ];
    for entry in entries {
        let text = entry.kid().as_str().as_bytes();
        out.extend_from_slice(
            &u16::try_from(text.len())
                .map_err(|e| e.to_string())?
                .to_be_bytes(),
        );
        out.extend_from_slice(text);
    }
    Ok(out)
}

fn seed(mem: &Mem, head: Vec<u8>, rows: Vec<(ProviderKey, Vec<u8>)>) -> Check {
    let mut builder =
        Effect::<ProviderKey, Vec<u8>>::builder(&mut seeded(1)).create(head_key(), head, None);
    for (key, bytes) in rows {
        builder = builder.create(key, bytes, None);
    }
    let effect = ok(builder.build())?;
    ok(ok(mem.store.borrow_mut().apply(&effect, at(T0)))?)?;
    Ok(())
}

fn seeded_with(entries: &[&RingEntry]) -> Result<Mem, String> {
    let mem = Mem::new();
    let ring = ok(Ring::new(
        1,
        entries.iter().map(|entry| (*entry).clone()).collect(),
    ))?;
    let mut rows = Vec::new();
    for entry in entries {
        rows.push((entry_key(entry), ok(entry.encode())?));
    }
    seed(&mem, ring.head_row(), rows)?;
    Ok(mem)
}

fn head_version(mem: &Mem) -> Result<u64, String> {
    Ok(row_of(&mut mem.store.borrow_mut(), &head_key())?
        .version()
        .get())
}

fn read(mem: &Mem) -> Result<Result<Option<Ring>, RingError>, String> {
    block_on(Ring::read(mem, mem.clock()))
}

fn length_bytes(text: &str) -> Result<[u8; 2], String> {
    Ok(u16::try_from(text.len())
        .map_err(|e| e.to_string())?
        .to_be_bytes())
}

fn with_byte(row: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut out = row.to_vec();
    if let Some(byte) = out.get_mut(at) {
        *byte = value;
    }
    out
}

#[test]
fn an_entry_row_is_its_parts_in_order() -> Check {
    let key = jwk(1)?;
    let wrapped_key = WrappedKey::new(KeyVersion::new(0x0102_0304), [0xA5; 12], vec![0xC3; 48]);
    let entry = ok(RingEntry::new(
        Generated::new(key.clone(), wrapped_key),
        KeyPurpose::AccessToken,
        TokenAlg::Es256,
        KeyLead::Emergency,
        at(0x0102_0304_0506_0708),
    ))?;
    let mut want = vec![0x01, 0x02, 0x02];
    want.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    want.extend_from_slice(&[1, 2, 3, 4]);
    want.extend_from_slice(&[0xA5; 12]);
    want.extend_from_slice(&[0x00, 0x30]);
    want.extend_from_slice(&[0xC3; 48]);
    want.extend_from_slice(&ok(serde_json::to_vec(&key))?);
    assert_eq!(entry.encode(), Ok(want.clone()));
    assert_eq!(
        want.get(77..),
        Some(ok(serde_json::to_vec(&key))?.as_slice())
    );
    let back = ok(RingEntry::decode(&want))?;
    assert_eq!(back, entry);
    assert_eq!(back.kid(), entry.kid());
    assert_eq!(back.purpose(), KeyPurpose::AccessToken);
    assert_eq!(back.alg(), TokenAlg::Es256);
    assert_eq!(back.kek(), KeyVersion::new(0x0102_0304));
    assert_eq!(back.wrapped(), entry.wrapped());
    let id = ri()?;
    let row = ok(id.encode())?;
    assert_eq!(row.get(..3), Some([0x01, 0x01, 0x01].as_slice()));
    let again = ok(RingEntry::decode(&row))?;
    assert_eq!(again, id);
    assert_eq!(again.alg(), TokenAlg::Rs256);
    for (len, want_length) in [(65_535, [0xFF, 0xFF]), (65_536, [0x00, 0x00])] {
        let long = ok(RingEntry::new(
            Generated::new(
                jwk(2)?,
                WrappedKey::new(KeyVersion::new(1), [0; 12], vec![0xC3; len]),
            ),
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            KeyLead::Standard,
            at(1),
        ))?;
        match long.encode() {
            Ok(bytes) => {
                assert_eq!(len, 65_535);
                assert_eq!(bytes.get(27..29), Some(want_length.as_slice()));
                assert_eq!(RingEntry::decode(&bytes), Ok(long));
            }
            Err(error) => {
                assert_eq!(len, 65_536);
                assert_eq!(error, RingError::Row);
            }
        }
    }
    Ok(())
}

#[test]
fn only_the_bytes_an_entry_writes_are_an_entry() -> Check {
    let entry = es(1)?;
    let row = ok(entry.encode())?;
    for n in 0..row.len() {
        assert_eq!(
            RingEntry::decode(row.get(..n).ok_or("past the row")?),
            Err(RingError::Row),
            "a row cut at {n}"
        );
    }
    let mut spaced = row.clone();
    spaced.push(b' ');
    let mut nul = row.clone();
    nul.push(0x00);
    for bad in [spaced, nul] {
        assert_eq!(RingEntry::decode(&bad), Err(RingError::Row));
    }
    for (at, value) in [
        (0, 0x00),
        (0, 0x02),
        (1, 0x00),
        (1, 0x03),
        (2, 0x00),
        (2, 0x03),
    ] {
        assert_eq!(
            RingEntry::decode(&with_byte(&row, at, value)),
            Err(RingError::Row),
            "byte {at} set to {value}"
        );
    }
    let long = with_byte(&with_byte(&row, 27, 0x00), 28, 0x31);
    assert_eq!(RingEntry::decode(&long), Err(RingError::Row));
    let head = row.get(..77).ok_or("a short row")?;
    let written = ok(serde_json::to_vec(&jwk(1)?))?;
    let other = jwk_text(1, Some(entry.kid().as_str()), "sig")?;
    assert_ne!(written, other.as_bytes());
    let enc = String::from_utf8(written.clone())
        .map_err(|e| e.to_string())?
        .replace(r#""use":"sig""#, r#""use":"enc""#);
    assert_ne!(enc.as_bytes(), written);
    for text in [other.as_bytes(), b"{}".as_slice(), enc.as_bytes()] {
        let mut changed = head.to_vec();
        changed.extend_from_slice(text);
        assert_eq!(
            RingEntry::decode(&changed),
            Err(RingError::Row),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    assert_eq!(RingEntry::decode(&row), Ok(entry));
    Ok(())
}

#[test]
fn a_head_row_lists_its_kids_in_ring_order() -> Check {
    assert_eq!(ok(Ring::new(7, vec![]))?.head_row(), vec![0x01, 0x00]);
    let (e2, a) = (es(2)?, ra()?);
    for (first, second) in [(&e2, &a), (&a, &e2)] {
        let mut want = vec![0x01, 0x02];
        for entry in [first, second] {
            want.extend_from_slice(&length_bytes(entry.kid().as_str())?);
            want.extend_from_slice(entry.kid().as_str().as_bytes());
        }
        let ring = ok(Ring::new(7, vec![first.clone(), second.clone()]))?;
        assert_eq!(ring.head_row(), want);
    }
    Ok(())
}

#[test]
fn the_ring_is_read_from_its_rows() -> Check {
    let mem = Mem::new();
    assert_eq!(read(&mem)?, Ok(None));
    assert_eq!(mem.calls(), loads(1));
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    seed_extra(&mem, &e2)?;
    let version = head_version(&mem)?;
    let want = ok(Ring::new(version, vec![a.clone(), i.clone(), e1.clone()]))?;
    let got = read(&mem)?;
    assert_eq!(got, Ok(Some(want.clone())));
    let ring = ok(got)?.ok_or("no ring")?;
    assert_eq!(ring.entries(), [a, i, e1].as_slice());
    assert_eq!(ring.head(), version);
    assert_eq!(mem.calls(), loads(2));
    let empty = Mem::new();
    seed(&empty, vec![0x01, 0x00], vec![])?;
    let version = head_version(&empty)?;
    assert_eq!(read(&empty)?, Ok(Some(ok(Ring::new(version, vec![]))?)));
    assert_eq!(empty.calls(), loads(2));
    Ok(())
}

fn seed_extra(mem: &Mem, entry: &RingEntry) -> Check {
    let effect = Effect::<ProviderKey, Vec<u8>>::created(
        &mut seeded(2),
        entry_key(entry),
        ok(entry.encode())?,
        None,
    );
    ok(ok(mem.store.borrow_mut().apply(&effect, at(T0)))?)?;
    Ok(())
}

fn refused(head: Vec<u8>, rows: Vec<(ProviderKey, Vec<u8>)>, what: &str) -> Check {
    let mem = Mem::new();
    seed(&mem, head, rows)?;
    assert_eq!(read(&mem)?, Err(RingError::Row), "{what}");
    Ok(())
}

#[test]
fn a_listed_kid_without_its_row_is_no_ring() -> Check {
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    let trio = head_of(&[&a, &i, &e1])?;
    let rows_of = |entries: &[&RingEntry]| -> Result<Vec<(ProviderKey, Vec<u8>)>, String> {
        let mut rows = Vec::new();
        for entry in entries {
            rows.push((entry_key(entry), ok(entry.encode())?));
        }
        Ok(rows)
    };
    let mut two = rows_of(&[&a, &i])?;
    refused(trio.clone(), two.clone(), "E1 has no row")?;
    two.push((entry_key(&e1), ok(e2.encode())?));
    refused(trio.clone(), two.clone(), "E1 holds E2's row")?;
    two.pop();
    two.push((entry_key(&e1), vec![0x01]));
    refused(trio.clone(), two.clone(), "E1 holds one byte")?;
    two.pop();
    let mut long = ok(e1.encode())?;
    long.push(0x00);
    two.push((entry_key(&e1), long));
    refused(trio.clone(), two, "E1's row and a byte")?;
    refused(head_of(&[&e1, &e1])?, rows_of(&[&e1])?, "a kid twice")?;
    refused(
        with_byte(&head_of(&[&e1])?, 1, 0x02),
        rows_of(&[&e1])?,
        "a count of two over one kid",
    )?;
    let mut trailing = head_of(&[&a])?;
    trailing.push(0x00);
    refused(trailing, rows_of(&[&a])?, "a byte after the last kid")?;
    refused(
        with_byte(&head_of(&[&a])?, 0, 0x02),
        rows_of(&[&a])?,
        "another format byte",
    )?;
    refused(
        vec![0x01, 0x01, 0x00, 0x02, 0xFF, 0xFE],
        vec![],
        "a kid of no text",
    )?;
    let mut many = Vec::new();
    for seed in 1..=25 {
        many.push(es(seed)?);
    }
    let all: Vec<&RingEntry> = many.iter().collect();
    refused(head_of(&all)?, rows_of(&all)?, "25 kids")?;
    let fewer: Vec<&RingEntry> = many.iter().take(24).collect();
    let mem = Mem::new();
    seed(&mem, head_of(&fewer)?, rows_of(&fewer)?)?;
    assert_eq!(ok(read(&mem)?)?.map(|ring| ring.entries().len()), Some(24));
    let good = Mem::new();
    seed(&good, trio, rows_of(&[&a, &i, &e1])?)?;
    assert_eq!(ok(read(&good)?)?.map(|ring| ring.entries().len()), Some(3));
    Ok(())
}

fn rewrite_head(bytes: Vec<u8>) -> Script {
    Script::Hook(Box::new(move |store: &mut Object0| {
        let row = row_of(store, &head_key())?;
        let effect = Effect::<ProviderKey, Vec<u8>>::updated(
            &mut seeded(900),
            head_key(),
            &row,
            bytes,
            None,
        );
        ok(ok(store.apply(&effect, at(T0)))?)?;
        Ok(())
    }))
}

#[test]
fn a_head_that_moves_between_the_loads_is_no_ring() -> Check {
    let (a, i, e1) = (ra()?, ri()?, es(1)?);
    let head = head_of(&[&a, &i, &e1])?;
    let mem = seeded_with(&[&a, &i, &e1])?;
    let before = head_version(&mem)?;
    mem.script(1, rewrite_head(head.clone()));
    assert_eq!(read(&mem)?, Err(RingError::Moved));
    assert_ne!(head_version(&mem)?, before);
    assert_eq!(mem.calls(), loads(2));
    let version = head_version(&mem)?;
    assert_eq!(
        read(&mem)?,
        Ok(Some(ok(Ring::new(
            version,
            vec![a.clone(), i.clone(), e1.clone()]
        ))?))
    );
    let gone = seeded_with(&[&a, &i, &e1])?;
    gone.script(
        1,
        Script::Hook(Box::new(|store: &mut Object0| {
            let row = row_of(store, &head_key())?;
            let effect =
                Effect::<ProviderKey, Vec<u8>>::deleted(&mut seeded(901), head_key(), &row);
            ok(ok(store.apply(&effect, at(T0)))?)?;
            Ok(())
        })),
    );
    assert_eq!(read(&gone)?, Err(RingError::Moved));
    let both = seeded_with(&[&a, &i, &e1])?;
    let key = entry_key(&e1);
    both.script(
        1,
        Script::Hook(Box::new(move |store: &mut Object0| {
            let head_row = row_of(store, &head_key())?;
            let entry_row = row_of(store, &key)?;
            let effect = ok(Effect::<ProviderKey, Vec<u8>>::builder(&mut seeded(902))
                .update(head_key(), &head_row, head, None)
                .delete(key, &entry_row)
                .build())?;
            ok(ok(store.apply(&effect, at(T0)))?)?;
            Ok(())
        })),
    );
    assert_eq!(read(&both)?, Err(RingError::Moved));
    Ok(())
}

#[test]
fn a_failed_round_trip_is_no_ring() -> Check {
    let (a, i) = (ra()?, ri()?);
    let first = seeded_with(&[&a, &i])?;
    first.script(0, Script::Fail(RpcError::Store));
    assert_eq!(read(&first)?, Err(RingError::Store));
    assert_eq!(first.calls(), loads(3));
    let second = seeded_with(&[&a, &i])?;
    second.script(1, Script::Fail(RpcError::Store));
    assert_eq!(read(&second)?, Err(RingError::Store));
    assert_eq!(second.calls(), loads(4));
    let empty = seeded_with(&[&a, &i])?;
    empty.script(0, Script::Reply(vec![]));
    assert_eq!(read(&empty)?, Err(RingError::Store));
    Ok(())
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Published>,
}

#[derive(Deserialize)]
struct Published {
    kid: String,
}

fn jwks(provider: &Provider) -> Result<Vec<u8>, String> {
    let request = ok(http::Request::builder()
        .method("GET")
        .uri("https://example.org/jwks.json")
        .body(Vec::new()))?;
    let got = public_metadata(provider, &request);
    assert_eq!(got.status(), http::StatusCode::OK);
    Ok(got.into_body())
}

fn jwks_kids(provider: &Provider) -> Result<Vec<String>, String> {
    let body: Jwks = ok(serde_json::from_slice(&jwks(provider)?))?;
    let kids = body.keys.into_iter().map(|key| key.kid).collect();
    Ok(kids)
}

fn provider_of(ring: &Ring) -> Result<Provider, String> {
    let lifetimes = ok(Lifetimes::builder()
        .code(60)
        .access_token(3_600)
        .id_token(600)
        .ticket(300)
        .refresh(86_400)
        .machine_token(300)
        .device_code(600)
        .build())?;
    ok(Provider::new(
        ok(IssuerUrl::parse("https://example.org"))?,
        lifetimes,
        ok(ring.signing_keys())?,
    ))
}

fn kids_of(keys: &SigningKeys) -> Vec<String> {
    keys.kids().map(str::to_owned).collect()
}

fn texts(entries: &[&RingEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| entry.kid().as_str().to_owned())
        .collect()
}

#[test]
fn membership_is_read_in_the_request() -> Check {
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    let ring = ok(read(&mem)?)?.ok_or("no ring")?;
    assert_eq!(kids_of(&ok(ring.signing_keys())?), texts(&[&a, &i, &e1]));
    assert_eq!(jwks_kids(&provider_of(&ring)?)?, texts(&[&a, &i, &e1]));
    let head_row = row_of(&mut mem.store.borrow_mut(), &head_key())?;
    let e1_row = row_of(&mut mem.store.borrow_mut(), &entry_key(&e1))?;
    let next = ok(Ring::new(1, vec![a.clone(), i.clone(), e2.clone()]))?;
    let effect = ok(Effect::<ProviderKey, Vec<u8>>::builder(&mut seeded(903))
        .update(head_key(), &head_row, next.head_row(), None)
        .delete(entry_key(&e1), &e1_row)
        .create(entry_key(&e2), ok(e2.encode())?, None)
        .build())?;
    ok(ok(mem.store.borrow_mut().apply(&effect, at(T0)))?)?;
    let again = ok(read(&mem)?)?.ok_or("no ring")?;
    let want = texts(&[&a, &i, &e2]);
    let got: Vec<String> = again
        .entries()
        .iter()
        .map(|entry| entry.kid().as_str().to_owned())
        .collect();
    assert_eq!(got, want);
    assert_eq!(kids_of(&ok(again.signing_keys())?), want);
    let served = jwks_kids(&provider_of(&again)?)?;
    assert_eq!(served, want);
    assert!(!served.contains(&e1.kid().as_str().to_owned()));
    assert_eq!(mem.calls(), loads(4));
    Ok(())
}

#[test]
fn a_ring_without_rs256_of_each_purpose_signs_nothing() -> Check {
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    for entries in [
        vec![e1.clone(), e2],
        vec![a.clone(), e1.clone()],
        vec![i.clone(), e1.clone()],
    ] {
        match ok(Ring::new(0, entries))?.signing_keys() {
            Ok(_) => return Err("a set without RS256 of each purpose was taken".to_owned()),
            Err(error) => assert_eq!(error.kind(), ErrorKind::Missing),
        }
    }
    let ring = ok(Ring::new(0, vec![e1.clone(), a.clone(), i.clone()]))?;
    assert_eq!(kids_of(&ok(ring.signing_keys())?), texts(&[&e1, &a, &i]));
    Ok(())
}

fn kid(entry: &RingEntry) -> Kid {
    entry.kid().clone()
}

type Planned = Effect<ProviderKey, Vec<u8>>;

fn applied(mem: &Mem, effect: &Planned) -> Result<Result<(), Vec<(ProviderKey, Failure)>>, String> {
    Ok(match ok(mem.store.borrow_mut().apply(effect, at(T0)))? {
        Ok(_) => Ok(()),
        Err(conflict) => Err(conflict.failures().to_vec()),
    })
}

fn slot_is_absent(mem: &Mem, entry: &RingEntry) -> Result<bool, String> {
    let key = entry_key(entry);
    let rows = ok(mem
        .store
        .borrow_mut()
        .load(core::slice::from_ref(&key), at(T0)))?;
    Ok(matches!(rows.get(&key), Some(Slot::Absent)))
}

fn current(mem: &Mem) -> Result<Ring, String> {
    ok(read(mem)?)?.ok_or_else(|| "no ring".to_owned())
}

fn ring_of(head: u64, entries: &[&RingEntry]) -> Result<Ring, String> {
    ok(Ring::new(
        head,
        entries.iter().map(|entry| (*entry).clone()).collect(),
    ))
}

#[test]
fn a_change_is_one_effect_guarded_on_the_head() -> Check {
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    let mem = seeded_with(&[&e1, &a, &i])?;
    let v = head_version(&mem)?;
    let ring = current(&mem)?;
    let change = ok(ring.change(vec![e2.clone()], &[kid(&e1)], &mut seeded(30)))?;
    let guards: Vec<Guard<&ProviderKey>> = change.guards().collect();
    let (head, first, second) = (head_key(), entry_key(&e1), entry_key(&e2));
    assert_eq!(guards.len(), 3);
    assert!(guards.contains(&Guard::Unchanged(&head, Version::new(v))));
    assert!(guards.contains(&Guard::Consume(&first)));
    assert!(guards.contains(&Guard::Absent(&second)));
    let wrote = head_of(&[&a, &i, &e2])?;
    let row = ok(e2.encode())?;
    let puts: Vec<(&ProviderKey, &Vec<u8>, Option<ident_base::UnixTime>)> = change.puts().collect();
    assert_eq!(puts.len(), 2);
    assert!(puts.contains(&(&head, &wrote, None)));
    assert!(puts.contains(&(&second, &row, None)));
    assert_eq!(change.deletes().collect::<Vec<_>>(), vec![&first]);
    assert_eq!(applied(&mem, &change)?, Ok(()));
    let w = head_version(&mem)?;
    assert_ne!(w, v);
    assert_eq!(current(&mem)?, ring_of(w, &[&a, &i, &e2])?);
    assert!(slot_is_absent(&mem, &e1)?);
    let again = ok(current(&mem)?.change(vec![], &[], &mut seeded(31)))?;
    assert_eq!(again.guards().count(), 1);
    assert_eq!(
        again.puts().collect::<Vec<_>>(),
        vec![(&head, &wrote, None)]
    );
    assert_eq!(again.deletes().count(), 0);
    assert_eq!(applied(&mem, &again)?, Ok(()));
    let x = head_version(&mem)?;
    assert_ne!(x, w);
    assert_eq!(current(&mem)?, ring_of(x, &[&a, &i, &e2])?);
    Ok(())
}

#[test]
fn two_planners_publish_once() -> Check {
    let (a, i, e1, e2, e3) = (ra()?, ri()?, es(1)?, es(2)?, es(3)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    let ring = current(&mem)?;
    let first = ok(ring.change(vec![e2.clone()], &[], &mut seeded(32)))?;
    let second = ok(ring.change(vec![e3.clone()], &[], &mut seeded(33)))?;
    assert_eq!(applied(&mem, &first)?, Ok(()));
    assert_eq!(
        applied(&mem, &second)?,
        Err(vec![(head_key(), Failure::Changed)])
    );
    let got = current(&mem)?;
    assert_eq!(got.entries(), ring_of(0, &[&a, &i, &e1, &e2])?.entries());
    assert!(slot_is_absent(&mem, &e3)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    let ring = current(&mem)?;
    let first = ok(ring.change(vec![e2.clone()], &[], &mut seeded(34)))?;
    let second = ok(ring.change(vec![e3.clone()], &[], &mut seeded(35)))?;
    assert_eq!(applied(&mem, &second)?, Ok(()));
    assert_eq!(
        applied(&mem, &first)?,
        Err(vec![(head_key(), Failure::Changed)])
    );
    let got = current(&mem)?;
    assert_eq!(got.entries(), ring_of(0, &[&a, &i, &e1, &e3])?.entries());
    assert!(slot_is_absent(&mem, &e2)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    let ring = current(&mem)?;
    let first = ok(ring.change(vec![], &[kid(&e1)], &mut seeded(36)))?;
    let second = ok(ring.change(vec![], &[kid(&e1)], &mut seeded(37)))?;
    assert_eq!(applied(&mem, &first)?, Ok(()));
    assert_eq!(
        applied(&mem, &second)?,
        Err(vec![
            (head_key(), Failure::Changed),
            (entry_key(&e1), Failure::Missing)
        ])
    );
    Ok(())
}

#[test]
fn a_change_past_the_bound_is_refused() -> Check {
    let mut all = Vec::new();
    for n in 1..=25 {
        all.push(es(n)?);
    }
    let (full, extra) = all.split_at(24);
    let e25 = extra.first().ok_or("no 25th")?;
    let e1 = full.first().ok_or("no first")?;
    let e26 = es(26)?;
    let refs: Vec<&RingEntry> = full.iter().collect();
    let mem = seeded_with(&refs)?;
    let v = head_version(&mem)?;
    let ring = current(&mem)?;
    assert_eq!(ring.entries().len(), 24);
    assert_eq!(
        ring.change(vec![e25.clone()], &[], &mut seeded(38)).err(),
        Some(RingError::TooLarge)
    );
    assert_eq!(head_version(&mem)?, v);
    let swap = ok(ring.change(vec![e25.clone()], &[kid(e1)], &mut seeded(39)))?;
    assert_eq!(applied(&mem, &swap)?, Ok(()));
    let got = current(&mem)?;
    let want: Vec<&RingEntry> = all.iter().skip(1).collect();
    assert_eq!(got.entries().len(), 24);
    assert_eq!(got.entries(), ring_of(0, &want)?.entries());
    assert_eq!(
        ring.change(vec![e25.clone()], &[kid(&e26)], &mut seeded(40))
            .err(),
        Some(RingError::Unknown)
    );
    let start_all: Vec<RingEntry> = all.clone();
    assert_eq!(
        Ring::start(start_all, &mut seeded(41)).err(),
        Some(RingError::TooLarge)
    );
    ok(Ring::start(full.to_vec(), &mut seeded(42)))?;
    let stored = Mem::new();
    let wrote = ok(Ring::start(full.to_vec(), &mut seeded(43)))?;
    assert_eq!(applied(&stored, &wrote)?, Ok(()));
    assert_eq!(current(&stored)?.entries().len(), 24);
    Ok(())
}

#[test]
fn a_change_that_names_a_key_wrongly_is_refused() -> Check {
    let (a, i, e1, e2) = (ra()?, ri()?, es(1)?, es(2)?);
    let mem = seeded_with(&[&a, &i, &e1])?;
    let v = head_version(&mem)?;
    let ring = current(&mem)?;
    let cases: Vec<(Vec<RingEntry>, Vec<Kid>, RingError)> = vec![
        (vec![], vec![kid(&e2)], RingError::Unknown),
        (vec![], vec![kid(&e1), kid(&e1)], RingError::Duplicate),
        (vec![], vec![kid(&e1), kid(&e2)], RingError::Unknown),
        (
            vec![],
            vec![kid(&e2), kid(&e1), kid(&e1)],
            RingError::Unknown,
        ),
        (vec![e1.clone()], vec![], RingError::Duplicate),
        (vec![e2.clone(), e2.clone()], vec![], RingError::Duplicate),
        (vec![e1.clone()], vec![kid(&e1)], RingError::Duplicate),
    ];
    for (n, (add, remove, want)) in (50..).zip(cases) {
        assert_eq!(
            ring.change(add, &remove, &mut seeded(n)).err(),
            Some(want),
            "case {n}"
        );
    }
    let swap = ok(ring.change(vec![e2.clone()], &[kid(&e1)], &mut seeded(60)))?;
    assert_eq!(applied(&mem, &swap)?, Ok(()));
    assert_ne!(head_version(&mem)?, v);
    Ok(())
}

#[test]
fn a_ring_is_started_only_where_none_is() -> Check {
    let (a, i, e1) = (ra()?, ri()?, es(1)?);
    let mem = Mem::new();
    let s = ok(Ring::start(vec![a.clone(), i.clone()], &mut seeded(61)))?;
    let s2 = ok(Ring::start(
        vec![a.clone(), i.clone(), e1.clone()],
        &mut seeded(62),
    ))?;
    let (head, ka, ki) = (head_key(), entry_key(&a), entry_key(&i));
    let guards: Vec<Guard<&ProviderKey>> = s.guards().collect();
    assert_eq!(guards.len(), 3);
    for key in [&head, &ka, &ki] {
        assert!(guards.contains(&Guard::Absent(key)));
    }
    let wrote = head_of(&[&a, &i])?;
    let (row_a, row_i) = (ok(a.encode())?, ok(i.encode())?);
    let puts: Vec<(&ProviderKey, &Vec<u8>, Option<ident_base::UnixTime>)> = s.puts().collect();
    assert_eq!(puts.len(), 3);
    assert!(puts.contains(&(&head, &wrote, None)));
    assert!(puts.contains(&(&ka, &row_a, None)));
    assert!(puts.contains(&(&ki, &row_i, None)));
    assert_eq!(s.deletes().count(), 0);
    assert_eq!(applied(&mem, &s)?, Ok(()));
    let failures = applied(&mem, &s2)?.err().ok_or("a second start applied")?;
    assert_eq!(failures.len(), 3);
    for key in [&head, &ka, &ki] {
        assert!(failures.contains(&(key.clone(), Failure::Present)));
    }
    let got = current(&mem)?;
    assert_eq!(got.entries(), ring_of(0, &[&a, &i])?.entries());
    assert!(slot_is_absent(&mem, &e1)?);
    let empty = Mem::new();
    let none = ok(Ring::start(vec![], &mut seeded(63)))?;
    assert_eq!(applied(&empty, &none)?, Ok(()));
    let got = current(&empty)?;
    assert!(got.entries().is_empty());
    assert_eq!(got.head(), head_version(&empty)?);
    let bare = Mem::new();
    let change = ok(ring_of(1, &[])?.change(vec![a.clone()], &[], &mut seeded(64)))?;
    let failures = applied(&bare, &change)?.err().ok_or("a change applied")?;
    assert_eq!(failures.first(), Some(&(head_key(), Failure::Missing)));
    let held = seeded_with(&[&a])?;
    let v = head_version(&held)?;
    let stale = ok(ring_of(v + 1, &[&a])?.change(vec![e1.clone()], &[], &mut seeded(65)))?;
    let failures = applied(&held, &stale)?
        .err()
        .ok_or("a stale change applied")?;
    assert_eq!(failures.first(), Some(&(head_key(), Failure::Changed)));
    assert_eq!(
        Ring::start(vec![e1.clone(), e1.clone()], &mut seeded(66)).err(),
        Some(RingError::Duplicate)
    );
    Ok(())
}

#[test]
fn an_entry_row_past_the_record_bound_is_refused() -> Check {
    let fixed = 29;
    let j = ok(serde_json::to_vec(&jwk(7)?))?.len();
    let big = |n: usize| -> Result<RingEntry, String> {
        ok(RingEntry::new(
            Generated::new(
                jwk(7)?,
                WrappedKey::new(KeyVersion::new(1), [0xA5; 12], vec![0xC3; n]),
            ),
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            KeyLead::Standard,
            at(1_000),
        ))
    };
    let n = MAX_RECORD_BYTES - fixed - j;
    let fits = big(n)?;
    assert_eq!(ok(fits.encode())?.len(), MAX_RECORD_BYTES);
    let mem = Mem::new();
    let start = ok(Ring::start(vec![fits.clone()], &mut seeded(70)))?;
    assert_eq!(applied(&mem, &start)?, Ok(()));
    assert_eq!(current(&mem)?.entries(), [fits].as_slice());
    let past = big(n + 1)?;
    assert_eq!(ok(past.encode())?.len(), MAX_RECORD_BYTES + 1);
    assert_eq!(
        Ring::start(vec![past.clone()], &mut seeded(71)).err(),
        Some(RingError::Row)
    );
    let held = seeded_with(&[&ra()?])?;
    let ring = current(&held)?;
    assert_eq!(
        ring.change(vec![past], &[], &mut seeded(72)).err(),
        Some(RingError::Row)
    );
    Ok(())
}

fn soft() -> Result<SoftCustody, String> {
    common::custody::held(&[(3, 7)])
}

struct Wrong(Generated);

impl KeyCustody for Wrong {
    async fn generate(
        &self,
        _: KeyPurpose,
        _: TokenAlg,
        _: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        Ok(self.0.clone())
    }

    async fn sign(
        &self,
        _: &RingEntry,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn rewrap(&self, _: &RingEntry, _: &mut dyn Entropy) -> Result<WrappedKey, CustodyError> {
        Err(CustodyError::Unsupported)
    }
}

fn run<S: Shell>(shell: &S, secs: u64) -> Result<Result<Run, RunError>, String> {
    block_on(run_schedule(shell, &asking("ES256", "ES256")?, at(secs)))
}

fn asking(id: &str, access: &str) -> Result<Asked, String> {
    let list = format!(
        r#"{{"clients":[{{"client_id":"app","redirect_uris":["https://app.example.org/cb"],
        "token_endpoint_auth_method":"none","id_token_signed_response_alg":"{id}"}}],
        "resources":[{{"resource":"https://api.example.org","scope":"read","access_token_signed_response_alg":"{access}"}}]}}"#
    );
    ok(Asked::read(
        Some(&list),
        &address("https://id.example.org")?,
    ))
}

fn calls_of(loads_before: usize, applies: usize) -> Vec<(Object, &'static str)> {
    let mut want = loads(loads_before);
    want.extend(vec![(Object::Provider, "apply"); applies]);
    want
}

fn unsupported((purpose, alg): Pair) -> (KeyPurpose, TokenAlg, RunError) {
    let error = RunError::Custody(CustodyError::Unsupported);
    (purpose, alg, error)
}

fn due_of(first: &RingEntry) -> u64 {
    first.public().signs_from().secs() + ROTATE_SECS - STANDARD_LEAD_SECS
}

fn entry_at(ring: &Ring, index: usize) -> Result<RingEntry, String> {
    ring.entries()
        .get(index)
        .cloned()
        .ok_or_else(|| format!("no entry {index}"))
}

#[test]
fn a_run_publishes_and_removes_what_the_plan_names() -> Check {
    let e1 = es(1)?;
    let shell = keyed(seeded_with(&[&e1])?, Only(&[ID_ES], soft()?));
    let v = head_version(&shell.mem)?;
    let due = due_of(&e1);
    shell.mem.forget();
    let plan = run(&shell, due)?;
    let Ok(Run::Changed(first)) = plan else {
        return Err(format!("no plan: {plan:?}"));
    };
    assert_eq!(
        first.published().to_vec(),
        vec![(KeyPurpose::IdToken, TokenAlg::Es256)]
    );
    assert!(first.removed().is_empty());
    assert_eq!(shell.mem.calls(), calls_of(3, 1));
    let ring = current(&shell.mem)?;
    assert_eq!(ring.entries().len(), 2);
    assert_eq!(entry_at(&ring, 0)?, e1);
    let n = entry_at(&ring, 1)?;
    assert_eq!(n.purpose(), KeyPurpose::IdToken);
    assert_eq!(n.alg(), TokenAlg::Es256);
    assert_eq!(n.kek(), KeyVersion::new(3));
    assert_eq!(n.public().signs_from(), at(due + STANDARD_LEAD_SECS));
    assert_ne!(kid(&n), kid(&e1));
    assert_ne!(head_version(&shell.mem)?, v);
    shell.mem.seed.set(200);
    shell.mem.forget();
    let later = run(&shell, due + STANDARD_LEAD_SECS + RETIRE_AFTER_SECS)?;
    let Ok(Run::Changed(second)) = later else {
        return Err(format!("no plan: {later:?}"));
    };
    assert!(second.published().is_empty());
    assert_eq!(second.removed().to_vec(), vec![kid(&e1)]);
    assert_eq!(shell.mem.calls(), calls_of(3, 1));
    let ring = current(&shell.mem)?;
    assert_eq!(ring.entries(), &[n][..]);
    assert!(slot_is_absent(&shell.mem, &e1)?);
    Ok(())
}

#[test]
fn a_late_run_stretches_one_rotation() -> Check {
    let e1 = es(1)?;
    let sf = e1.public().signs_from().secs();
    let due = due_of(&e1);
    let shell = keyed(seeded_with(&[&e1])?, Only(&[ID_ES], soft()?));
    let v = head_version(&shell.mem)?;
    shell.mem.forget();
    let early = run(&shell, due - 1)?;
    let Ok(Run::Changed(none)) = early else {
        return Err(format!("no plan: {early:?}"));
    };
    assert!(none.is_empty());
    assert_eq!(shell.mem.calls(), loads(3));
    assert_eq!(head_version(&shell.mem)?, v);
    let d = 3_600;
    shell.mem.forget();
    let late = run(&shell, due + d)?;
    let Ok(Run::Changed(plan)) = late else {
        return Err(format!("no plan: {late:?}"));
    };
    assert_eq!(
        plan.published().to_vec(),
        vec![(KeyPurpose::IdToken, TokenAlg::Es256)]
    );
    let ring = current(&shell.mem)?;
    let n = entry_at(&ring, 1)?;
    let nsf = n.public().signs_from().secs();
    assert_eq!(n.public().signs_from(), at(due + d + STANDARD_LEAD_SECS));
    assert_eq!(nsf - sf, ROTATE_SECS + d);
    let version = head_version(&shell.mem)?;
    shell.mem.seed.set(300);
    shell.mem.forget();
    let again = run(&shell, due + d)?;
    let Ok(Run::Changed(empty)) = again else {
        return Err(format!("no plan: {again:?}"));
    };
    assert!(empty.is_empty());
    assert_eq!(shell.mem.calls(), loads(3));
    assert_eq!(head_version(&shell.mem)?, version);
    shell.mem.forget();
    let gone = run(&shell, nsf + RETIRE_AFTER_SECS + d)?;
    let Ok(Run::Changed(removal)) = gone else {
        return Err(format!("no plan: {gone:?}"));
    };
    assert_eq!(removal.removed().to_vec(), vec![kid(&e1)]);
    assert!(removal.published().is_empty());
    let after = current(&shell.mem)?;
    let last = ROTATE_SECS - STANDARD_LEAD_SECS;
    assert!(after.plan(at(nsf + last - 1), &Asked::UNKNOWN).is_empty());
    assert_eq!(
        after
            .plan(at(nsf + last), &Asked::UNKNOWN)
            .publish()
            .to_vec(),
        vec![(KeyPurpose::IdToken, TokenAlg::Es256)]
    );
    Ok(())
}

fn left_alone(shell_mem: &Mem, e1: &RingEntry, v: u64) -> Check {
    assert_eq!(head_version(shell_mem)?, v);
    assert_eq!(current(shell_mem)?.entries(), &[e1.clone()][..]);
    Ok(())
}

#[test]
fn a_run_that_cannot_finish_writes_nothing() -> Check {
    let e1 = es(1)?;
    let due = due_of(&e1);
    let seeded_one = || seeded_with(&[&e1]);
    let mem = seeded_one()?;
    let v = head_version(&mem)?;
    mem.forget();
    let Ok(Run::Changed(none)) = run(&mem, due)? else {
        return Err("no answer".to_owned());
    };
    assert!(none.is_empty());
    assert_eq!(none.failed(), [ID_ES, ID_RS, AT_ES, AT_RS].map(unsupported));
    assert_eq!(mem.calls(), loads(3));
    left_alone(&mem, &e1, v)?;
    let rsa = rsa_jwk(&vector!("rfc7515/jws.json").string("a2-rs256-valid", "jwk.n"))?;
    let key = keyed(
        seeded_one()?,
        Held(vec![(ID_ES, Generated::new(rsa, wrapped(1)))]),
    );
    key.mem.forget();
    let Ok(Run::Changed(none)) = run(&key, due)? else {
        return Err("no answer".to_owned());
    };
    let refused = (ID_ES.0, ID_ES.1, RunError::Ring(RingError::Key));
    assert!(none.is_empty());
    assert_eq!(none.failed().first(), Some(&refused));
    assert_eq!(key.mem.calls(), loads(3));
    left_alone(&key.mem, &e1, v)?;
    let twice = keyed(seeded_one()?, Wrong(Generated::new(jwk(1)?, wrapped(1))));
    twice.mem.forget();
    assert_eq!(run(&twice, due)?, Err(RunError::Ring(RingError::Duplicate)));
    assert_eq!(twice.mem.calls(), loads(3));
    left_alone(&twice.mem, &e1, v)?;
    let store = keyed(seeded_one()?, soft()?);
    store.mem.script(0, Script::Fail(RpcError::Store));
    store.mem.forget();
    assert_eq!(run(&store, due)?, Err(RunError::Ring(RingError::Store)));
    assert_eq!(store.mem.calls(), loads(3));
    left_alone(&store.mem, &e1, v)?;
    let moved = keyed(seeded_one()?, soft()?);
    moved.mem.script(3, rewrite_head(head_of(&[&e1])?));
    moved.mem.forget();
    assert_eq!(run(&moved, due)?, Err(RunError::Conflict));
    assert_eq!(moved.mem.calls(), calls_of(3, 1));
    assert_ne!(head_version(&moved.mem)?, v);
    assert_eq!(current(&moved.mem)?.entries(), &[e1.clone()][..]);
    let lost = keyed(seeded_one()?, soft()?);
    lost.mem.script(3, Script::Fail(RpcError::Store));
    lost.mem.forget();
    assert_eq!(run(&lost, due)?, Err(RunError::Lost));
    assert_eq!(lost.mem.calls(), calls_of(3, 3));
    left_alone(&lost.mem, &e1, v)?;
    Ok(())
}

#[test]
fn a_refused_change_is_answered_and_writes_nothing() -> Check {
    let mut all = Vec::new();
    for n in 1..=24 {
        all.push(es(n)?);
    }
    let refs: Vec<&RingEntry> = all.iter().collect();
    let first = all.first().ok_or("no first")?;
    let shell = keyed(seeded_with(&refs)?, soft()?);
    let v = head_version(&shell.mem)?;
    shell.mem.forget();
    assert_eq!(
        run(&shell, due_of(first))?,
        Err(RunError::Ring(RingError::TooLarge))
    );
    assert_eq!(shell.mem.calls(), loads(3));
    assert_eq!(head_version(&shell.mem)?, v);
    assert_eq!(current(&shell.mem)?.entries(), all.as_slice());
    Ok(())
}

type Pair = (KeyPurpose, TokenAlg);

const ID_ML: Pair = (KeyPurpose::IdToken, TokenAlg::MlDsa65);
const ID_ES: Pair = (KeyPurpose::IdToken, TokenAlg::Es256);
const ID_RS: Pair = (KeyPurpose::IdToken, TokenAlg::Rs256);
const AT_ML: Pair = (KeyPurpose::AccessToken, TokenAlg::MlDsa65);
const AT_ES: Pair = (KeyPurpose::AccessToken, TokenAlg::Es256);
const AT_RS: Pair = (KeyPurpose::AccessToken, TokenAlg::Rs256);

struct Only(&'static [Pair], SoftCustody);

impl KeyCustody for Only {
    async fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        entropy: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        if !self.0.contains(&(purpose, alg)) {
            return Err(CustodyError::Unsupported);
        }
        self.1.generate(purpose, alg, entropy).await
    }

    async fn sign(
        &self,
        _: &RingEntry,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn rewrap(&self, _: &RingEntry, _: &mut dyn Entropy) -> Result<WrappedKey, CustodyError> {
        Err(CustodyError::Unsupported)
    }
}

struct Broken;

impl KeyCustody for Broken {
    async fn generate(
        &self,
        _: KeyPurpose,
        _: TokenAlg,
        _: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        Err(CustodyError::Runtime)
    }

    async fn sign(
        &self,
        _: &RingEntry,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn rewrap(&self, _: &RingEntry, _: &mut dyn Entropy) -> Result<WrappedKey, CustodyError> {
        Err(CustodyError::Unsupported)
    }
}

fn pairs_of(ring: &Ring) -> Vec<Pair> {
    ring.entries()
        .iter()
        .map(|entry| (entry.purpose(), entry.alg()))
        .collect()
}

struct Held(Vec<(Pair, Generated)>);

impl KeyCustody for Held {
    async fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        _: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        self.0
            .iter()
            .find(|(pair, _)| *pair == (purpose, alg))
            .map(|(_, generated)| generated.clone())
            .ok_or(CustodyError::Unsupported)
    }

    async fn sign(
        &self,
        _: &RingEntry,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn rewrap(&self, _: &RingEntry, _: &mut dyn Entropy) -> Result<WrappedKey, CustodyError> {
        Err(CustodyError::Unsupported)
    }
}

fn held(seed: u8) -> Result<Vec<(Pair, Generated)>, String> {
    let rsa = |vector: Vector, id| -> Result<Generated, String> {
        Ok(Generated::new(
            rsa_jwk(&vector.string(id, "jwk.n"))?,
            wrapped(1),
        ))
    };
    Ok(vec![
        (ID_ES, Generated::new(jwk(seed)?, wrapped(1))),
        (ID_RS, rsa(vector!("rfc7515/jws.json"), "a2-rs256-valid")?),
        (AT_RS, rsa(vector!("rfc7638/thumbprint.json"), "s31-rsa")?),
    ])
}

#[test]
fn a_run_makes_the_first_keys_where_no_head_is() -> Check {
    let shell = keyed(Mem::new(), soft()?);
    shell.mem.forget();
    let Ok(Run::Started(first)) = run(&shell, T0)? else {
        return Err("no ring was started".to_owned());
    };
    assert_eq!(first.filled(), [ID_ES, ID_RS, AT_ES, AT_RS]);
    assert!(first.failed().is_empty());
    assert_eq!(shell.mem.calls(), calls_of(2, 1));
    let ring = current(&shell.mem)?;
    assert_eq!(pairs_of(&ring), first.filled());
    for entry in ring.entries() {
        assert_eq!(entry.kek(), KeyVersion::new(3));
        assert_eq!(entry.public().signs_from(), at(T0 + EMERGENCY_LEAD_SECS));
    }
    let entries: Vec<&RingEntry> = ring.entries().iter().collect();
    assert_eq!(kids_of(&ok(ring.signing_keys())?), texts(&entries));
    shell.mem.seed.set(200);
    shell.mem.forget();
    let Ok(Run::Changed(next)) = run(&shell, T0 + 3_600)? else {
        return Err("the second run planned nothing".to_owned());
    };
    assert!(next.is_empty());
    assert_eq!(shell.mem.calls(), loads(3));
    assert_eq!(current(&shell.mem)?, ring);
    Ok(())
}

#[test]
fn a_run_gives_a_ring_with_keys_the_pairs_it_lacks_and_leaves_its_keys() -> Check {
    let e1 = es(1)?;
    let early = due_of(&e1) - 1;
    let shell = keyed(seeded_with(&[&e1])?, Only(&[ID_ML, ID_ES, AT_ES], soft()?));
    shell.mem.forget();
    let Ok(Run::Changed(change)) = run(&shell, early)? else {
        return Err("no pair was filled".to_owned());
    };
    assert_eq!(change.filled(), [AT_ES]);
    assert_eq!(change.failed(), [ID_RS, AT_RS].map(unsupported));
    assert!(change.published().is_empty() && change.removed().is_empty());
    assert_eq!(shell.mem.calls(), calls_of(3, 1));
    let ring = current(&shell.mem)?;
    assert_eq!(pairs_of(&ring), [ID_ES, AT_ES]);
    assert_eq!(entry_at(&ring, 0)?, e1);
    let signs = entry_at(&ring, 1)?.public().signs_from();
    assert_eq!(signs, at(early + EMERGENCY_LEAD_SECS));
    shell.mem.seed.set(200);
    shell.mem.forget();
    let Ok(Run::Changed(change)) = run(&shell, early)? else {
        return Err("a pair was filled twice".to_owned());
    };
    assert!(change.is_empty());
    assert_eq!(shell.mem.calls(), loads(3));
    Ok(())
}

#[test]
fn a_pair_whose_key_is_not_made_stops_no_other_and_loses_none() -> Check {
    let entry = |seed, purpose, lead, published| {
        let key = Generated::new(jwk(seed)?, wrapped(1));
        ok(RingEntry::new(
            key,
            purpose,
            TokenAlg::Es256,
            lead,
            at(published),
        ))
    };
    let (id, access) = (KeyPurpose::IdToken, KeyPurpose::AccessToken);
    let (fast, slow) = (KeyLead::Emergency, KeyLead::Standard);
    let old = entry(1, id, fast, 0)?;
    let new = entry(2, id, slow, 10_000)?;
    let access_old = entry(3, access, fast, 0)?;
    let access_new = entry(4, access, slow, 10_000)?;
    let mem = seeded_with(&[&old, &new, &access_old, &access_new])?;
    let shell = keyed(mem, Only(&[AT_ES, AT_RS], soft()?));
    shell.mem.forget();
    let now = due_of(&new);
    let Ok(Run::Changed(change)) = run(&shell, now)? else {
        return Err("no change".to_owned());
    };
    assert_eq!(change.published(), [AT_ES]);
    assert_eq!(change.filled(), [AT_RS]);
    assert_eq!(change.removed(), [kid(&old), kid(&access_old)]);
    assert_eq!(change.failed(), [ID_ES, ID_RS].map(unsupported));
    assert_eq!(shell.mem.calls(), calls_of(3, 1));
    let ring = current(&shell.mem)?;
    assert_eq!(pairs_of(&ring), [ID_ES, AT_ES, AT_ES, AT_RS]);
    assert_eq!(ring.entries().get(..2), Some(&[new, access_new][..]));

    let able = keyed(shell.mem, Only(&[ID_ES], soft()?));
    able.mem.seed.set(200);
    let Ok(Run::Changed(change)) = run(&able, now + STANDARD_LEAD_SECS)? else {
        return Err("no change".to_owned());
    };
    assert_eq!(change.published(), [ID_ES]);
    assert!(change.removed().is_empty());
    Ok(())
}

fn changed<S: Shell>(shell: &S, asked: &Asked, secs: u64) -> Result<Change, String> {
    match block_on(run_schedule(shell, asked, at(secs)))? {
        Ok(Run::Started(change) | Run::Changed(change)) => Ok(change),
        Err(error) => Err(format!("no change: {error:?}")),
    }
}

#[test]
fn an_ml_dsa_65_key_is_made_while_it_is_asked_for_and_leaves_by_the_schedule() -> Check {
    let shell = keyed(Mem::new(), soft()?);
    let (none, client) = (asking("ES256", "RS256")?, asking("ML-DSA-65", "ES256")?);
    let first = changed(&shell, &none, T0)?;
    assert_eq!(first.filled(), [ID_ES, ID_RS, AT_ES, AT_RS]);
    let ask = T0 + 3_600;
    for asked in [&none, &Asked::UNKNOWN] {
        shell.mem.seed.set(200);
        assert!(changed(&shell, asked, ask)?.is_empty());
    }
    let resource = asking("ES256", "ML-DSA-65")?;
    let other = keyed(Mem::new(), soft()?);
    let of = [ID_ES, ID_RS, AT_ML, AT_ES, AT_RS];
    assert_eq!(changed(&other, &resource, T0)?.filled(), of);
    let both = keyed(Mem::new(), soft()?);
    let every = changed(&both, &asking("ML-DSA-65", "ML-DSA-65")?, T0)?;
    assert_eq!(every.filled(), [ID_ML, ID_ES, ID_RS, AT_ML, AT_ES, AT_RS]);

    shell.mem.seed.set(300);
    assert_eq!(changed(&shell, &client, ask)?.filled(), [ID_ML]);
    let key = entry_at(&current(&shell.mem)?, 4)?;
    assert_eq!((key.purpose(), key.alg()), ID_ML);

    let signs = ask + EMERGENCY_LEAD_SECS;
    let ring = current(&shell.mem)?;
    let due = at(signs + ROTATE_SECS - STANDARD_LEAD_SECS);
    assert!(ring.plan(due, &client).publish().contains(&ID_ML));
    assert!(ring.plan(due, &Asked::UNKNOWN).publish().contains(&ID_ML));
    assert!(!ring.plan(due, &none).publish().contains(&ID_ML));
    let last = signs + 7_776_000 + 87_600;
    assert!(ring.plan(at(last - 1), &none).remove().is_empty());
    assert!(ring.plan(at(last), &client).remove().is_empty());
    assert!(ring.plan(at(last), &Asked::UNKNOWN).remove().is_empty());
    shell.mem.seed.set(400);
    let change = changed(&shell, &none, last)?;
    assert_eq!(change.removed(), [kid(&key)]);
    assert_eq!(change.published(), [ID_ES, ID_RS, AT_ES, AT_RS]);
    assert!(slot_is_absent(&shell.mem, &key)?);
    Ok(())
}

/// A sign-out to tell in each algorithm that a stored one can name, so a new algorithm is among them.
fn notices() -> Vec<LogoutNotice> {
    let text = |text: &str| [&[0, u8::try_from(text.len()).unwrap_or(0)], text.as_bytes()].concat();
    let before = [vec![1], text("app"), text("https://app.example.org/bye")].concat();
    let after = [text("joe"), vec![0, 0]].concat();
    (0..=u8::MAX)
        .filter_map(|alg| LogoutNotice::decode(&[&before[..], &[alg], &after].concat()).ok())
        .collect()
}

fn signed(shell: &Keyed<Mem, SoftCustody>, now: u64) -> Result<Vec<String>, String> {
    let ring = current(&shell.mem)?;
    let provider = provider_of(&ring)?;
    let mut tokens = Vec::new();
    for notice in notices() {
        let outcome = ok(drive(
            provider.logout_request(&notice, at(now), &mut seeded(now)),
            &mut MemStore::new(),
            &shell.custody().signer(&ring),
            &mut |_| None,
            at(now),
            &mut seeded(now),
        ))?;
        let Outcome::LogoutRequest(request) = outcome else {
            return Err(format!("no token at {now}: {outcome:?}"));
        };
        let body = ok(String::from_utf8(request.body().to_vec()))?;
        let token = body.strip_prefix("logout_token=").ok_or("another form")?;
        tokens.push(token.to_owned());
    }
    Ok(tokens)
}

/// The key of the published list by which each token verifies.
fn verified(
    shell: &Keyed<Mem, SoftCustody>,
    tokens: &[String],
) -> Result<Vec<Option<Kid>>, String> {
    let list = jwks(&provider_of(&current(&shell.mem)?)?)?;
    let set = ok(JwkSet::decode_public(&list))?;
    let by = |token: &String| -> Result<Option<Kid>, String> {
        let mut found = None;
        for entry in set.entries() {
            let JwkEntry::Public(jwk) = entry else {
                return Err("a secret key is published".to_owned());
            };
            let (key, jws) = (ok(AnyVerifyKey::from_jwk(jwk))?, ok(Jws::parse(token))?);
            let named = jws.kids().first().cloned();
            match jws.verify_any(&key).map_err(|e| e.kind()) {
                Ok(_) => {
                    assert_eq!(named.as_ref(), jwk.kid());
                    found = named;
                }
                Err(Refused::AlgMismatch | Refused::BadSignature) => {}
                Err(other) => return Err(format!("{other:?}")),
            }
        }
        Ok(found)
    };
    tokens.iter().map(by).collect()
}

#[test]
fn a_token_of_each_algorithm_outlives_the_rotation_of_its_key_and_not_its_retirement() -> Check {
    let shell = keyed(Mem::new(), soft()?);
    let asked = asking("ML-DSA-65", "ML-DSA-65")?;
    let run = |seed, secs| {
        shell.mem.seed.set(seed);
        changed(&shell, &asked, secs)
    };
    run(100, T0)?;
    let first = T0 + EMERGENCY_LEAD_SECS;
    let before = signed(&shell, first)?;
    let old = verified(&shell, &before)?;
    assert!(old.iter().all(Option::is_some), "{old:?}");
    let ring = current(&shell.mem)?;
    let mut algs = Vec::new();
    for kid in old.iter().flatten() {
        let entry = ring.entries().iter().find(|entry| entry.kid() == kid);
        algs.push(entry.ok_or("no such key")?.alg());
    }
    assert_eq!(algs, [TokenAlg::Es256, TokenAlg::Rs256, TokenAlg::MlDsa65]);

    let second = first + ROTATE_SECS;
    run(200, second - STANDARD_LEAD_SECS)?;
    assert_eq!(verified(&shell, &signed(&shell, second - 1)?)?, old);
    let after = signed(&shell, second)?;
    let new = verified(&shell, &after)?;
    assert!(
        new.iter().all(|kid| kid.is_some() && !old.contains(kid)),
        "{new:?}"
    );

    let retired = second + RETIRE_AFTER_SECS;
    run(300, retired - 1)?;
    assert_eq!(verified(&shell, &before)?, old);
    assert_eq!(run(400, retired)?.removed().len(), 6);
    assert_eq!(verified(&shell, &before)?, vec![None; old.len()]);
    assert_eq!(verified(&shell, &after)?, new);
    let left = jwks_kids(&provider_of(&current(&shell.mem)?)?)?;
    assert!(
        old.iter()
            .flatten()
            .all(|kid| !left.contains(&kid.as_str().to_owned()))
    );
    Ok(())
}

#[test]
fn a_run_makes_no_key_for_a_ring_that_is_empty_or_unread() -> Check {
    let e1 = es(1)?;
    let none = keyed(seeded_with(&[])?, Held(held(5)?));
    none.mem.forget();
    let Ok(Run::Changed(plan)) = run(&none, T0)? else {
        return Err("a ring of no key was filled".to_owned());
    };
    assert!(plan.is_empty());
    assert_eq!(none.mem.calls(), loads(2));
    assert!(current(&none.mem)?.entries().is_empty());
    let torn = keyed(Mem::new(), Held(held(5)?));
    seed(&torn.mem, vec![0x01, 1], Vec::new())?;
    torn.mem.forget();
    assert_eq!(run(&torn, T0)?, Err(RunError::Ring(RingError::Row)));
    assert_eq!(torn.mem.calls(), loads(1));
    let gone = keyed(Mem::new(), Held(held(5)?));
    seed(&gone.mem, head_of(&[&e1])?, Vec::new())?;
    gone.mem.forget();
    assert_eq!(run(&gone, T0)?, Err(RunError::Ring(RingError::Row)));
    assert_eq!(gone.mem.calls(), loads(2));
    let store = keyed(Mem::new(), Held(held(5)?));
    store.mem.script(0, Script::Fail(RpcError::Store));
    store.mem.forget();
    assert_eq!(run(&store, T0)?, Err(RunError::Ring(RingError::Store)));
    assert_eq!(store.mem.calls(), loads(3));
    Ok(())
}

#[test]
fn two_first_runs_make_one_ring() -> Check {
    let winner = keyed(Mem::new(), Held(held(3)?));
    assert!(matches!(run(&winner, T0)?, Ok(Run::Started(_))));
    let made = current(&winner.mem)?;
    let late = keyed(Mem::new(), Held(held(4)?));
    let start = ok(Ring::start(made.entries().to_vec(), &mut seeded(901)))?;
    late.mem.script(
        2,
        Script::Hook(Box::new(move |store: &mut Object0| {
            ok(ok(store.apply(&start, at(T0)))?)?;
            Ok(())
        })),
    );
    late.mem.seed.set(200);
    late.mem.forget();
    assert_eq!(run(&late, T0)?, Err(RunError::Conflict));
    assert_eq!(late.mem.calls(), calls_of(2, 1));
    assert_eq!(current(&late.mem)?.entries(), made.entries());
    let lost = entry_of(jwk(4)?)?;
    assert!(slot_is_absent(&late.mem, &lost)?);
    Ok(())
}

fn entry_of(jwk: Jwk) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        Generated::new(jwk, wrapped(1)),
        KeyPurpose::IdToken,
        TokenAlg::Es256,
        KeyLead::Emergency,
        at(T0),
    ))
}

#[test]
fn first_keys_that_would_sign_nothing_are_not_written() -> Check {
    let bare = Mem::new();
    bare.forget();
    let refused = Err(RunError::Custody(CustodyError::Unsupported));
    assert_eq!(run(&bare, T0)?, refused);
    assert_eq!(bare.calls(), loads(2));
    assert_eq!(read(&bare)?, Ok(None));
    for lacking in [ID_RS, AT_RS] {
        let mut keys = held(5)?;
        keys.retain(|(pair, _)| *pair != lacking);
        let part = keyed(Mem::new(), Held(keys));
        part.mem.forget();
        assert_eq!(run(&part, T0)?, refused);
        assert_eq!(part.mem.calls(), loads(2));
        assert_eq!(read(&part.mem)?, Ok(None));
    }
    let broken = keyed(Mem::new(), Broken);
    broken.mem.forget();
    assert_eq!(
        run(&broken, T0)?,
        Err(RunError::Custody(CustodyError::Runtime))
    );
    assert_eq!(broken.mem.calls(), loads(2));
    let key = keyed(
        Mem::new(),
        Held(vec![(ID_RS, Generated::new(jwk(9)?, wrapped(1)))]),
    );
    key.mem.forget();
    assert_eq!(run(&key, T0)?, Err(RunError::Ring(RingError::Key)));
    assert_eq!(key.mem.calls(), loads(2));
    let lost = keyed(Mem::new(), Held(held(5)?));
    lost.mem.script(2, Script::Fail(RpcError::Store));
    lost.mem.forget();
    assert_eq!(run(&lost, T0)?, Err(RunError::Lost));
    assert_eq!(lost.mem.calls(), calls_of(2, 3));
    assert_eq!(read(&lost.mem)?, Ok(None));
    lost.mem.stuck.borrow_mut().clear();
    lost.mem.seed.set(200);
    let Ok(Run::Started(made)) = run(&lost, T0 + 3_600)? else {
        return Err("the next run started no ring".to_owned());
    };
    assert_eq!(made.filled(), [ID_ES, ID_RS, AT_RS]);
    assert_eq!(made.failed(), [AT_ES].map(unsupported));
    Ok(())
}
