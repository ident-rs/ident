use std::collections::BTreeSet;

use ident_base::UnixTime;
use ident_webauthn_rp::CredentialId;

use super::{CopyError, Restored, RestoredRow, StoreCopy};
use crate::account::EmailProof;
use crate::audit::AuditEvent;
use crate::names::{AccountId, CredentialLabel, Email, Role, Standing, Username};
use crate::rig::{T0, ada, at, ok};
use crate::store::{
    AuditRow, BrowsersRow, Hold, Identity, Key, LooseRow, PasskeyEntry, Record, Row, Stand,
    UntoldRow, email_key, username_digest, username_key,
};

type Check = Result<(), String>;

const BOSS: u8 = 1;
const ADA: u8 = 2;
const EVE: u8 = 3;

fn acct(n: u8) -> AccountId {
    AccountId::from_bytes([n; 16])
}

fn person(name: &str, role: Role, standing: Standing) -> Result<Identity, String> {
    Ok(Identity {
        username: ok(Username::parse(name))?,
        email: ok(Email::parse(&format!("{name}@example.org")))?,
        role,
        ..ada(standing, 5)?
    })
}

fn golden(name: &str) -> Result<&'static str, String> {
    include_str!("../../tests/golden/records.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .ok_or_else(|| name.to_owned())
}

fn pair() -> Result<Row, String> {
    let record = ok(Record::decode(&ident_testkit::unhex(golden("pair")?)))?;
    Ok(record.into_row())
}

fn credential(n: u8) -> Result<CredentialId, String> {
    ok(CredentialId::from_bytes(&[n; 16]))
}

fn reservation(n: u8, account: u8) -> Result<(Key, Row), String> {
    let user = format!("0010{}", format!("{account:02x}").repeat(16));
    let line = golden("passkey_credential")?.replacen("000475736572", &user, 1);
    let record = ok(Record::decode(&ident_testkit::unhex(&line)))?;
    let key = Key::Passkey(ident_webauthn_rp::Key::Credential(credential(n)?));
    Ok((key, record.into_row()))
}

fn listed(ids: &[u8]) -> Result<Row, String> {
    let entry = |n: &u8| {
        Ok(PasskeyEntry {
            id: credential(*n)?,
            label: ok(CredentialLabel::parse("Laptop"))?,
            added: T0,
        })
    };
    Ok(Row::PasskeysOf(
        ids.iter().map(entry).collect::<Result<_, String>>()?,
    ))
}

struct Kept {
    accounts: Vec<u8>,
    rows: Vec<(Key, Row)>,
}

impl Kept {
    fn new() -> Result<Self, String> {
        let boss = person("boss", Role::Admin, Standing::Active)?;
        let ada = person("ada", Role::Member, Standing::Active)?;
        let roster = vec![
            (acct(BOSS), boss.username.clone()),
            (acct(ADA), ada.username.clone()),
        ];
        let claims = [(BOSS, &boss), (ADA, &ada)].map(|(id, one)| {
            [
                (username_key(&one.username), Row::Username(Some(acct(id)))),
                (email_key(&one.email), Row::Email(acct(id))),
            ]
        });
        let mut rows: Vec<(Key, Row)> = claims.into_iter().flatten().collect();
        rows.extend([
            (Key::Founded, Row::Founded(acct(BOSS))),
            (Key::Roster(0), Row::Roster(roster)),
            (Key::Identity(acct(BOSS)), Row::Identity(boss)),
            (Key::PasskeysOf(acct(BOSS)), listed(&[9])?),
            (Key::Identity(acct(ADA)), Row::Identity(ada)),
            (Key::Pair(acct(ADA)), pair()?),
            reservation(9, BOSS)?,
        ]);
        Ok(Self {
            accounts: vec![BOSS, ADA],
            rows,
        })
    }

    fn put(&mut self, key: Key, row: Row) {
        self.rows.retain(|(held, _)| *held != key);
        self.rows.push((key, row));
    }

    fn add(&mut self, id: u8, one: Identity) {
        for (key, row) in &mut self.rows {
            if let (Key::Roster(0), Row::Roster(entries)) = (key, row) {
                entries.push((acct(id), one.username.clone()));
            }
        }
        self.accounts.push(id);
        self.put(username_key(&one.username), Row::Username(Some(acct(id))));
        self.put(email_key(&one.email), Row::Email(acct(id)));
        self.put(Key::Identity(acct(id)), Row::Identity(one));
    }

    fn copy(&self) -> Result<StoreCopy, CopyError> {
        let mut copy = StoreCopy::new();
        for id in &self.accounts {
            copy.account(&acct(*id))?;
        }
        for (key, row) in &self.rows {
            let record = Record::from_row(row.clone()).encode();
            copy.row(&key.domain(), &key.encode(), None, &record)?;
        }
        Ok(copy)
    }

    fn restored(&self, chosen: &[u8]) -> Result<Restored, CopyError> {
        let chosen: BTreeSet<AccountId> = chosen.iter().copied().map(acct).collect();
        self.copy()?.restored(&chosen, at(T0))
    }
}

fn row<'a>(restored: &'a Restored, key: &Key) -> Option<&'a Row> {
    let mut rows = restored.rows.iter();
    rows.find(|row| row.key == *key).map(|row| row.record.row())
}

fn identity(restored: &Restored, id: u8) -> Result<&Identity, String> {
    match row(restored, &Key::Identity(acct(id))) {
        Some(Row::Identity(one)) => Ok(one),
        other => Err(format!("{other:?}")),
    }
}

#[test]
fn a_whole_copy_comes_back_with_every_epoch_risen_and_only_the_chosen_admin_let_in() -> Check {
    let mut kept = Kept::new()?;
    let off = person("eve", Role::Admin, Standing::Disabled)?;
    kept.add(EVE, off);
    let restored = ok(kept.restored(&[BOSS]))?;
    for (id, standing) in [
        (BOSS, Standing::Active),
        (ADA, Standing::Held),
        (EVE, Standing::Disabled),
    ] {
        let one = identity(&restored, id)?;
        assert_eq!((one.standing.kept(), one.epoch), (standing, 6), "{id}");
        let none = Row::Browsers(BrowsersRow {
            epoch: 6,
            day: 0,
            mailed: 0,
            known: Vec::new(),
        });
        assert_eq!(row(&restored, &Key::Browsers(acct(id))), Some(&none));
    }
    let others = |key: &Key| !matches!(key, Key::Identity(_) | Key::Browsers(_));
    let mut before: Vec<(Key, Row)> = kept.rows.clone();
    before.retain(|(key, _)| others(key));
    before.sort_by(|a, b| a.0.cmp(&b.0));
    let mut after: Vec<(Key, Row)> = restored.rows.iter().map(pairs).collect();
    after.retain(|(key, _)| others(key));
    after.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(after, before);
    assert_eq!(restored.accounts, [acct(BOSS), acct(ADA), acct(EVE)]);
    let told = (restored.without_address, restored.without_passkeys);
    assert_eq!((told, restored.unfinished), ((vec![], vec![]), 0));
    Ok(())
}

fn pairs(row: &RestoredRow) -> (Key, Row) {
    (row.key.clone(), row.record.row().clone())
}

#[test]
fn a_copy_names_the_versions_that_its_pairs_need() -> Check {
    let mut kept = Kept::new()?;
    let versions = |kept: &Kept| {
        let (keys, peppers) = ok(kept.copy())?.versions();
        let keys: Vec<u32> = keys.iter().map(|one| one.get()).collect();
        let peppers: Vec<u32> = peppers.iter().map(|one| one.get()).collect();
        Ok::<_, String>((keys, peppers))
    };
    assert_eq!(versions(&kept)?, (vec![1], vec![]));
    let Row::Pair(mut pair) = pair()? else {
        return Err("no pair".to_owned());
    };
    pair.hash = pair.hash.replace(",p=1$", ",p=1,keyid=Ag$");
    pair.seal_version = 3;
    kept.put(Key::Pair(acct(BOSS)), Row::Pair(pair));
    assert_eq!(versions(&kept)?, (vec![1, 3], vec![2]));
    Ok(())
}

#[test]
fn only_an_admin_who_could_sign_in_is_chosen() -> Check {
    let mut kept = Kept::new()?;
    kept.add(EVE, person("eve", Role::Admin, Standing::Disabled)?);
    kept.put(Key::Pair(acct(EVE)), pair()?);
    kept.add(4, person("new", Role::Admin, Standing::Pending)?);
    let mut ended = person("old", Role::Admin, Standing::Active)?;
    ended.standing = Stand::new(Standing::Active).ending(Some(T0));
    kept.add(5, ended);
    kept.put(Key::Pair(acct(5)), pair()?);
    kept.add(6, person("held", Role::Admin, Standing::Held)?);
    kept.put(Key::Pair(acct(6)), pair()?);
    let admins = ok(kept.copy())?.administrators(at(T0));
    let said: Vec<_> = admins
        .iter()
        .map(|one| (one.username.as_str(), one.standing))
        .collect();
    assert_eq!(
        said,
        [
            ("boss", Standing::Active),
            ("eve", Standing::Disabled),
            ("new", Standing::Pending),
            ("old", Standing::Ended),
            ("held", Standing::Active),
        ]
    );
    for wrong in [&[][..], &[ADA], &[EVE], &[4], &[5], &[77], &[BOSS, ADA]] {
        assert_eq!(kept.restored(wrong), Err(CopyError::Chosen), "{wrong:?}");
    }
    let restored = ok(kept.restored(&[6]))?;
    assert_eq!(identity(&restored, 6)?.standing.kept(), Standing::Active);
    assert_eq!(identity(&restored, BOSS)?.standing.kept(), Standing::Held);
    Ok(())
}

#[test]
fn the_head_of_a_log_is_above_its_last_row() -> Check {
    let entry = Row::Audit(AuditRow {
        at: T0,
        event: AuditEvent::LoggedIn,
        actor: None,
        session: None,
        client: None,
    });
    let head = Key::AuditHead(acct(ADA));
    for (before, after) in [(None, 9), (Some(3), 9), (Some(9), 9), (Some(12), 12)] {
        let mut kept = Kept::new()?;
        kept.put(Key::Audit(acct(ADA), 2), entry.clone());
        kept.put(Key::Audit(acct(ADA), 8), entry.clone());
        if let Some(before) = before {
            kept.put(head.clone(), Row::AuditHead(before));
        }
        let restored = ok(kept.restored(&[BOSS]))?;
        assert_eq!(row(&restored, &head), Some(&Row::AuditHead(after)));
        assert_eq!(row(&restored, &Key::AuditHead(acct(BOSS))), None);
    }
    Ok(())
}

#[test]
fn an_address_that_two_have_is_the_later_ones() -> Check {
    let mut kept = Kept::new()?;
    let mut eve = person("eve", Role::Member, Standing::Active)?;
    eve.email = ok(Email::parse("ada@example.org"))?;
    kept.add(EVE, eve.clone());
    kept.put(email_key(&eve.email), Row::Email(acct(ADA)));
    let restored = ok(kept.restored(&[BOSS]))?;
    let claim = row(&restored, &email_key(&eve.email));
    assert_eq!(claim, Some(&Row::Email(acct(EVE))));
    assert_eq!(restored.without_address, [ok(Username::parse("ada"))?]);
    assert_eq!(
        identity(&restored, ADA)?.email_proof,
        EmailProof::Unverified
    );
    assert_eq!(identity(&restored, EVE)?.email_proof, EmailProof::Verified);
    Ok(())
}

#[test]
fn who_has_no_identity_leaves_a_retired_name_alone() -> Check {
    let mut kept = Kept::new()?;
    let eve = person("eve", Role::Member, Standing::Pending)?;
    let name = username_digest(&eve.username);
    kept.add(EVE, eve.clone());
    kept.rows
        .retain(|(key, _)| *key != Key::Identity(acct(EVE)));
    let loose = |emails| {
        Row::Loose(LooseRow {
            hold: Hold::Moved,
            username: name,
            emails,
        })
    };
    kept.put(Key::Loose(acct(EVE)), loose(Vec::new()));
    for id in [EVE, ADA] {
        kept.put(Key::Untold(acct(id)), Row::Untold(UntoldRow::all()));
    }
    let old = ok(Email::parse("old@example.org"))?;
    kept.put(email_key(&old), Row::Email(acct(ADA)));
    kept.put(Key::Loose(acct(ADA)), loose(Vec::new()));
    let restored = ok(kept.restored(&[BOSS]))?;
    assert_eq!(
        row(&restored, &Key::Username(name)),
        Some(&Row::Username(None))
    );
    for gone in [
        email_key(&eve.email),
        email_key(&old),
        Key::Loose(acct(EVE)),
        Key::Loose(acct(ADA)),
        Key::Untold(acct(EVE)),
        Key::Untold(acct(ADA)),
    ] {
        assert_eq!(row(&restored, &gone), None, "{gone:?}");
    }
    let Some(Row::Roster(roster)) = row(&restored, &Key::Roster(0)) else {
        return Err("no roster".to_owned());
    };
    let on: Vec<_> = roster.iter().map(|(id, _)| id.clone()).collect();
    assert_eq!(on, [acct(BOSS), acct(ADA)]);
    assert_eq!((restored.unfinished, restored.accounts), (1, on));
    assert_eq!(restored.every, [BOSS, ADA, EVE].map(acct));
    Ok(())
}

#[test]
fn an_end_that_the_list_lacks_is_put_on_it() -> Check {
    let mut kept = Kept::new()?;
    let mut late = person("eve", Role::Member, Standing::Active)?;
    let end = T0 + 9 * 86_400;
    late.standing = Stand::new(Standing::Active).ending(Some(end));
    kept.add(EVE, late.clone());
    late.username = ok(Username::parse("old"))?;
    late.email = ok(Email::parse("old@example.org"))?;
    late.standing = Stand::new(Standing::Active).ending(Some(T0));
    kept.add(4, late);
    let entry = (acct(EVE), T0 + 2 * 86_400);
    let pages = |restored: &Restored| {
        [0, 1].map(|page| match row(restored, &Key::Due(page)) {
            Some(Row::Due(entries)) => entries.clone(),
            _ => Vec::new(),
        })
    };
    let restored = ok(kept.restored(&[BOSS]))?;
    assert_eq!(pages(&restored), [vec![entry.clone()], vec![]]);
    let full = vec![(acct(77), 1); 64];
    kept.put(Key::Due(0), Row::Due(full.clone()));
    let restored = ok(kept.restored(&[BOSS]))?;
    assert_eq!(pages(&restored), [full, vec![entry]]);
    let earlier = vec![(acct(EVE), T0 + 5)];
    kept.put(Key::Due(0), Row::Due(earlier.clone()));
    let restored = ok(kept.restored(&[BOSS]))?;
    assert_eq!(pages(&restored), [earlier, vec![]]);
    Ok(())
}

#[test]
fn a_copy_that_was_never_founded_is_refused() -> Check {
    let mut kept = Kept::new()?;
    kept.rows.retain(|(key, _)| *key != Key::Founded);
    assert_eq!(kept.restored(&[BOSS]), Err(CopyError::Unfounded));
    Ok(())
}

#[test]
fn a_passkey_that_is_not_there_leaves_the_list() -> Check {
    let mut kept = Kept::new()?;
    kept.put(Key::PasskeysOf(acct(BOSS)), listed(&[8, 9])?);
    kept.put(Key::PasskeysOf(acct(ADA)), listed(&[9])?);
    for (n, account) in [(6, EVE), (7, ADA)] {
        let (key, row) = reservation(n, account)?;
        kept.put(key, row);
    }
    let restored = ok(kept.restored(&[BOSS]))?;
    let held = |n| ok(reservation(n, BOSS)).map(|(key, _)| row(&restored, &key).is_some());
    assert_eq!([held(6)?, held(7)?, held(9)?], [false, false, true]);
    for (id, left) in [(BOSS, &[9][..]), (ADA, &[])] {
        let list = row(&restored, &Key::PasskeysOf(acct(id)));
        assert_eq!(list, Some(&listed(left)?), "{id}");
    }
    let fewer = [("boss", 1), ("ada", 1)];
    for ((name, count), said) in fewer.iter().zip(&restored.without_passkeys) {
        assert_eq!((said.0.as_str(), said.1), (*name, *count));
    }
    assert_eq!(restored.without_passkeys.len(), 2);
    kept.put(Key::PasskeysOf(acct(BOSS)), listed(&[8])?);
    assert_eq!(kept.restored(&[BOSS]), Err(CopyError::Chosen));
    Ok(())
}

#[test]
fn a_row_that_is_not_this_codes_own_is_refused() -> Check {
    let founded = Record::from_row(Row::Founded(acct(BOSS))).encode();
    let head = Record::from_row(Row::AuditHead(4)).encode();
    let session = Record::from_row(Row::Sessions(Vec::new())).encode();
    let own = Key::AuditHead(acct(ADA));
    let long = [&founded[..], &[0]].concat();
    let cases = [
        (Key::Founded, Key::Founded, &long),
        (Key::Founded, Key::Founded, &head),
        (own.clone(), Key::Founded, &head),
        (own, Key::AuditHead(acct(BOSS)), &head),
        (Key::Sessions(acct(ADA)), Key::Sessions(acct(ADA)), &session),
    ];
    for (at, (key, place, record)) in cases.into_iter().enumerate() {
        let read = StoreCopy::new().row(&place.domain(), &key.encode(), None, record);
        assert_eq!(read, Err(CopyError::Row), "{at}");
    }
    let mut copy = StoreCopy::new();
    let (place, key) = (Key::Founded.domain(), Key::Founded.encode());
    ok(copy.row(&place, &key, None, &founded))?;
    let again = copy.row(&place, &key, None, &founded);
    assert_eq!(again, Err(CopyError::Twice));
    ok(copy.account(&acct(ADA)))?;
    assert_eq!(copy.account(&acct(ADA)), Err(CopyError::Twice));
    Ok(())
}

#[test]
fn a_copy_that_contradicts_itself_or_can_not_rise_is_refused() -> Check {
    let mut unlisted = Kept::new()?;
    unlisted.put(Key::Roster(0), Row::Roster(Vec::new()));
    assert_eq!(unlisted.restored(&[BOSS]), Err(CopyError::Unlisted));
    let mut twice = Kept::new()?;
    twice.add(EVE, person("ada", Role::Member, Standing::Active)?);
    assert_eq!(twice.restored(&[BOSS]), Err(CopyError::Twice));
    let mut spent = Kept::new()?;
    let mut last = person("ada", Role::Member, Standing::Active)?;
    last.epoch = u64::MAX;
    spent.put(Key::Identity(acct(ADA)), Row::Identity(last));
    assert_eq!(spent.restored(&[BOSS]), Err(CopyError::Spent));
    Ok(())
}

#[test]
fn a_row_that_has_ended_is_left_out() -> Check {
    let kept = Kept::new()?;
    let mut copy = ok(kept.copy())?;
    let entry = |n| Key::Audit(acct(ADA), n);
    let event = AuditEvent::LoggedIn;
    let row = Record::from_row(Row::Audit(AuditRow {
        at: 1,
        event,
        actor: None,
        session: None,
        client: None,
    }));
    for (n, end) in [(1, T0), (2, T0 + 1)] {
        let end = Some(UnixTime::new(end));
        ok(copy.row(&entry(n).domain(), &entry(n).encode(), end, &row.encode()))?;
    }
    let restored = ok(copy.restored(&BTreeSet::from([acct(BOSS)]), at(T0)))?;
    let ends: Vec<_> = restored
        .rows
        .iter()
        .filter(|row| matches!(row.key, Key::Audit(..)))
        .map(|row| (row.key.clone(), row.expiry))
        .collect();
    assert_eq!(ends, [(entry(2), Some(at(T0 + 1)))]);
    Ok(())
}
