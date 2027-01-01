use std::collections::BTreeMap;

use ident_accounts::{
    AccountId, AccountView, AuditCursor, Config, Core, Delivery, Email, FullName, Group, Groups,
    Invitee, Key, KeyVersion, PepperVersion, Refusal, Role, RosterPage, Secrets, ServiceName,
    SessionId, SessionToken, SetupToken, Step, Username,
};
use ident_base::{Digest, Secret, b64url_decode, b64url_encode};
use ident_testkit::seeded;
use ident_webauthn_rp::{Origin, RpId};
use sha2::{Digest as _, Sha256};

use super::{Any, Check, NOW, OPENED, World, at, digest, field, peppered, phc};

pub(crate) type Rows = BTreeMap<Key, Vec<u8>>;

pub(crate) const ADA: u8 = 9;
pub(crate) const BOSS: u8 = 1;
pub(crate) const DEPUTY: u8 = 2;
pub(crate) const END: u64 = NOW + 10;
pub(crate) const NOBODY: u8 = 77;

pub(crate) fn acct(id: u8) -> Any<AccountId> {
    Ok(AccountId::parse(&b64url_encode(&[id; 16]))?)
}

pub(crate) fn raw(account: &AccountId) -> Any<Vec<u8>> {
    Ok(b64url_decode(&account.to_string())?)
}

fn hashed(text: &str) -> Digest {
    Digest::from_bytes(Sha256::digest(text.as_bytes()).into())
}

pub(crate) fn username_key(name: &str) -> Key {
    Key::Username(hashed(name))
}

pub(crate) fn email_key(name: &str) -> Key {
    Key::Email(hashed(&format!("{name}@example.org")))
}

#[derive(Clone)]
pub(crate) struct Person {
    pub(crate) name: &'static str,
    pub(crate) full: &'static str,
    pub(crate) email: &'static str,
    pub(crate) groups: &'static [&'static str],
    pub(crate) role: u8,
    pub(crate) standing: u8,
    pub(crate) end: Option<u64>,
    pub(crate) epoch: u64,
    /// 0 for an address a mail was read at, 1 for one with nothing behind it, 2 for one vouched
    /// for.
    pub(crate) proof: u8,
}

impl Person {
    pub(crate) const fn new(name: &'static str, role: u8) -> Self {
        Self {
            name,
            full: name,
            email: name,
            groups: &[],
            role,
            standing: 1,
            end: None,
            epoch: 5,
            proof: 0,
        }
    }

    pub(crate) fn row(&self) -> Any<Vec<u8>> {
        let address = format!("{}@example.org", self.email);
        let mut row = [&[1, 1][..], &field(self.name.as_bytes())].concat();
        row.extend(field(address.as_bytes()));
        row.extend(field(self.full.as_bytes()));
        row.push(u8::try_from(self.groups.len())?);
        for group in self.groups {
            row.extend(field(group.as_bytes()));
        }
        row.extend([self.role, self.standing, u8::from(self.end.is_some())]);
        row.extend(
            self.end
                .map_or_else(Vec::new, |end| end.to_be_bytes().to_vec()),
        );
        row.extend(self.epoch.to_be_bytes());
        row.push(self.proof);
        Ok(row)
    }
}

pub(crate) fn email_row(account: &AccountId) -> Any<Vec<u8>> {
    Ok([&[1, 14][..], &raw(account)?].concat())
}

pub(crate) fn username_row(account: &AccountId) -> Any<Vec<u8>> {
    Ok([&[1, 15, 1][..], &raw(account)?].concat())
}

pub(crate) fn roster_row(listed: &[(AccountId, &str)]) -> Any<Vec<u8>> {
    let mut row = vec![1, 17, u8::try_from(listed.len())?];
    for (account, name) in listed {
        row.extend(raw(account)?);
        row.extend(field(name.as_bytes()));
    }
    Ok(row)
}

pub(crate) fn due_row(entries: &[(AccountId, u64)]) -> Any<Vec<u8>> {
    let mut row = vec![1, 24, u8::try_from(entries.len())?];
    for (account, at) in entries {
        row.extend(raw(account)?);
        row.extend(at.to_be_bytes());
    }
    Ok(row)
}

pub(crate) fn withdrawn_row(entries: &[(AccountId, u64)]) -> Any<Vec<u8>> {
    let mut row = vec![1, 20, u8::try_from(entries.len())?];
    for (account, epoch) in entries {
        row.extend(raw(account)?);
        row.extend(epoch.to_be_bytes());
    }
    Ok(row)
}

/// `hold`: 0 invited, 1 moved, 2 deleted, 3 moving.
pub(crate) fn loose_row(hold: u8, name: &str, emails: &[&str]) -> Any<Vec<u8>> {
    let mut row = vec![1, 19, hold];
    row.extend(hashed(name).as_bytes());
    row.push(u8::try_from(emails.len())?);
    for email in emails {
        row.extend(hashed(&format!("{email}@example.org")).as_bytes());
    }
    Ok(row)
}

pub(crate) fn link_row(cause: u8, epoch: u64) -> Vec<u8> {
    let (epoch, issued) = (epoch.to_be_bytes(), NOW.to_be_bytes());
    [&[1, 5, cause][..], &epoch, &issued].concat()
}

pub(crate) type By<'a> = (Option<u8>, Option<u8>, Option<&'a str>);

pub(crate) const BY_BOSS: By<'static> = (Some(BOSS), Some(BOSS), None);

pub(crate) fn audit_row(event: &[u8], (actor, session, client): By<'_>) -> Vec<u8> {
    let mut row = [&[1, 12][..], &NOW.to_be_bytes(), event].concat();
    for named in [actor, session] {
        row.push(u8::from(named.is_some()));
        row.extend(named.map_or_else(Vec::new, |id| vec![id; 16]));
    }
    row.push(u8::from(client.is_some()));
    row.extend(client.map_or_else(Vec::new, |client| field(client.as_bytes())));
    row
}

pub(crate) fn head_row(next: u64) -> Vec<u8> {
    [&[1, 11][..], &next.to_be_bytes()].concat()
}

pub(crate) fn note(rows: &mut Rows, account: &AccountId, event: &[u8], by: By<'_>) -> Check {
    let head = Key::AuditHead(account.clone());
    let next = match rows.get(&head) {
        Some(row) => match row.strip_prefix(&[1, 11]) {
            Some(next) => u64::from_be_bytes(next.try_into()?),
            None => return Err("no head".into()),
        },
        None => 0,
    };
    let entry = Key::Audit(account.clone(), next);
    assert!(!rows.contains_key(&entry));
    rows.insert(entry, audit_row(event, by));
    rows.insert(head, head_row(next + 1));
    Ok(())
}

pub(crate) struct Office {
    pub(crate) w: World,
    pub(crate) boss: SessionToken,
    pub(crate) deputy: SessionToken,
    pub(crate) ada: SessionToken,
}

impl Office {
    pub(crate) fn new() -> Any<Self> {
        let mut w = World::paired(peppered(&[1])?, &phc(&[0x11; 16]))?;
        w.person(ADA, &Person::new("ada", 0))?;
        w.person(BOSS, &Person::new("boss", 1))?;
        w.person(DEPUTY, &Person::new("deputy", 1))?;
        let listed = [
            (acct(ADA)?, "ada"),
            (acct(BOSS)?, "boss"),
            (acct(DEPUTY)?, "deputy"),
        ];
        w.set(Key::Roster(0), &roster_row(&listed)?)?;
        Ok(Self {
            boss: w.sign_in(BOSS)?,
            deputy: w.sign_in(DEPUTY)?,
            ada: w.sign_in(ADA)?,
            w,
        })
    }
}

impl World {
    pub(crate) fn person(&mut self, id: u8, person: &Person) -> Check {
        let account = acct(id)?;
        self.set(username_key(person.name), &username_row(&account)?)?;
        self.set(email_key(person.email), &email_row(&account)?)?;
        self.set(Key::Identity(account), &person.row()?)
    }

    pub(crate) fn sign_in(&mut self, id: u8) -> Any<SessionToken> {
        let (account, secret, time) = (acct(id)?, 200 + id, OPENED.to_be_bytes());
        let row = [&[1, 2][..], &[id; 16], &[0], &time, &time, &time].concat();
        let row = [&row[..], &5_u64.to_be_bytes()].concat();
        self.set(Key::Session(account.clone(), digest(secret)), &row)?;
        let listed = [&[1, 3, 1][..], &[id; 16], digest(secret).as_bytes(), &time].concat();
        self.set(Key::Sessions(account.clone()), &listed)?;
        let text = format!("{account}.{}", b64url_encode(&[secret; 32]));
        Ok(SessionToken::parse(&text)?)
    }
}

pub(crate) fn invitee(name: &str, email: &str, role: Role) -> Any<Invitee> {
    Ok(Invitee::new(
        Username::parse(name)?,
        address(email)?,
        FullName::parse(name)?,
        role,
        Groups::new(Vec::new())?,
    ))
}

pub(crate) fn address(name: &str) -> Any<Email> {
    Ok(Email::parse(&format!("{name}@example.org"))?)
}

pub(crate) type Told = Any<Option<Refusal>>;

pub(crate) fn told<T: 'static>(
    w: &mut World,
    step: Step<Result<T, Refusal>>,
    cut: Option<usize>,
) -> Told {
    if let Some(commits) = cut {
        return w.cut(step, commits).map(|_| None);
    }
    Ok(w.drive(step)?.0.into_parts().0.err())
}

/// An account as the administrator's page shows it.
pub(crate) fn shown(
    w: &mut World,
    token: &SessionToken,
    who: &AccountId,
    now: u64,
) -> Any<Option<AccountView>> {
    let step = w.core.user(token, who, at(now));
    Ok(w.drive(step)?.0.into_parts().0.ok())
}

pub(crate) fn email_of(
    w: &mut World,
    token: &SessionToken,
    who: &AccountId,
    now: u64,
) -> Any<Email> {
    let view = shown(w, token, who, now)?;
    view.map_or_else(|| address("ada"), |view| Ok(view.email().clone()))
}

pub(crate) type Op = fn(&mut World, &SessionToken, &AccountId, u64, Option<usize>) -> Told;

pub(crate) const CHANGES: [(&str, Op, u8); 12] = [
    (
        "invite",
        |w, t, _, now, cut| {
            let person = invitee("grace", "grace", Role::Member)?;
            let account = w.newcomer();
            let step = (w.core).invite(t, &account, person, Delivery::Copy, at(now));
            told(w, step, cut)
        },
        6,
    ),
    (
        "admin_link",
        |w, t, who, now, cut| {
            let step = w.core.admin_link(t, who, at(now));
            told(w, step, cut)
        },
        16,
    ),
    (
        "disable",
        |w, t, who, now, cut| {
            let step = w.core.disable(t, who, at(now));
            told(w, step, cut)
        },
        20,
    ),
    (
        "enable",
        |w, t, who, now, cut| {
            let step = w.core.enable(t, who, at(now));
            told(w, step, cut)
        },
        21,
    ),
    (
        "delete",
        |w, t, who, now, cut| {
            let step = w.core.delete(t, who, at(now));
            told(w, step, cut)
        },
        22,
    ),
    (
        "set_groups",
        |w, t, who, now, cut| {
            let (none, staff) = (Groups::new(Vec::new())?, Group::parse("staff")?);
            let groups = Groups::new(vec![staff])?;
            let step = w.core.set_groups(t, who, none, groups, at(now));
            told(w, step, cut)
        },
        19,
    ),
    (
        "change_email",
        |w, t, who, now, cut| {
            let from = email_of(w, t, who, now)?;
            let step = w
                .core
                .change_email(t, who, from, address("lovelace")?, false, at(now));
            told(w, step, cut)
        },
        18,
    ),
    (
        "user_sessions_end",
        |w, t, who, now, cut| {
            let step = w.core.user_sessions_end(t, who, at(now));
            told(w, step, cut)
        },
        5,
    ),
    (
        "set_end",
        |w, t, who, now, cut| {
            let from = shown(w, t, who, now)?.and_then(|view| view.end());
            let step = w.core.set_end(t, who, from, Some(at(END)), at(now));
            told(w, step, cut)
        },
        25,
    ),
    (
        "change_name",
        |w, t, who, now, cut| {
            let to = FullName::parse("Ada L")?;
            let from =
                shown(w, t, who, now)?.map_or_else(|| to.clone(), |view| view.name().clone());
            let step = w.core.change_name(t, who, from, to, at(now));
            told(w, step, cut)
        },
        27,
    ),
    (
        "vouch",
        |w, t, who, now, cut| {
            let step = w.core.vouch(t, who, address("ada")?, at(now));
            told(w, step, cut)
        },
        28,
    ),
    (
        "open",
        |w, t, who, now, cut| {
            let step = w.core.open(t, who, at(now));
            told(w, step, cut)
        },
        29,
    ),
];

pub(crate) const READS: [(&str, Op); 4] = [
    ("users", |w, t, _, now, cut| {
        let step = w.core.users(t, RosterPage::first(), at(now));
        told(w, step, cut)
    }),
    ("user", |w, t, who, now, cut| {
        let step = w.core.user(t, who, at(now));
        told(w, step, cut)
    }),
    ("user_sessions", |w, t, who, now, cut| {
        let step = w.core.user_sessions(t, who, at(now));
        told(w, step, cut)
    }),
    ("audit", |w, t, who, now, cut| {
        let step = w.core.audit(t, who, AuditCursor::newest(), at(now));
        told(w, step, cut)
    }),
];

const ONES: [(&str, Op); 3] = [
    ("set_role", |w, t, who, now, cut| {
        let step = w.core.set_role(t, who, Role::Member, Role::Admin, at(now));
        told(w, step, cut)
    }),
    ("mail_link", |w, t, who, now, cut| {
        let step = w.core.mail_link(t, who, at(now));
        told(w, step, cut)
    }),
    ("user_session_end", |w, t, who, now, cut| {
        let session = SessionId::parse(&ident_base::b64url_encode(&[ADA; 16]))?;
        let step = w.core.user_session_end(t, who, &session, at(now));
        told(w, step, cut)
    }),
];

pub(crate) fn gated() -> impl Iterator<Item = (&'static str, Op)> {
    let changes = CHANGES.into_iter().map(|(name, op, ..)| (name, op));
    changes.chain(READS).chain(ONES)
}

pub(crate) fn unfounded() -> Any<(World, SetupToken)> {
    let mut w = World::new()?;
    let token = SetupToken::generate(&mut seeded(30));
    w.core = with_setup(&token)?;
    Ok((w, token))
}

pub(crate) fn with_setup(token: &SetupToken) -> Any<Core> {
    let secrets = Secrets::new(
        KeyVersion::new(2),
        Secret::new([0x51; 32]),
        PepperVersion::new(1),
    );
    Ok(Core::new(Config::new(
        RpId::parse("example.org")?,
        Origin::parse("https://example.org")?,
        ServiceName::parse("Example & Co")?,
        secrets,
        Some(token.digest()),
    )))
}
