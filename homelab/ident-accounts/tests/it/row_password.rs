//! Every hash here is node's `crypto.argon2Sync` with the pepper as its `secret`.
use ident_accounts::{HashReply, HashRequest, Method, Refusal, Signal};
use ident_base::Secret;
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};

use crate::world;

use world::{CODE, Check, NOW, PASSWORD, World, attempts_row, golden, pair_row, peppered};

const CURRENT: &str = "$argon2id$v=19$m=65536,t=3,p=4,keyid=Ag$EREREREREREREREREREREQ$+YLYLvMJP1vjuWbq/ZQ3neGRsTDBsd+feau2G2Aqhnc";
const OLDER_PEPPER: &str = "$argon2id$v=19$m=65536,t=3,p=4,keyid=AQ$EREREREREREREREREREREQ$jbz+E3pYFpsSfKAnogJcGCjVSAYnUGVog1QgECCYqI0";
const LOWER_COST: &str = "$argon2id$v=19$m=19456,t=2,p=1,keyid=Ag$EREREREREREREREREREREQ$PD2gcH1cCqDIgqN3ZklP3CXZdArIrWPM8nc/+qK3INo";
const SALT: [u8; 16] = [11; 16];
const AGAIN: &str = "$argon2id$v=19$m=65536,t=3,p=4,keyid=Ag$CwsLCwsLCwsLCwsLCwsLCw$41oeBa/nU2pUJvBGt/J1U2zMrSOu0/ra5pZd+UtueTA";

fn computed(request: &HashRequest) -> Option<Secret<32>> {
    let id = u8::try_from(request.pepper().get()).ok()?;
    let pepper = Pepper::new(PepperId::new(id), vec![0x4f + id; 32]).ok()?;
    let cost = Cost::new(
        Memory::kib(request.memory_kib()),
        Passes::new(request.passes()),
        Lanes::new(request.lanes()),
    );
    password_tag(request.password(), request.salt(), cost.ok()?, &pepper).ok()
}

fn hasher(request: &HashRequest) -> HashReply {
    computed(request).map_or(HashReply::Unavailable, HashReply::Tag)
}

#[test]
fn a_match_under_an_older_pepper_or_a_lower_cost_is_hashed_again() -> Check {
    let one = [65_536, 3, 4];
    for (stored, first, again) in [
        (CURRENT, (2, one), None),
        (OLDER_PEPPER, (1, one), Some(AGAIN)),
        (LOWER_COST, (2, [19_456, 2, 1]), Some(AGAIN)),
    ] {
        let mut w = World::paired(peppered(&[2, 1])?, stored)?;
        w.hashed = hasher;
        let (outcome, asked) = w.login("ada", PASSWORD, CODE, NOW)?;
        assert_eq!(outcome.signals(), [Signal::Login(Method::PasswordTotp)]);
        assert_eq!(w.sessions(), 1, "{stored}");
        let hash = |salt, (pepper, cost)| (PASSWORD.as_bytes().to_vec(), salt, pepper, cost);
        let mut hashes = vec![hash([0x11; 16], first)];
        hashes.extend(again.map(|_| hash(SALT, (2, one))));
        assert_eq!(asked.hashes, hashes, "{stored}");
        let row = pair_row(again.unwrap_or(stored), 2, &golden("pair")?, 7);
        assert_eq!(w.row(&w.pair_key()), Some(row), "{stored}");
    }
    Ok(())
}

#[test]
fn a_password_that_does_not_match_is_never_hashed_again() -> Check {
    for stored in [CURRENT, OLDER_PEPPER, LOWER_COST] {
        let mut w = World::paired(peppered(&[2, 1])?, stored)?;
        w.hashed = hasher;
        let (outcome, asked) = w.login("ada", "correct horse battery stapld", CODE, NOW)?;
        let refused = outcome.verdict().as_ref().err();
        assert_eq!(refused, Some(&Refusal::Rejected), "{stored}");
        assert_eq!(asked.hashes.len(), 1, "{stored}");
        let row = pair_row(stored, 2, &golden("pair")?, 7);
        assert_eq!(w.row(&w.pair_key()), Some(row), "{stored}");
        assert_eq!(w.attempts(), Some(attempts_row(1, NOW)), "{stored}");
    }
    Ok(())
}
