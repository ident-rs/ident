use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use common::Result;
use common::rig::NOW;
use ident_base::{Digest, UnixTime};
use ident_oidc_provider::{Key, MAX_ROTATIONS, Record};
use refresh_rig::{
    DEADLINE, LATER, RC, Refreshing, refresh_key, rotation, spent_naming, text_of, tombstone_bytes,
};
use token_rig::{Tokens, bearer, digest_of, error_of, gone, redemption, secret_digest, tokens};

fn client_key(id: &str) -> Key {
    Key::Client(digest_of(id))
}

fn rotated(r: &mut Refreshing, token: &str, now: UnixTime) -> Result<Tokens> {
    tokens(&r.rotate(token, None, now)?)
}

fn userinfo_status(r: &mut Refreshing, token: &str, now: UnixTime) -> Result<(u16, String)> {
    let step = r.f.rig.provider.userinfo(&bearer(token)?, now);
    let response = r.f.finish(step, &common::Host::new()?, now)?;
    let challenge = response
        .headers()
        .get("www-authenticate")
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .unwrap_or_default();
    Ok((response.status().as_u16(), challenge))
}

fn family(r: &mut Refreshing, rotations: usize) -> Result<Vec<Tokens>> {
    let mut all = vec![r.issue()?];
    for _ in 0..rotations {
        let last = all
            .last()
            .and_then(|t| t.refresh_token.clone())
            .ok_or("none")?;
        all.push(rotated(r, &last, LATER)?);
    }
    Ok(all)
}

fn token(t: &Tokens) -> Result<String> {
    t.refresh_token
        .clone()
        .ok_or_else(|| "no refresh_token".into())
}

#[test]
fn a_replayed_token_ends_the_family_and_revokes_the_access_token_issued_with_the_live_one() -> Result
{
    let mut r = Refreshing::public()?;
    let tokens_ = family(&mut r, 1)?;
    let (old, new) = (token(&tokens_[0])?, token(&tokens_[1])?);
    assert_eq!(
        userinfo_status(&mut r, &tokens_[1].access_token, LATER)?.0,
        200,
        "the successor's access token is good before the replay"
    );
    let later = UnixTime::new(LATER.secs() + 5);
    let secret = r.secret.clone();
    let (response, asked) = r.asking(&rotation(RC, &secret, &old, None)?, None, later)?;
    assert_eq!(error_of(&response), gone());
    assert!(asked.is_empty(), "a replay asks the host nothing");
    let end = tombstone_bytes(RC, &secret_digest(&new), DEADLINE);
    assert_eq!(
        r.bytes(&refresh_key(&new), later),
        Some(end.clone()),
        "the live successor is the final tombstone"
    );
    assert_eq!(r.bytes(&refresh_key(&old), later), Some(end));
    assert_eq!(
        r.bytes(&Key::Access(secret_digest(&tokens_[1].access_token)), later),
        None,
        "its access row is deleted"
    );
    let (status, challenge) = userinfo_status(&mut r, &tokens_[1].access_token, later)?;
    assert_eq!(status, 401);
    assert_eq!(challenge, r#"Bearer error="invalid_token""#);
    assert_eq!(
        error_of(&r.rotate(&new, None, later)?),
        gone(),
        "the successor is dead"
    );
    Ok(())
}

#[test]
fn a_retry_of_a_rotation_whose_response_was_lost_is_a_replay() -> Result {
    let mut r = Refreshing::public()?;
    let first = r.issue()?;
    let old = token(&first)?;
    let second = rotated(&mut r, &old, LATER)?;
    assert_eq!(error_of(&r.rotate(&old, None, LATER)?), gone());
    assert_eq!(
        userinfo_status(&mut r, &second.access_token, LATER)?.0,
        401,
        "the access token the client never received is gone"
    );
    Ok(())
}

#[test]
fn a_walk_loads_one_row_per_hop_rewrites_the_presented_tombstone_and_leaves_the_middle() -> Result {
    let mut r = Refreshing::public()?;
    let chain = family(&mut r, 3)?;
    let t: Vec<String> = chain.iter().map(token).collect::<Result<_>>()?;
    let d: Vec<Digest> = t.iter().map(|x| secret_digest(x)).collect();
    let secret = r.secret.clone();
    let trace = r.trace(&rotation(RC, &secret, &t[0], None)?, LATER)?;
    assert_eq!(error_of(&trace.response), gone());
    assert_eq!(
        trace.loads,
        vec![
            vec![client_key(RC), Key::Refresh(d[0])],
            vec![Key::Refresh(d[1])],
            vec![Key::Refresh(d[2])],
            vec![Key::Refresh(d[3])],
            vec![
                client_key(RC),
                Key::Refresh(d[0]),
                Key::Refresh(d[3]),
                Key::Access(secret_digest(&chain[3].access_token)),
            ],
        ]
    );
    assert_eq!(trace.commits, 1);
    let end = tombstone_bytes(RC, &d[3], DEADLINE);
    assert_eq!(r.bytes(&Key::Refresh(d[0]), LATER), Some(end.clone()));
    assert_eq!(r.bytes(&Key::Refresh(d[3]), LATER), Some(end.clone()));
    assert_eq!(
        r.bytes(&Key::Refresh(d[1]), LATER),
        Some(tombstone_bytes(RC, &d[2], DEADLINE)),
        "a middle tombstone is left as it was"
    );
    let again = r.trace(&rotation(RC, &secret, &t[0], None)?, LATER)?;
    assert_eq!(error_of(&again.response), gone());
    assert_eq!(
        again.loads,
        vec![
            vec![client_key(RC), Key::Refresh(d[0])],
            vec![Key::Refresh(d[3])],
        ],
        "a second replay loads one row after the presented one"
    );
    assert_eq!(again.commits, 0, "and writes nothing");
    let middle = r.trace(&rotation(RC, &secret, &t[1], None)?, LATER)?;
    assert_eq!(error_of(&middle.response), gone());
    assert_eq!(
        middle.commits, 1,
        "a replay of a middle tombstone that finds the end rewrites only it"
    );
    assert_eq!(r.bytes(&Key::Refresh(d[1]), LATER), Some(end.clone()));
    assert_eq!(
        r.bytes(&Key::Refresh(d[2]), LATER),
        Some(tombstone_bytes(RC, &d[3], DEADLINE))
    );
    let last = r.trace(&rotation(RC, &secret, &t[3], None)?, LATER)?;
    assert_eq!(error_of(&last.response), gone());
    assert_eq!(
        last.loads.len(),
        1,
        "the final tombstone is not walked from"
    );
    assert_eq!(last.commits, 0);
    Ok(())
}

#[test]
fn a_replay_by_another_client_or_past_the_deadline_writes_nothing() -> Result {
    let mut r = Refreshing::public()?;
    let chain = family(&mut r, 1)?;
    let old = token(&chain[0])?;
    let other = r.f.refreshing_client("other")?;
    let before: Vec<_> = r.f.rows(LATER).into_iter().collect();
    let request = rotation("other", &other, &old, None)?;
    assert_eq!(error_of(&r.f.exchange(&request, LATER)?), gone());
    let secret = r.secret.clone();
    let request = rotation(RC, &secret, &old, None)?;
    assert_eq!(
        error_of(&r.f.exchange(&request, UnixTime::new(DEADLINE))?),
        gone()
    );
    assert_eq!(r.f.rows(LATER).into_iter().collect::<Vec<_>>(), before);
    Ok(())
}

#[test]
fn a_replay_after_the_access_row_lapsed_guards_it_absent_and_still_ends_the_family() -> Result {
    let mut r = Refreshing::public()?;
    let chain = family(&mut r, 1)?;
    let (old, new) = (token(&chain[0])?, token(&chain[1])?);
    let lapsed = UnixTime::new(LATER.secs() + 3_601);
    assert_eq!(error_of(&r.rotate(&old, None, lapsed)?), gone());
    assert_eq!(
        r.bytes(&refresh_key(&new), lapsed),
        Some(tombstone_bytes(RC, &secret_digest(&new), DEADLINE))
    );
    Ok(())
}

fn put_chain(r: &mut Refreshing, start: &str, len: u32, last: bool) -> Result {
    let mut at = secret_digest(start);
    for i in 0..len {
        let next = if i + 1 == len && last {
            at
        } else {
            let mut raw = [0xee; 32];
            raw[..4].copy_from_slice(&(i + 1).to_be_bytes());
            Digest::from_bytes(raw)
        };
        r.put(
            Key::Refresh(at),
            Record::decode(&tombstone_bytes(RC, &next, DEADLINE))?,
        )?;
        at = next;
    }
    Ok(())
}

#[test]
fn the_walk_is_bounded_by_max_rotations() -> Result {
    let secret_of = |r: &Refreshing| r.secret.clone();
    let mut r = Refreshing::public()?;
    let start = text_of(0x31);
    put_chain(&mut r, &start, MAX_ROTATIONS + 1, true)?;
    let secret = secret_of(&r);
    let trace = r.trace(&rotation(RC, &secret, &start, None)?, LATER)?;
    assert_eq!(error_of(&trace.response), gone());
    assert_eq!(trace.loads.len(), 2 + usize::try_from(MAX_ROTATIONS)?);
    assert_eq!(trace.commits, 1);
    let last = trace.loads.last().ok_or("no load")?;
    assert_eq!(
        last.len(),
        3,
        "the client, the presented row and the end row"
    );
    let mut want: Vec<_> = last.iter().map(|key| (*key, "unchanged")).collect();
    want.sort();
    assert_eq!(
        trace.guards,
        vec![want],
        "the effect of a walk of MAX_ROTATIONS hops names those three keys and no passed tombstone"
    );
    let mut r = Refreshing::public()?;
    put_chain(&mut r, &start, MAX_ROTATIONS + 2, true)?;
    let secret = secret_of(&r);
    let before: Vec<_> = r.f.rows(LATER).into_iter().collect();
    let trace = r.trace(&rotation(RC, &secret, &start, None)?, LATER)?;
    assert_eq!(
        error_of(&trace.response),
        (500, r#"{"error":"server_error"}"#.to_owned())
    );
    assert_eq!(trace.loads.len(), 1 + usize::try_from(MAX_ROTATIONS)?);
    assert_eq!(trace.commits, 0);
    assert_eq!(r.f.rows(LATER).into_iter().collect::<Vec<_>>(), before);
    Ok(())
}

fn consent_bytes() -> Vec<u8> {
    let mut out = vec![1, 7];
    out.extend_from_slice(digest_of(RC).as_bytes());
    out.extend([1, 0, 6]);
    out.extend_from_slice(b"openid");
    out.push(0);
    out.extend_from_slice(&DEADLINE.to_be_bytes());
    out
}

#[test]
fn a_hop_that_names_another_client_or_is_of_another_kind_is_server_error_and_a_missing_one_is_gone()
-> Result {
    let secret_of = |r: &Refreshing| r.secret.clone();
    let start = text_of(0x32);
    let next = Digest::from_bytes([0x33; 32]);
    for (name, row, want) in [
        (
            "another client",
            Some(tombstone_bytes("other", &next, DEADLINE)),
            (500, r#"{"error":"server_error"}"#.to_owned()),
        ),
        (
            "another kind",
            Some(consent_bytes()),
            (500, r#"{"error":"server_error"}"#.to_owned()),
        ),
        ("absent", None, gone()),
    ] {
        let mut r = Refreshing::public()?;
        let first = Digest::from_bytes([0x34; 32]);
        r.put(
            refresh_key(&start),
            Record::decode(&tombstone_bytes(RC, &first, DEADLINE))?,
        )?;
        if let Some(bytes) = row {
            r.put(Key::Refresh(first), Record::decode(&bytes)?)?;
        }
        let secret = secret_of(&r);
        let before: Vec<_> = r.f.rows(LATER).into_iter().collect();
        let trace = r.trace(&rotation(RC, &secret, &start, None)?, LATER)?;
        assert_eq!(error_of(&trace.response), want, "{name}");
        assert_eq!(trace.commits, 0, "{name}");
        assert_eq!(
            r.f.rows(LATER).into_iter().collect::<Vec<_>>(),
            before,
            "{name}"
        );
    }
    Ok(())
}

fn redeem_code(r: &mut Refreshing, code: &str) -> Result<http::Response<Vec<u8>>> {
    let secret = r.secret.clone();
    r.f.redeem_as(RC, &secret, code, NOW)
}

#[test]
fn a_replayed_code_after_a_refresh_was_issued_ends_the_family() -> Result {
    let mut r = Refreshing::public()?;
    let code = r.code_for("openid email offline_access")?;
    let first = tokens(&redeem_code(&mut r, &code)?)?;
    let (a0, t0) = (secret_digest(&first.access_token), token(&first)?);
    let second = rotated(&mut r, &t0, LATER)?;
    let (a1, t1) = (secret_digest(&second.access_token), token(&second)?);
    assert_eq!(error_of(&redeem_code(&mut r, &code)?), gone());
    let end = tombstone_bytes(RC, &secret_digest(&t1), DEADLINE);
    assert_eq!(
        r.bytes(&refresh_key(&t1), LATER),
        Some(end),
        "the live token is the final tombstone"
    );
    assert_eq!(
        r.bytes(&Key::Code(secret_digest(&code)), LATER),
        Some(spent_naming(RC, &a0, &secret_digest(&t1), DEADLINE)),
        "the spent code names the final tombstone"
    );
    assert_eq!(
        r.bytes(&Key::Access(a1), LATER),
        None,
        "the live token's access row is gone"
    );
    assert_eq!(
        r.bytes(&Key::Access(a0), LATER),
        None,
        "the exchange's access row is gone"
    );
    assert_eq!(error_of(&r.rotate(&t1, None, LATER)?), gone());
    assert_eq!(error_of(&r.rotate(&t0, None, LATER)?), gone());
    let again = r.trace(&redemption(RC, &r.secret.clone(), &code)?, LATER)?;
    assert_eq!(error_of(&again.response), gone());
    assert_eq!(
        again.commits, 0,
        "a second replay of the code writes nothing"
    );
    assert_eq!(
        again.loads.len(),
        3,
        "the client and code, the token it names, then the rows to guard"
    );
    Ok(())
}

#[test]
fn a_replay_leaves_no_access_token_of_the_family_good() -> Result {
    for by_code in [false, true] {
        let mut r = Refreshing::public()?;
        let code = r.code_for("openid offline_access")?;
        let mut all = vec![tokens(&redeem_code(&mut r, &code)?)?];
        for i in 0..2 {
            let next = rotated(&mut r, &token(&all[i])?, LATER)?;
            all.push(next);
        }
        assert_eq!(userinfo_status(&mut r, &all[2].access_token, LATER)?.0, 200);
        let replay = if by_code {
            redeem_code(&mut r, &code)?
        } else {
            r.rotate(&token(&all[0])?, None, LATER)?
        };
        assert_eq!(error_of(&replay), gone());
        for (i, t) in all.iter().enumerate() {
            let (status, _) = userinfo_status(&mut r, &t.access_token, LATER)?;
            assert_eq!(status, 401, "access token {i}, by_code {by_code}");
        }
    }
    Ok(())
}

#[test]
fn a_replayed_code_with_its_first_token_live_turns_that_token_into_the_final_tombstone() -> Result {
    let mut r = Refreshing::public()?;
    let code = r.code_for("openid offline_access")?;
    let first = tokens(&redeem_code(&mut r, &code)?)?;
    let t0 = token(&first)?;
    assert_eq!(error_of(&redeem_code(&mut r, &code)?), gone());
    assert_eq!(
        r.bytes(&refresh_key(&t0), NOW),
        Some(tombstone_bytes(RC, &secret_digest(&t0), DEADLINE))
    );
    assert_eq!(
        r.bytes(&Key::Access(secret_digest(&first.access_token)), NOW),
        None
    );
    assert_eq!(error_of(&r.rotate(&t0, None, NOW)?), gone());
    Ok(())
}
