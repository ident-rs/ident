use ident_accounts::{FRESH_SECS, Refusal, Relying};
use ident_webauthn_rp::CredentialId;

use crate::world;

use world::office::{ADA, NOBODY, Office, Op, acct, gated, told};
use world::{Check, OPENED, at};

const OWN: [(&str, Op); 6] = [
    ("witness", |w, t, _, now, cut| {
        let step = w.core.witness(t, &Relying::parse("rp-1")?, at(now));
        told(w, step, cut)
    }),
    ("enrol_open", |w, t, _, now, cut| {
        let step = w.core.enrol_open(t, &w.browser, at(now));
        told(w, step, cut)
    }),
    ("device_link", |w, t, _, now, cut| {
        let step = w.core.device_link(t, at(now));
        told(w, step, cut)
    }),
    ("passkey_remove", |w, t, _, now, cut| {
        let passkey = CredentialId::from_bytes(&[0xaa])?;
        let step = w.core.passkey_remove(t, &passkey, at(now));
        told(w, step, cut)
    }),
    ("pair_remove", |w, t, _, now, cut| {
        let step = w.core.pair_remove(t, at(now));
        told(w, step, cut)
    }),
    ("codes_renew", |w, t, _, now, cut| {
        let step = w.core.codes_renew(t, at(now));
        told(w, step, cut)
    }),
];

#[test]
fn each_sensitive_operation_refuses_a_stale_session() -> Check {
    let last = OPENED + FRESH_SECS;
    for (name, op) in gated().chain(OWN) {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let before = w.rows();
        for target in [ADA, NOBODY] {
            let verdict = op(w, boss, &acct(target)?, last + 1, None)?;
            let asked = match name {
                "set_role" => Refusal::NoPasskey,
                _ => Refusal::StepUp,
            };
            assert_eq!(verdict, Some(asked), "{name}");
            assert_eq!(w.trips.len(), 1, "{name}");
        }
        assert_eq!(w.rows(), before, "{name}");
        let missing = ["passkey_remove", "pair_remove", "audit"].contains(&name);
        let verdict = op(w, boss, &acct(ADA)?, last, None)?;
        let joined = (name == "mail_link").then_some(Refusal::Forbidden);
        let refused = missing.then_some(Refusal::Missing).or(joined);
        assert_eq!(verdict, refused, "{name}");
    }
    Ok(())
}
