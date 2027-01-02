use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{AppId, Origin, RpId};
use serde::Deserialize;

use crate::refusal::Expect;

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    input: String,
    unbuilt: Option<String>,
    expect: Expect,
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/origins.json"),
        90,
        |c| {
            let parsed = match c.op.as_str() {
                "origin_parse" => Origin::parse(&c.input).map(|o| o.as_str().to_owned()),
                "rp_id_parse" => RpId::parse(&c.input).map(|r| r.as_str().to_owned()),
                "app_id_parse" => AppId::parse(&c.input).map(|a| a.as_str().to_owned()),
                _ => return Outcome::NotApplicable,
            };
            assert!(c.unbuilt.is_none(), "{}: marked unbuilt, yet read", c.id);
            c.expect.check(&c.id, None, &parsed);
            if let Ok(text) = parsed {
                assert_eq!(text, c.input, "{}: kept as written", c.id);
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (90, 90));
}
