use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    CounterPolicy, CredentialId, CrossOrigin, DisplayName, Origin, Signal, UserEntity, UserHandle,
    UserName,
};
use serde::Deserialize;

use crate::hex::{hex, hex_list};
use crate::rig::{party, relying_party};

#[derive(Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Written {
    rp_id: Option<String>,
    credential_id: Option<String>,
    user_id: Option<String>,
    all_accepted_credential_ids: Option<Vec<String>>,
    name: Option<String>,
    display_name: Option<String>,
    origins: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Expect {
    json: Option<Written>,
}

#[derive(Deserialize)]
struct Told {
    kind: String,
    rp_id: String,
    #[serde(default, deserialize_with = "hex")]
    credential_id: Vec<u8>,
    #[serde(default, deserialize_with = "hex")]
    user_id: Vec<u8>,
    #[serde(default, deserialize_with = "hex_list")]
    credential_ids: Vec<Vec<u8>>,
    #[serde(default)]
    name: String,
    #[serde(default)]
    display_name: String,
    expect: Expect,
}

#[derive(Deserialize)]
struct Related {
    rp_id: String,
    origins: Vec<String>,
    expect: Expect,
}

#[derive(Deserialize)]
#[serde(tag = "op")]
enum Case {
    #[serde(rename = "signal_json")]
    Signal(Told),
    #[serde(rename = "related_origins_json")]
    Related(Related),
    #[serde(other)]
    Other,
}

fn signal(c: &Told) -> Result<String, &'static str> {
    let id = |bytes: &[u8]| CredentialId::from_bytes(bytes).map_err(|_| "id");
    let user = || UserHandle::from_stored(&c.user_id).map_err(|_| "user");
    let signal = match c.kind.as_str() {
        "unknown_credential" => Signal::UnknownCredential(id(&c.credential_id)?),
        "all_accepted_credentials" => {
            let accepted = c.credential_ids.iter().map(|bytes| id(bytes));
            Signal::AllAcceptedCredentials(user()?, accepted.collect::<Result<_, _>>()?)
        }
        "current_user_details" => Signal::CurrentUserDetails(UserEntity::new(
            user()?,
            UserName::parse(&c.name).map_err(|_| "name")?,
            DisplayName::parse(&c.display_name).map_err(|_| "display name")?,
        )),
        _ => return Err("kind"),
    };
    let rp = relying_party(&c.rp_id, "https://example.org", CrossOrigin::Deny)?;
    serde_json::to_string(&rp.signal(signal)).map_err(|_| "write")
}

fn related(c: &Related) -> Result<String, &'static str> {
    let (first, rest) = c.origins.split_first().ok_or("origins")?;
    let builder =
        party(&c.rp_id, "Example", first, CounterPolicy::Reject).map_err(|_| "builder")?;
    let rp = rest
        .iter()
        .try_fold(builder, |b, o| Origin::parse(o).map(|o| b.origin(o)))
        .and_then(|b| b.build())
        .map_err(|_| "rp")?;
    serde_json::to_string(&rp.related_origins()).map_err(|_| "write")
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/options-json.json"),
        10,
        |case| {
            let (written, expect) = match case {
                Case::Signal(c) => (signal(c), &c.expect),
                Case::Related(c) => (related(c), &c.expect),
                Case::Other => return Outcome::NotApplicable,
            };
            let read = written.map(|text| serde_json::from_str(&text).map_err(|e| e.to_string()));
            assert_eq!(read.as_ref().map(Result::as_ref), Ok(Ok(&expect.json)));
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 10));
}
