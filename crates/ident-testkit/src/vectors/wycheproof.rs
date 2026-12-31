use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;

use super::{Json, Outcome, Tally, Vector, floored};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Expected {
    Valid,
    Invalid,
    Acceptable,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    pub alg: Option<String>,
    pub crv: Option<String>,
    pub x: Option<String>,
    pub y: Option<String>,
    pub n: Option<String>,
    pub e: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
pub struct KeyMaterial {
    pub curve: Option<String>,
    pub uncompressed: Option<String>,
    pub pk: Option<String>,
    /// A key written as one string (ML-DSA).
    #[serde(skip)]
    pub encoded: Option<String>,
}

fn public_key<'de, D: Deserializer<'de>>(d: D) -> Result<Option<KeyMaterial>, D::Error> {
    let Some(written) = Option::<Box<RawValue>>::deserialize(d)? else {
        return Ok(None);
    };
    let key = if written.get().starts_with('"') {
        serde_json::from_str(written.get()).map(|hex| KeyMaterial {
            encoded: Some(hex),
            ..KeyMaterial::default()
        })
    } else {
        serde_json::from_str(written.get())
    };
    key.map(Some).map_err(D::Error::custom)
}

#[derive(Clone, Debug, Deserialize)]
pub struct Group {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "publicKey", default, deserialize_with = "public_key")]
    pub public_key: Option<KeyMaterial>,
    #[serde(rename = "publicKeyJwk")]
    pub public_key_jwk: Option<Jwk>,
    #[serde(rename = "keyJwk")]
    pub key_jwk: Option<Jwk>,
    pub public: Option<Json>,
    pub private: Option<Json>,
    /// In bits.
    #[serde(rename = "keySize")]
    pub key_size: Option<u32>,
    /// In bits.
    #[serde(rename = "tagSize")]
    pub tag_size: Option<u32>,
    tests: Vec<Test>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Test {
    #[serde(rename = "tcId")]
    pub tc_id: u32,
    pub comment: String,
    pub flags: Vec<String>,
    pub result: Expected,
    pub msg: Option<String>,
    pub sig: Option<String>,
    pub key: Option<String>,
    pub tag: Option<String>,
    pub ctx: Option<String>,
    pub jws: Option<String>,
}

#[derive(Deserialize)]
struct File {
    #[serde(rename = "testGroups")]
    test_groups: Vec<Group>,
}

pub fn wycheproof(
    vector: Vector,
    floor: usize,
    mut check: impl FnMut(&Group, &Test) -> Outcome,
) -> Tally {
    let file: File = serde_json::from_str(vector.json).expect("vector file decodes");
    let (mut visited, mut checked) = (0_usize, 0_usize);
    for group in &file.test_groups {
        for test in &group.tests {
            visited += 1;
            if check(group, test) == Outcome::Checked {
                checked += 1;
            }
        }
    }
    floored(vector.path, visited, checked, floor)
}
