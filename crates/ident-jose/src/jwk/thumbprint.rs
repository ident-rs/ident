use alloc::borrow::ToOwned as _;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use ident_base::{Digest, b64url_encode};
use ident_expose::Expose as _;
use p256::elliptic_curve::sec1::ToSec1Point as _;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest as _, Sha256};

use crate::key::{Fam, Public, public_info, public_of};
use crate::{Jwk, Kid, SecretJwk, SigningAlg};

pub(crate) fn members(key: &Public) -> Vec<(&'static str, String)> {
    macro_rules! ec {
        ($crv:literal, $key:expr) => {{
            let point = $key.to_sec1_point(false);
            let coordinate =
                |c: Option<&_>| b64url_encode(c.map(AsRef::<[u8]>::as_ref).unwrap_or_default());
            vec![
                ("kty", "EC".to_owned()),
                ("crv", $crv.to_owned()),
                ("x", coordinate(point.x())),
                ("y", coordinate(point.y())),
            ]
        }};
    }
    match key {
        Public::Oct(k) => vec![("kty", "oct".to_owned()), ("k", b64url_encode(k.expose()))],
        Public::P256(k) => ec!("P-256", k),
        Public::P384(k) => ec!("P-384", k),
        #[cfg(feature = "es512")]
        Public::P521(k) => ec!("P-521", k),
        Public::Ed25519(k) => vec![
            ("kty", "OKP".to_owned()),
            ("crv", "Ed25519".to_owned()),
            ("x", b64url_encode(k.as_bytes())),
        ],
        Public::Rsa(k) => vec![
            ("kty", "RSA".to_owned()),
            (
                "n",
                b64url_encode(&k.n().as_ref().to_be_bytes_trimmed_vartime()),
            ),
            ("e", b64url_encode(&k.e().to_be_bytes_trimmed_vartime())),
        ],
        #[cfg(feature = "ml-dsa")]
        Public::MlDsa65(k) => vec![
            ("kty", "AKP".to_owned()),
            ("pub", b64url_encode(&k.encode())),
        ],
    }
}

// RFC 7638 3, RFC 9964 6
fn canonical(key: &Public) -> String {
    let mut sorted: BTreeMap<&str, String> = members(key).into_iter().collect();
    if public_info(key).0 == Fam::Akp {
        sorted.insert("alg", SigningAlg::MlDsa65.name().to_owned());
    }
    serde_json::to_string(&sorted).unwrap_or_default()
}

fn thumbprint(key: &Public) -> Digest {
    Digest::from_bytes(Sha256::digest(canonical(key)).into())
}

impl Jwk {
    pub fn thumbprint(&self) -> Digest {
        thumbprint(&self.material)
    }
}

impl SecretJwk {
    pub fn thumbprint(&self) -> Digest {
        thumbprint(&public_of(&self.material))
    }
}

impl Kid {
    pub fn from_thumbprint(thumbprint: &Digest) -> Self {
        Self(thumbprint.to_b64url())
    }
}

#[cfg(all(test, feature = "ml-dsa"))]
mod tests {
    use alloc::borrow::ToOwned as _;
    use alloc::string::String;

    use ident_base::{SecretBytes, b64url_decode};
    use ident_testkit::vector;
    use ident_testkit::vectors::{Outcome, sections};
    use serde::Deserialize;

    use super::{members, thumbprint};
    use crate::Kid;
    use crate::key::public_of;
    use crate::sig::mldsa::{private, public};
    use ident_testkit::unhex;

    #[derive(Deserialize)]
    struct Example {
        #[serde(rename = "priv")]
        seed: String,
        jwk: Members,
    }

    #[derive(Clone, Deserialize)]
    struct Members {
        kid: String,
        alg: String,
        #[serde(rename = "pub")]
        octets: String,
    }

    #[test]
    fn an_akp_thumbprint_covers_alg_kty_and_pub() {
        let mut found = 0;
        let tally = sections(vector!("rfc9964/appendix-a.json"), 1, |appendix| {
            let blocks = appendix.section.blocks.iter();
            for example in blocks.filter_map(|b| serde_json::from_str::<Example>(&b.joined).ok()) {
                if example.jwk.alg != "ML-DSA-65" {
                    continue;
                }
                found += 1;
                let text = example.jwk.octets;
                let read = b64url_decode(&text).ok().and_then(|o| public(&o).ok());
                let made = private(&SecretBytes::new(unhex(&example.seed))).ok();
                for key in [read, made.as_ref().map(public_of)] {
                    let kid = key.as_ref().map(|k| Kid::from_thumbprint(&thumbprint(k)));
                    assert_eq!(kid, Kid::new(&example.jwk.kid).ok());
                    assert_eq!(
                        key.as_ref().map(members),
                        Some(alloc::vec![
                            ("kty", "AKP".to_owned()),
                            ("pub", text.clone())
                        ])
                    );
                }
            }
            Outcome::Checked
        });
        assert_eq!((tally.total(), found), (1, 1));
    }
}
