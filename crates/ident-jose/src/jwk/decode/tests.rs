use alloc::borrow::ToOwned as _;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use ident_testkit::vector;
use ident_testkit::vectors::{Appendix, Example, Json, Outcome, figures, run, sections};
use serde::Deserialize;

use super::{ENC, Key, SIGN, SIGNING, VERIFY, parse};
use crate::alg::registry_names;
use crate::key::{private_info, public_info};
use crate::{ErrorKind, Jwk, Kid, Kty, MAX_NAME_LEN, SecretJwk};

type Members = BTreeMap<String, String>;

fn text(key: &Members) -> String {
    let members: Vec<String> = key
        .iter()
        .map(|(name, value)| match value.starts_with('[') {
            true => format!("\"{name}\":{value}"),
            false => format!("\"{name}\":\"{value}\""),
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

fn kind(key: &Members) -> Option<ErrorKind> {
    parse(text(key).as_bytes()).err().map(|e| e.kind())
}

fn figure(example: &str) -> Members {
    let mut found: Option<Example> = None;
    let tally = figures(vector!("rfc7520/jwk.json"), 1, |e, _| {
        if e.example == example {
            found = Some(e.clone());
        }
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    let json = found
        .as_ref()
        .and_then(|e| e.figures.last())
        .and_then(|f| f.json.as_ref());
    json.map(Json::parse).unwrap_or_default()
}

fn with(key: &Members, name: &str, value: &str) -> Members {
    let mut key = key.clone();
    key.insert(name.to_owned(), value.to_owned());
    key
}

fn without(key: &Members, name: &str) -> Members {
    let mut key = key.clone();
    key.remove(name);
    key
}

fn oct() -> Members {
    without(&without(&figure("3.5"), "use"), "alg")
}

fn okp_private() -> Members {
    let mut file: Vec<Appendix> = Vec::new();
    let tally = sections(vector!("rfc8037/appendix-a.json"), 1, |a| {
        file.push(a.clone());
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    let json = file
        .first()
        .and_then(|a| a.section.blocks.first())
        .and_then(|b| b.json.as_ref());
    json.map(Json::parse).unwrap_or_default()
}

fn ec_private() -> Members {
    #[derive(Deserialize)]
    struct Case {
        private_jwk: Option<Json>,
    }
    let mut found = Members::new();
    let tally = run::<Case>(vector!("rfc7518/appendix-c.json"), 1, |c| {
        if found.is_empty() {
            found = c.private_jwk.as_ref().map(Json::parse).unwrap_or_default();
        }
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    found
}

#[test]
fn a_member_missing_malformed_or_out_of_range_is_refused() {
    for example in ["3.3", "3.4", "3.5", "3.6"] {
        assert!(kind(&figure(example)).is_none(), "{example}");
    }
    let (rsa, rsa_private) = (figure("3.3"), figure("3.4"));
    let (bad, large, weak) = (
        Some(ErrorKind::Malformed),
        Some(ErrorKind::TooLarge),
        Some(ErrorKind::WeakKey),
    );
    assert_eq!(kind(&without(&rsa, "e")), bad);
    for e in ["AAEAAQ", "AA", ""] {
        assert_eq!(kind(&with(&rsa, "e", e)), bad, "{e}");
    }
    assert_eq!(kind(&with(&rsa, "e", "AgAAAAA")), large);
    assert_eq!(kind(&with(&rsa, "e", "AQAAAAAAAAAA")), large);
    assert_eq!(kind(&with(&rsa, "e", "Af____8")), None);
    assert_eq!(kind(&with(&rsa, "n", "AQAB")), weak);
    let modulus = |bytes: usize| ident_base::b64url_encode(&vec![0xff; bytes]);
    assert_eq!(kind(&with(&rsa, "n", &modulus(256))), None);
    assert_eq!(kind(&with(&rsa, "n", &modulus(1024))), None);
    assert_eq!(kind(&with(&rsa, "n", &modulus(1025))), large);
    assert_eq!(kind(&with(&rsa, "n", "AA")), bad);
    let leading = format!("A{}", rsa.get("n").map(String::as_str).unwrap_or_default());
    assert_eq!(kind(&with(&rsa, "n", &leading)), bad);
    for member in ["d", "p", "q"] {
        assert_eq!(kind(&without(&rsa_private, member)), bad, "{member}");
    }
    assert!(kind(&without(&without(&rsa_private, "dp"), "qi")).is_none());
    assert_eq!(kind(&with(&rsa_private, "d", "AQAB")), bad);
    assert_eq!(
        kind(&with(&rsa, "oth", "[]")),
        Some(ErrorKind::UnsupportedAlg)
    );
    assert_eq!(kind(&with(&rsa, "p", "AQAB")), bad);
    assert_eq!(kind(&without(&oct(), "k")), bad);
    assert_eq!(kind(&with(&oct(), "k", "")), bad);
    for kty in ["EC", "OKP", "RSA"] {
        assert_eq!(kind(&with(&oct(), "kty", kty)), bad, "{kty}");
    }
    assert_eq!(
        kind(&with(&oct(), "kty", "other")),
        Some(ErrorKind::UnsupportedAlg)
    );
}

#[test]
fn rsa_private_components_past_the_bound_are_too_large() {
    let rsa_private = figure("3.4");
    let oversized = ident_base::b64url_encode(&vec![0xff; 1025]);
    let past_modulus = ident_base::b64url_encode(&vec![0xff; 257]);
    for member in ["d", "p", "q"] {
        assert_eq!(
            kind(&with(&rsa_private, member, &oversized)),
            Some(ErrorKind::TooLarge),
            "{member}"
        );
        assert_eq!(
            kind(&with(&rsa_private, member, &past_modulus)),
            Some(ErrorKind::Malformed),
            "{member}"
        );
    }
}

#[test]
fn a_public_decode_refuses_private_members_before_reading_key_material() {
    let rsa_private = figure("3.4");
    let oversized = ident_base::b64url_encode(&vec![0xff; 1025]);
    let cases = [
        with(&rsa_private, "n", "AQAB"),
        with(&rsa_private, "d", &oversized),
        with(&ec_private(), "crv", "secp256k1"),
        with(&oct(), "alg", "none"),
    ];
    for key in cases {
        assert_eq!(
            Jwk::decode(text(&key).as_bytes()).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed),
            "{key:?}"
        );
    }
}

#[test]
fn private_keys_match_their_public() {
    let bad = Some(ErrorKind::Malformed);
    for key in [ec_private(), okp_private()] {
        assert!(kind(&key).is_none());
        assert!(kind(&without(&key, "d")).is_none());
        assert_eq!(kind(&with(&key, "d", "AQAB")), bad);
        let d = key.get("d").map(String::as_str).unwrap_or_default();
        let other = format!(
            "{}{}",
            if d.starts_with('A') { "B" } else { "A" },
            d.get(1..).unwrap_or_default()
        );
        assert_eq!(kind(&with(&key, "d", &other)), bad);
        assert_eq!(kind(&without(&key, "x")), bad);
        assert_eq!(kind(&without(&key, "crv")), bad);
    }
    let (ec, okp) = (ec_private(), okp_private());
    assert_eq!(kind(&with(&ec, "d", &"A".repeat(43))), bad);
    assert_eq!(kind(&without(&ec, "y")), bad);
    assert_eq!(
        kind(&with(&ec, "crv", "secp256k1")),
        Some(ErrorKind::UnsupportedAlg)
    );
    assert_eq!(
        kind(&with(&okp, "crv", "X25519")),
        Some(ErrorKind::UnsupportedAlg)
    );
    assert_eq!(kind(&with(&okp, "x", "AQAB")), bad);
    let secret = SecretJwk::decode(text(&ec).as_bytes()).ok();
    let public = Jwk::decode(text(&without(&ec, "d")).as_bytes()).ok();
    assert_eq!(secret.as_ref().map(SecretJwk::kty), Some(Kty::Ec));
    assert_eq!(public.as_ref().map(Jwk::kty), Some(Kty::Ec));
    assert!(secret.and_then(|s| s.public()).is_some());
}

#[test]
fn the_public_half_keeps_use_and_drops_key_ops() {
    let public = |key: &Members| {
        let secret = SecretJwk::decode(text(key).as_bytes()).ok();
        secret
            .and_then(|s| s.public())
            .map(|p| (p.meta.usage.0, p.meta.ops.len(), p.meta.use_name))
    };
    let ec = ec_private();
    assert_eq!(public(&ec), Some((u8::MAX, 0, None)));
    assert_eq!(
        public(&with(&ec, "use", "sig")),
        Some((SIGN + VERIFY, 0, Some("sig")))
    );
    assert_eq!(
        public(&with(&ec, "use", "enc")),
        Some((ENC, 0, Some("enc")))
    );
    assert_eq!(
        public(&with(&ec, "key_ops", "[\"sign\"]")),
        Some((u8::MAX, 0, None))
    );
}

#[test]
fn the_public_half_of_an_encryption_only_key_ops_key_verifies_nothing() {
    use crate::{AnyVerifyKey, Es256, SigningAlg};
    let ec = ec_private();
    for op in [
        "encrypt",
        "decrypt",
        "wrapKey",
        "unwrapKey",
        "deriveKey",
        "deriveBits",
    ] {
        let ops = format!("[\"{op}\"]");
        let public = SecretJwk::decode(text(&with(&ec, "key_ops", &ops)).as_bytes())
            .ok()
            .and_then(|s| s.public());
        assert_eq!(
            public
                .as_ref()
                .map(|p| (p.meta.usage.0, p.meta.ops.len(), p.meta.use_name)),
            Some((ENC, 0, Some("enc"))),
            "{op}"
        );
        let verified = public
            .as_ref()
            .map(|p| p.verify_key::<Es256>().err().map(|e| e.kind()));
        assert_eq!(verified, Some(Some(ErrorKind::KeyUse)), "{op}");
        let any = public.as_ref().map(|p| {
            AnyVerifyKey::from_jwk_for(p, SigningAlg::Es256)
                .err()
                .map(|e| e.kind())
        });
        assert_eq!(any, Some(Some(ErrorKind::KeyUse)), "{op}");
        let round_trip = public
            .as_ref()
            .and_then(|p| serde_json::to_string(p).ok())
            .and_then(|json| Jwk::decode(json.as_bytes()).ok())
            .map(|p| p.verify_key::<Es256>().err().map(|e| e.kind()));
        assert_eq!(round_trip, Some(Some(ErrorKind::KeyUse)), "{op}");
    }
}

#[cfg(feature = "es512")]
#[test]
fn p521_keys_decode() {
    for example in ["3.1", "3.2"] {
        assert!(kind(&figure(example)).is_none(), "{example}");
    }
    assert_eq!(
        kind(&with(&figure("3.2"), "d", "AQAB")),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn use_and_key_ops_must_agree() {
    let usage = |key: &Members| parse(text(key).as_bytes()).map(|(m, _)| m.usage.0).ok();
    assert_eq!(usage(&oct()), Some(u8::MAX));
    assert_eq!(usage(&with(&oct(), "use", "sig")), Some(SIGN | VERIFY));
    assert_eq!(usage(&with(&oct(), "use", "enc")), Some(ENC));
    for (op, bits) in [
        ("sign", SIGN),
        ("verify", VERIFY),
        ("encrypt", ENC),
        ("wrapKey", ENC),
        ("decrypt", ENC),
        ("unwrapKey", ENC),
        ("deriveKey", ENC),
        ("deriveBits", ENC),
    ] {
        let ops = format!("[\"{op}\"]");
        assert_eq!(usage(&with(&oct(), "key_ops", &ops)), Some(bits), "{op}");
    }
    assert_eq!(
        usage(&with(&oct(), "key_ops", "[\"sign\",\"verify\"]")),
        Some(SIGN | VERIFY)
    );
    assert_eq!(usage(&with(&oct(), "key_ops", "[]")), Some(u8::MAX));
    assert_eq!(
        kind(&with(&oct(), "key_ops", "[\"sign\",\"sign\"]")),
        Some(ErrorKind::KeyUse)
    );
    assert_eq!(
        usage(&with(&oct(), "key_ops", "[\"encrypt\",\"wrapKey\"]")),
        Some(ENC)
    );
    let both = with(&with(&oct(), "use", "sig"), "key_ops", "[\"verify\"]");
    assert_eq!(usage(&both), Some(VERIFY));
    let clash = with(&with(&oct(), "use", "enc"), "key_ops", "[\"verify\"]");
    assert_eq!(kind(&clash), Some(ErrorKind::KeyUse));
    assert_eq!(kind(&with(&oct(), "use", "other")), Some(ErrorKind::KeyUse));
    assert_eq!(
        kind(&with(&oct(), "key_ops", "[\"other\"]")),
        Some(ErrorKind::KeyUse)
    );
    assert_eq!(
        kind(&with(&oct(), "alg", "none")),
        Some(ErrorKind::UnsupportedAlg)
    );
    assert_eq!(kind(&with(&oct(), "kid", "")), Some(ErrorKind::Malformed));
}

#[test]
fn an_escaped_public_member_reads_and_an_escaped_secret_is_refused() {
    let escaped = text(&figure("3.3")).replacen("\"RSA\"", "\"R\\u0053A\"", 1);
    assert_eq!(
        Jwk::decode(escaped.as_bytes()).ok().map(|k| k.kty()),
        Some(Kty::Rsa)
    );
    let rsa_private = figure("3.4");
    let secrets = [(oct(), "k"), (ec_private(), "d"), (okp_private(), "d")]
        .into_iter()
        .chain(["d", "p", "q", "dp", "dq", "qi"].map(|name| (rsa_private.clone(), name)));
    for (key, member) in secrets {
        let plain = key.get(member).map(String::as_str).unwrap_or_default();
        let (first, rest) = plain.split_at(1);
        let escaped = format!("\\u{:04x}{rest}", first.as_bytes()[0]);
        assert_eq!(kind(&key), None, "{member}");
        assert_eq!(
            kind(&with(&key, member, &escaped)),
            Some(ErrorKind::Malformed),
            "{member}"
        );
    }
    let rsa = figure("3.3");
    let oth = |value: &str| {
        let json = text(&rsa).replacen('{', &format!("{{\"oth\":{value},"), 1);
        parse(json.as_bytes()).err().map(|e| e.kind())
    };
    assert_eq!(oth("null"), Some(ErrorKind::Malformed));
    assert_eq!(oth("5"), Some(ErrorKind::Malformed));
    assert_eq!(oth("[]"), Some(ErrorKind::UnsupportedAlg));
}

#[test]
fn a_null_member_is_malformed_not_absent() {
    let injected = |base: &Members, name: &str| {
        let json = text(base).replacen('{', &format!("{{\"{name}\":null,"), 1);
        parse(json.as_bytes()).err().map(|e| e.kind())
    };
    assert_eq!(kind(&oct()), None);
    assert_eq!(kind(&ec_private()), None);
    for name in [
        "kid", "alg", "use", "key_ops", "crv", "x", "y", "n", "e", "d", "p", "q", "dp", "dq", "qi",
        "k",
    ] {
        let base = if name == "k" {
            ec_private()
        } else {
            without(&oct(), name)
        };
        assert_eq!(injected(&base, name), Some(ErrorKind::Malformed), "{name}");
    }
}

#[test]
fn a_key_written_as_an_array_is_malformed() {
    let key = r#"["oct","a","HS256","sig",["sign"],"c","x","y","n","e","d","p","q","dp","dq","qi",[],"AAAA"]"#;
    assert_eq!(
        parse(key.as_bytes()).err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        parse(br#"["EC","1"]"#).err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn every_registry_name_is_an_alg_a_jwk_may_carry() {
    let sig_alg = |key: &Members| {
        SecretJwk::decode(text(key).as_bytes())
            .ok()
            .map(|j| j.meta.sig_alg())
    };
    for name in registry_names() {
        let parsed = parse(text(&with(&oct(), "alg", name)).as_bytes());
        assert_eq!(parsed.map(|(m, _)| m.alg).ok(), Some(Some(name)));
    }
    for alg in SIGNING {
        assert_eq!(sig_alg(&with(&oct(), "alg", alg.name())), Some(Some(alg)));
    }
    assert_eq!(sig_alg(&oct()), Some(None));
    assert_eq!(sig_alg(&with(&oct(), "alg", "A128GCM")), Some(None));
}

#[test]
fn a_key_takes_only_the_algorithms_of_its_type() {
    use crate::SigningAlg;
    let info = |key: &Members| match parse(text(key).as_bytes()) {
        Ok((m, Key::Private(k))) => Some((m, private_info(&k))),
        Ok((m, Key::Public(k))) => Some((m, public_info(&k))),
        Err(_) => None,
    };
    let kind = |r: Result<(), crate::Error>| r.err().map(|e| e.kind());
    let (mismatch, usage) = (Some(ErrorKind::AlgMismatch), Some(ErrorKind::KeyUse));
    let hs = info(&figure("3.5"));
    let hs = hs.as_ref();
    assert_eq!(
        hs.and_then(|(m, i)| kind(m.check_sig(*i, SigningAlg::Hs256, SIGN))),
        None
    );
    assert_eq!(
        hs.and_then(|(m, i)| kind(m.check_sig(*i, SigningAlg::Hs384, SIGN))),
        mismatch
    );
    assert_eq!(
        hs.and_then(|(m, i)| kind(m.check_sig(*i, SigningAlg::Es256, SIGN))),
        mismatch
    );
    assert_eq!(
        hs.and_then(|(m, i)| kind(m.check_sig(*i, SigningAlg::Hs256, ENC))),
        usage
    );
    let signed = with(&figure("3.3"), "alg", "RS256");
    assert_eq!(
        Jwk::decode(text(&signed).as_bytes())
            .ok()
            .and_then(|k| k.sig_alg()),
        Some(SigningAlg::Rs256)
    );
    assert_eq!(
        Jwk::decode(text(&figure("3.3")).as_bytes())
            .ok()
            .and_then(|k| k.sig_alg()),
        None
    );
}

#[test]
fn an_encryption_key_decodes_and_signs_nothing() {
    use crate::{Hs256, Rs256, SigningAlg};
    let secret = |key: &Members| SecretJwk::decode(text(key).as_bytes());
    let binds = |key: &Members| {
        let key = secret(key);
        [
            key.as_ref()
                .map_err(|e| e.kind())
                .and_then(|k| k.verify_key::<Hs256>().map(|_| ()).map_err(|e| e.kind())),
            key.as_ref()
                .map_err(|e| e.kind())
                .and_then(|k| k.signing_key::<Hs256>().map(|_| ()).map_err(|e| e.kind())),
        ]
    };
    assert_eq!(binds(&oct()), [Ok(()), Ok(())]);
    assert_eq!(
        binds(&with(&oct(), "use", "enc")),
        [Err(ErrorKind::KeyUse); 2]
    );
    let ops = [
        "encrypt",
        "decrypt",
        "wrapKey",
        "unwrapKey",
        "deriveKey",
        "deriveBits",
    ];
    for op in ops {
        let key = with(&oct(), "key_ops", &format!("[\"{op}\"]"));
        assert_eq!(binds(&key), [Err(ErrorKind::KeyUse); 2], "{op}");
        let both = with(
            &with(&oct(), "use", "enc"),
            "key_ops",
            &format!("[\"{op}\"]"),
        );
        assert_eq!(binds(&both), [Err(ErrorKind::KeyUse); 2], "enc {op}");
        let clash = with(
            &with(&oct(), "use", "sig"),
            "key_ops",
            &format!("[\"{op}\"]"),
        );
        assert_eq!(
            secret(&clash).err().map(|e| e.kind()),
            Some(ErrorKind::KeyUse),
            "sig {op}"
        );
    }
    let names: Vec<&str> = registry_names().skip(SIGNING.len()).collect();
    assert_eq!(names.len(), 19);
    for name in names {
        assert_eq!(
            SigningAlg::parse(name).err().map(|e| e.kind()),
            Some(ErrorKind::UnsupportedAlg),
            "{name}"
        );
        let key = with(&oct(), "alg", name);
        assert_eq!(binds(&key), [Err(ErrorKind::AlgMismatch); 2], "{name}");
        let public = with(&without(&figure("3.3"), "use"), "alg", name);
        let bound = Jwk::decode(text(&public).as_bytes())
            .map_err(|e| e.kind())
            .and_then(|k| k.verify_key::<Rs256>().map(|_| ()).map_err(|e| e.kind()));
        assert_eq!(bound, Err(ErrorKind::AlgMismatch), "{name}");
    }
}

#[test]
fn a_kid_is_neither_empty_nor_too_long() {
    assert_eq!(
        Kid::new("").err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    let longest = "k".repeat(MAX_NAME_LEN);
    assert_eq!(
        Kid::new(&longest).map(|k| k.as_str().len()).ok(),
        Some(MAX_NAME_LEN)
    );
    let too_long = "k".repeat(MAX_NAME_LEN + 1);
    assert_eq!(
        Kid::new(&too_long).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        serde_json::from_str::<Kid>("\"a\"").ok(),
        Kid::new("a").ok()
    );
    assert_eq!(
        serde_json::from_str::<Kid>("\"\"")
            .err()
            .map(|e| format!("{e}")),
        Some("input is not well-formed; reject it, it cannot be repaired".into())
    );
    let json = serde_json::to_string(&Kid::new("a").ok());
    assert_eq!(json.ok().as_deref(), Some("\"a\""));
}

#[test]
fn debug_shows_no_key() {
    let key = SecretJwk::decode(text(&figure("3.5")).as_bytes()).ok();
    let shown = format!("{key:?}");
    assert!(
        shown.contains("SecretJwk") && shown.contains("HS256") && !shown.contains("hJtXIZ2uSN5")
    );
    let public = Jwk::decode(text(&figure("3.3")).as_bytes()).ok();
    let shown = format!("{public:?}");
    assert!(
        shown.contains("Jwk") && shown.contains("bilbo.baggins") && !shown.contains("n4EPtAOC")
    );
}
