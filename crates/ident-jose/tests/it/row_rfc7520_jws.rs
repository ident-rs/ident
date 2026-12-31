use crate::common_figures;

use ident_jose::{Alg, Hs256, Jwk, Jws, Ps384, Rs256, SecretJwk, VerifyKey};
use ident_testkit::vector;
use ident_testkit::vectors::Figures;

fn figure(file: &Figures, number: u32) -> String {
    let all = file
        .shared
        .iter()
        .chain(file.examples.iter().flat_map(|e| e.figures.iter()));
    all.filter(|f| f.figure == number)
        .map(|f| f.joined.clone())
        .next()
        .unwrap_or_default()
}

fn visit(file: &Figures, number: u32, visited: &std::cell::Cell<usize>) -> String {
    let text = figure(file, number);
    assert!(!text.is_empty(), "figure {number} is not in the file");
    visited.set(visited.get() + 1);
    text
}

fn payload<A: Alg>(key: &Option<VerifyKey<A>>, text: &str, json: bool) -> Option<Vec<u8>> {
    let jws = if json {
        Jws::parse_json(text.as_bytes())
    } else {
        Jws::parse(text)
    };
    let key = key.as_ref()?;
    jws.and_then(|jws| jws.verify(key))
        .ok()
        .map(|p| p.bytes().to_vec())
}

#[test]
fn section_4() {
    let (keys, signed) = (
        common_figures::all(vector!("rfc7520/jwk.json")),
        common_figures::all(vector!("rfc7520/jws.json")),
    );
    let text = |number| figure(&keys, number);
    let rsa = Jwk::decode(text(3).as_bytes()).ok();
    let hmac = SecretJwk::decode(text(5).as_bytes()).ok();
    let rs = rsa.as_ref().and_then(|k| k.verify_key::<Rs256>().ok());
    let ps = rsa.as_ref().and_then(|k| k.verify_key::<Ps384>().ok());
    let hs = hmac.as_ref().and_then(|k| k.verify_key::<Hs256>().ok());
    assert!(rs.is_some() && ps.is_some() && hs.is_some());
    let visited = std::cell::Cell::new(0);
    let want = ident_base::b64url_decode(&visit(&signed, 8, &visited)).ok();
    assert!(want.as_ref().is_some_and(|w| !w.is_empty()));

    // 4.1, 4.2 and 4.4
    for (figures, form) in [([13, 14, 15], 0), ([20, 21, 22], 1), ([34, 35, 36], 2)] {
        for (number, json) in figures.into_iter().zip([false, true, true]) {
            let text = visit(&signed, number, &visited);
            let got = match form {
                0 => payload(&rs, &text, json),
                1 => payload(&ps, &text, json),
                _ => payload(&hs, &text, json),
            };
            assert_eq!(got, want, "figure {number}");
        }
    }

    // 4.6 and 4.7
    for number in [49, 50, 54, 55] {
        assert_eq!(
            payload(&hs, &visit(&signed, number, &visited), true),
            want,
            "figure {number}"
        );
    }

    // 4.8
    let general = visit(&signed, 71, &visited);
    assert_eq!(payload(&rs, &general, true), want);
    assert_eq!(payload(&hs, &general, true), want);
    assert_eq!(payload(&ps, &general, true), None);
    let kids = Jws::parse_json(general.as_bytes()).map(|j| j.kids().len());
    assert_eq!(kids.ok(), Some(3));

    // 4.5
    for (number, json) in [(41, false), (42, true), (43, true)] {
        assert_eq!(
            payload(&hs, &visit(&signed, number, &visited), json),
            None,
            "figure {number}"
        );
    }
    assert_eq!(visited.get(), 18);
}
