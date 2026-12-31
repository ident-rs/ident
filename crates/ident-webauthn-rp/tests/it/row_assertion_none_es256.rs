use crate::oracle_assertion as oracle;

#[test]
fn assertion_none_es256() {
    oracle::cases(
        ident_testkit::vector!("w3c-webauthn-3/exam-spike/assertion-none-es256.json"),
        8,
        true,
    );
}
