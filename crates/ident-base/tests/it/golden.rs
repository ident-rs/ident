use ident_base::{Effect, Pending, Scope, Secret, SecretBytes, StoreKey};
use ident_testkit::Same;

#[derive(Debug)]
#[allow(dead_code)]
struct Holder {
    token: Secret<16>,
    key: SecretBytes,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct K;

impl StoreKey for K {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

#[test]
fn debug_redacts() -> Result<(), ident_base::Error> {
    let holder = Holder {
        token: Secret::new([0x41; 16]),
        key: SecretBytes::new(b"hunter2".to_vec()),
    };
    let effect = Effect::<K, u8>::builder(&mut Same(7))
        .expect_absent(K)
        .build();
    let pending = Pending::new("session granted", effect?);
    let got = format!(
        "{:?}\n{:?}\n{holder:?}\n{holder:#?}\n{pending:?}\n",
        Secret::new([0x41u8; 32]),
        SecretBytes::new(vec![0x42; 3])
    );
    assert_eq!(got, include_str!("../golden/debug.txt"));
    Ok(())
}
