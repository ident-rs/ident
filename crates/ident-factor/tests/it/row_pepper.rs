use crate::common;

use common::{Boxed, PEPPER_KEY, kind, pepper};
use ident_base::Entropy;
use ident_expose::Expose as _;
use ident_factor::{ErrorKind, Pepper, PepperId};
use ident_testkit::seeded;

#[test]
fn pepper_bounds() {
    let make = |n: usize| kind(Pepper::new(PepperId::new(1), vec![7; n]));
    assert_eq!(make(0), Some(ErrorKind::WeakKey));
    assert_eq!(make(16), Some(ErrorKind::WeakKey));
    assert_eq!(make(31), Some(ErrorKind::WeakKey));
    assert_eq!(make(32), None);
    assert_eq!(make(64), None);
    assert_eq!(make(65), Some(ErrorKind::TooLarge));
}

#[test]
fn generate_draws_32_bytes_and_export_returns_them() -> Result<(), Boxed> {
    let made = Pepper::generate(PepperId::new(9), &mut seeded(7));
    let mut drawn = [0; 32];
    seeded(7).fill(&mut drawn);
    assert_eq!(made.export().expose(), &drawn);
    assert_eq!(made.id(), PepperId::new(9));
    assert_eq!(made.id().byte(), 9);
    let kept = pepper(3, &PEPPER_KEY)?;
    assert_eq!(kept.export().expose(), &PEPPER_KEY);
    assert_eq!(kept.id(), PepperId::new(3));
    Ok(())
}

#[test]
fn debug_names_the_type_only() -> Result<(), Boxed> {
    assert_eq!(format!("{:?}", pepper(1, &PEPPER_KEY)?), "Pepper { .. }");
    assert_eq!(format!("{:?}", PepperId::new(5)), "PepperId(5)");
    Ok(())
}
