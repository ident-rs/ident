#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "a harness reports a failed claim by panicking"
)]
pub use figures::{Example, Figure, Figures, figures};
pub use json::Json;
pub use sections::{Appendix, Block, Section, sections};
pub use wycheproof::{Expected, Group, Jwk, KeyMaterial, Test, wycheproof};

use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::DeserializeOwned;

mod figures;
mod json;
mod sections;
mod wycheproof;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Checked,
    NotApplicable,
}

#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tally {
    total: usize,
    checked: usize,
}

impl Tally {
    pub const fn total(&self) -> usize {
        self.total
    }

    pub const fn checked(&self) -> usize {
        self.checked
    }

    pub const fn not_applicable(&self) -> usize {
        self.total - self.checked
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Vector {
    path: &'static str,
    json: &'static str,
}

impl Vector {
    pub const fn new(path: &'static str, json: &'static str) -> Self {
        Self { path, json }
    }

    pub fn string(self, id: &str, path: &str) -> String {
        let file: File<Json> = serde_json::from_str(self.json).expect("vector file decodes");
        let member = |value: Json, name: &str| read::<BTreeMap<String, Json>>(&value)?.remove(name);
        let text = |value: Json| read::<String>(&value);
        let mut found = file
            .cases
            .into_iter()
            .filter(|case| member(case.clone(), "id").and_then(text).as_deref() == Some(id));
        let case = found.next();
        assert!(
            found.next().is_none(),
            "{}: two cases with the id {id}",
            self.path
        );
        case.and_then(|case| path.split('.').try_fold(case, member))
            .and_then(text)
            .unwrap_or_else(|| panic!("{}: no string {path} in the case {id}", self.path))
    }
}

fn read<T: DeserializeOwned>(value: &Json) -> Option<T> {
    serde_json::from_str(value.text()).ok()
}

/// Reads a file of this repository's `vectors/`; elsewhere, use [`Vector::new`](crate::vectors::Vector::new).
#[macro_export]
macro_rules! vector {
    ($path:literal) => {
        $crate::vectors::Vector::new(
            $path,
            include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../vectors/",
                $path
            )),
        )
    };
}

#[derive(Deserialize)]
struct File<C> {
    cases: Vec<C>,
}

pub fn run<C: DeserializeOwned>(
    vector: Vector,
    floor: usize,
    mut check: impl FnMut(&C) -> Outcome,
) -> Tally {
    let file: File<C> = serde_json::from_str(vector.json).expect("vector file decodes");
    let checked = file
        .cases
        .iter()
        .filter(|c| check(c) == Outcome::Checked)
        .count();
    floored(vector.path, file.cases.len(), checked, floor)
}

fn floored(path: &str, total: usize, checked: usize, floor: usize) -> Tally {
    assert!(
        floor > 0 && checked >= floor,
        "{path}: {checked} cases checked, floor {floor}"
    );
    Tally { total, checked }
}

pub fn assert_verdict<T, E: std::fmt::Debug, K: std::fmt::Debug>(
    outcome: &Result<T, E>,
    ok: bool,
    kind: Option<&str>,
    kind_of: impl Fn(&E) -> K,
    id: &str,
) {
    assert!(
        ok || kind.is_some(),
        "{id}: a refusing vector names no kind"
    );
    let seen = outcome.as_ref().err().map(|e| format!("{:?}", kind_of(e)));
    let want = if ok { None } else { kind.map(str::to_owned) };
    assert_eq!(seen, want, "{id}");
}
