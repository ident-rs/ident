use serde::Deserialize;

use super::{Json, Outcome, Tally, Vector, floored};

#[derive(Clone, Debug, Deserialize)]
pub struct Block {
    pub text: String,
    pub joined: String,
    pub json: Option<Json>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Section {
    pub section: String,
    pub blocks: Vec<Block>,
}

#[derive(Clone, Debug)]
pub struct Appendix {
    pub section: Section,
    pub subsections: Vec<Section>,
}

#[derive(Deserialize)]
struct File {
    sections: Vec<Section>,
}

pub fn sections(
    vector: Vector,
    floor: usize,
    mut check: impl FnMut(&Appendix) -> Outcome,
) -> Tally {
    let path = vector.path;
    let file: File = serde_json::from_str(vector.json).expect("vector file decodes");
    let mut appendices: Vec<Appendix> = Vec::new();
    for section in file.sections {
        if section.section.matches('.').count() == 1 {
            appendices.push(Appendix {
                section,
                subsections: Vec::new(),
            });
        } else {
            let parent = appendices.last_mut().filter(|a| {
                section
                    .section
                    .strip_prefix(&a.section.section)
                    .is_some_and(|rest| rest.starts_with('.'))
            });
            let Some(parent) = parent else {
                panic!(
                    "{path}: section {} has no appendix before it",
                    section.section
                );
            };
            parent.subsections.push(section);
        }
    }
    let checked = appendices
        .iter()
        .filter(|a| check(a) == Outcome::Checked)
        .count();
    floored(path, appendices.len(), checked, floor)
}
