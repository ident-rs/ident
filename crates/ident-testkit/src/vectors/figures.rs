use serde::Deserialize;

use super::{Json, Outcome, Tally, Vector, floored};

#[derive(Clone, Debug)]
pub struct Figure {
    pub figure: u32,
    pub section: String,
    pub text: String,
    pub joined: String,
    pub json: Option<Json>,
}

#[derive(Clone, Debug)]
pub struct Example {
    pub example: String,
    pub figures: Vec<Figure>,
}

#[derive(Clone, Debug)]
pub struct Figures {
    pub shared: Vec<Figure>,
    pub examples: Vec<Example>,
}

#[derive(Deserialize)]
struct RawFigure {
    figure: u32,
    section: String,
    example: String,
    text: String,
    joined: String,
    json: Option<Json>,
}

#[derive(Deserialize)]
struct File {
    figures: Vec<RawFigure>,
}

pub fn figures(
    vector: Vector,
    floor: usize,
    mut check: impl FnMut(&Example, &[Figure]) -> Outcome,
) -> Tally {
    let file: File = serde_json::from_str(vector.json).expect("vector file decodes");
    let mut shared = Vec::new();
    let mut examples: Vec<Example> = Vec::new();
    for raw in file.figures {
        let json = raw.json.or_else(|| {
            let from = raw.joined.find('{').and_then(|i| raw.joined.get(i..));
            from.and_then(Json::from_text)
        });
        let figure = Figure {
            figure: raw.figure,
            section: raw.section,
            text: raw.text,
            joined: raw.joined,
            json,
        };
        if !raw.example.contains('.') {
            shared.push(figure);
        } else if let Some(example) = examples.iter_mut().find(|e| e.example == raw.example) {
            example.figures.push(figure);
        } else {
            examples.push(Example {
                example: raw.example,
                figures: vec![figure],
            });
        }
    }
    let checked = examples
        .iter()
        .filter(|e| check(e, &shared) == Outcome::Checked)
        .count();
    floored(vector.path, examples.len(), checked, floor)
}
