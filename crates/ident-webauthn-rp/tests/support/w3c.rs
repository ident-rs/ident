use serde::Deserialize;

#[derive(Deserialize)]
struct Item {
    name: Option<String>,
    hex: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct Block {
    #[serde(default)]
    phase: String,
    #[serde(default)]
    pre: Vec<Item>,
}

#[derive(Deserialize)]
pub(crate) struct Section {
    pub(crate) section: String,
    blocks: Vec<Block>,
}

#[derive(Deserialize)]
struct File {
    sections: Vec<Section>,
}

impl Section {
    pub(crate) fn block(&self, phase: &str) -> Option<&Block> {
        self.blocks
            .iter()
            .find(|b| b.phase == phase && !b.pre.is_empty())
    }
}

pub(crate) fn field(block: &Block, name: &str) -> Vec<u8> {
    let text = block
        .pre
        .iter()
        .find(|i| i.name.as_deref() == Some(name))
        .and_then(|i| i.hex.as_deref())
        .unwrap_or("");
    ident_testkit::unhex(text)
}

pub(crate) fn sections(file: &str) -> Vec<Section> {
    serde_json::from_str::<File>(file)
        .map(|f| f.sections)
        .unwrap_or_default()
}
