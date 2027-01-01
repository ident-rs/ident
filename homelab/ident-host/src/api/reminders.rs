use serde::Serialize;

#[derive(Serialize)]
pub struct Named {
    pub(crate) id: String,
    pub(crate) name: String,
}

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Reminder {
    Message {
        id: String,
        text: String,
        sent: u64,
    },
    BackupOverdue,
    /// The command that replaces one of the two keys is to be run again.
    RotateKek,
    RotatePepper,
    OnePasskey,
    /// In no group, and no administrator said that nobody shall see them.
    UnseenServices {
        services: Vec<Named>,
    },
}
