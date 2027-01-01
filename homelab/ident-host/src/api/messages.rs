use std::collections::BTreeSet;

use ident_accounts::{AccountId, AccountView, Group, Regroup};
use ident_base::UnixTime;
use serde::{Deserialize, Serialize};

use super::accounts::{MAX_END, grouped};
use super::services::prose;
use crate::client::given;
use crate::services::is_id;

const MAX_TEXT: usize = 500;

const MAX_PEOPLE: usize = 128;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum To {
    Everybody,
    Group(String),
    Person(String),
    Several(Several),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Several {
    pub(crate) groups: Vec<String>,
    pub(crate) people: Vec<String>,
}

impl Several {
    const fn is_empty(&self) -> bool {
        self.groups.is_empty() && self.people.is_empty()
    }
}

impl To {
    fn fits(&self) -> bool {
        let people = self.people();
        let once: BTreeSet<&String> = people.iter().collect();
        let nobody = matches!(self, Self::Several(several) if several.is_empty());
        !nobody
            && grouped(self.groups()).is_some()
            && people.len() <= MAX_PEOPLE
            && once.len() == people.len()
            && people.iter().all(|id| named(id))
    }

    pub(crate) fn groups(&self) -> &[String] {
        match self {
            Self::Group(name) => core::slice::from_ref(name),
            Self::Several(several) => &several.groups,
            Self::Everybody | Self::Person(_) => &[],
        }
    }

    pub(crate) fn people(&self) -> &[String] {
        match self {
            Self::Person(id) => core::slice::from_ref(id),
            Self::Several(several) => &several.people,
            Self::Everybody | Self::Group(_) => &[],
        }
    }

    pub(crate) fn reaches(&self, person: &AccountView) -> bool {
        let mut own = person.groups().iter().map(Group::as_str);
        *self == Self::Everybody
            || self.people().contains(&person.id().to_string())
            || own.any(|own| self.groups().iter().any(|name| name == own))
    }

    /// Nothing is left where the group that goes was the only one addressed.
    pub(crate) fn regrouped(self, regroup: &Regroup) -> Option<Self> {
        let to = regroup.to().map(|to| to.as_str().to_owned());
        match self {
            Self::Group(_) => to.map(Self::Group),
            Self::Several(mut several) => {
                let gone = |name: &String| name == regroup.from().as_str();
                several.groups.retain(|name| !gone(name));
                several
                    .groups
                    .extend(to.filter(|to| !several.groups.contains(to)));
                (!several.is_empty()).then_some(Self::Several(several))
            }
            other => Some(other),
        }
    }
}

fn named(account: &str) -> bool {
    AccountId::parse(account).ok().is_some()
}

fn worded(text: &str) -> bool {
    !text.trim().is_empty() && prose(text, MAX_TEXT)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub(crate) id: String,
    pub(crate) by: String,
    pub(crate) sent: u64,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) until: Option<u64>,
    pub(crate) to: To,
    pub(crate) text: String,
}

impl Message {
    pub(crate) fn fits(&self) -> bool {
        is_id(&self.id) && named(&self.by) && self.to.fits() && worded(&self.text)
    }
}

#[derive(Serialize)]
pub struct Messages {
    pub(crate) messages: Vec<Message>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageForm {
    pub(crate) to: To,
    pub(crate) text: String,
    #[serde(default, deserialize_with = "given")]
    pub(crate) until: Option<u64>,
}

impl MessageForm {
    pub(crate) fn fits(&self, now: UnixTime) -> bool {
        let ahead = |until| until > now.secs() && until <= MAX_END;
        self.to.fits() && worded(&self.text) && self.until.is_none_or(ahead)
    }
}

#[derive(Serialize)]
pub struct MessageSent {
    pub(crate) id: String,
}
