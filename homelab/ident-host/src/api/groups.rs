use std::collections::BTreeMap;

use ident_accounts::Group;
use ident_base::b64url_encode;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::Users;
use crate::groups::Use;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupForm {
    version: String,
    name: String,
}

impl GroupForm {
    pub(crate) fn read(self) -> Option<(String, Group)> {
        let name = Group::parse(&self.name).ok()?;
        Some((self.version, name))
    }
}

#[derive(Serialize)]
pub struct GroupWhy {
    reason: &'static str,
    detail: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    names: Vec<String>,
}

impl GroupWhy {
    pub(crate) fn unknown(groups: Vec<String>) -> Self {
        Self {
            reason: "unknown",
            detail: "There is no such group. Make it first.",
            names: groups,
        }
    }

    pub(crate) const fn declared() -> Self {
        Self {
            reason: "declared",
            detail: "The applications file names this group. It is changed there and not here.",
            names: Vec::new(),
        }
    }

    pub(crate) const fn held() -> Self {
        Self {
            reason: "held",
            detail: "Somebody holds this name already. Choose another one.",
            names: Vec::new(),
        }
    }

    pub(crate) fn unread(application: String) -> Self {
        Self {
            reason: "unreadable",
            detail: "This release cannot read how an application is stored, and it may name the group. Give the application again under the same client_id, or remove it.",
            names: vec![application],
        }
    }
}

#[derive(Serialize)]
pub(crate) struct ServiceUse {
    id: String,
    name: String,
    only: bool,
}

#[derive(Serialize)]
pub(crate) struct ApplicationUse {
    id: String,
    name: String,
    declared: bool,
    opens: bool,
    only: bool,
    role: bool,
}

#[derive(Default, Serialize)]
pub(crate) struct GroupUses {
    defined: bool,
    stored: bool,
    declared: bool,
    members: Vec<String>,
    services: Vec<ServiceUse>,
    applications: Vec<ApplicationUse>,
    messages: usize,
}

#[derive(Serialize)]
struct Named {
    name: String,
    #[serde(flatten)]
    uses: GroupUses,
}

#[derive(Serialize)]
pub(crate) struct GroupList {
    version: String,
    /// People still follow the last rename or removal.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    following: bool,
    groups: Vec<Named>,
    #[serde(flatten)]
    users: Users,
}

#[derive(Default)]
pub(crate) struct Gathered(BTreeMap<String, GroupUses>);

impl Gathered {
    fn defined(&mut self, name: &str) -> &mut GroupUses {
        let uses = self.0.entry(name.to_owned()).or_default();
        uses.defined = true;
        uses
    }

    pub(crate) fn stored(&mut self, groups: &[Group]) {
        for group in groups {
            self.defined(group.as_str()).stored = true;
        }
    }

    pub(crate) fn service(&mut self, service: &Use) {
        for group in &service.groups {
            self.defined(group).services.push(ServiceUse {
                id: service.id.clone(),
                name: service.name.clone(),
                only: service.groups.len() == 1,
            });
        }
    }

    pub(crate) fn application(&mut self, application: &Use, declared: bool) {
        for group in application.names() {
            let uses = self.defined(group);
            uses.declared |= declared;
            uses.applications.push(ApplicationUse {
                id: application.id.clone(),
                name: application.name.clone(),
                declared,
                opens: application.groups.contains(group),
                only: application.groups == [group.as_str()],
                role: application.roles.iter().any(|role| role == group),
            });
        }
    }

    /// A name that only accounts hold is listed too, as one that is not defined.
    pub(crate) fn member(&mut self, id: &str, groups: impl Iterator<Item = String>) {
        for group in groups {
            self.0.entry(group).or_default().members.push(id.to_owned());
        }
    }

    pub(crate) fn message(&mut self, group: &str) {
        self.0.entry(group.to_owned()).or_default().messages += 1;
    }

    /// Says what the groups are and what names them, to be asked before `member`: who is in them
    /// is not in it, since each account is an object of its own.
    pub(crate) fn version(&self) -> Option<String> {
        let all = serde_json::to_vec(&self.0).ok()?;
        Some(b64url_encode(&Sha256::digest(&all)))
    }

    pub(crate) fn listed(self, version: String, following: bool, users: Users) -> GroupList {
        let stands = |(_, uses): &(_, GroupUses)| uses.defined || !uses.members.is_empty();
        let named = |(name, uses)| Named { name, uses };
        GroupList {
            version,
            following,
            groups: self.0.into_iter().filter(stands).map(named).collect(),
            users,
        }
    }
}
