use ident_accounts::Groups;
use ident_base::b64url_decode;
use ident_oidc_provider::MAX_CLIENT_GROUPS;
use serde::{Deserialize, Serialize};

use super::accounts::grouped;
use super::reminders::Reminder;
use crate::client::given;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Device {
    Iphone,
    Android,
    Mac,
    Windows,
    Linux,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    name: String,
    devices: Vec<Device>,
    link: String,
    recommended: bool,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    logo: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    name: String,
    address: String,
    description: String,
    pub(crate) heading: String,
    groups: Vec<String>,
    write_up: String,
    apps: Vec<App>,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    banner: Option<String>,
}

const MAX_TITLE: usize = 64;
const MAX_DESCRIPTION: usize = 300;
const MAX_WRITE_UP: usize = 8_000;
const MAX_SECTION_TEXT: usize = 2_000;
const MAX_ADDRESS: usize = 1_024;
const MAX_APPS: usize = 8;

fn line(text: &str, max: usize) -> bool {
    text.chars().count() <= max && !text.chars().any(char::is_control)
}

pub(super) fn prose(text: &str, max: usize) -> bool {
    let plain = |c: char| !c.is_control() || matches!(c, '\n' | '\t');
    text.chars().count() <= max && text.chars().all(plain)
}

fn title(text: &str) -> bool {
    !text.is_empty() && line(text, MAX_TITLE)
}

pub(super) fn address(text: &str) -> bool {
    let written = |b: u8| b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b);
    text.len() <= MAX_ADDRESS
        && text.starts_with("https://")
        && text.bytes().all(written)
        && text
            .parse::<http::Uri>()
            .ok()
            .and_then(|uri| uri.into_parts().authority)
            .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
}

fn pictured(id: Option<&String>) -> bool {
    id.is_none_or(|id| b64url_decode(id).is_ok_and(|mark| mark.len() == 16))
}

impl App {
    fn fits(&self) -> bool {
        let twice = |(at, device)| {
            self.devices
                .iter()
                .skip(at + 1)
                .any(|other| other == device)
        };
        title(&self.name)
            && address(&self.link)
            && !self.devices.is_empty()
            && !self.devices.iter().enumerate().any(twice)
            && pictured(self.logo.as_ref())
    }
}

impl Service {
    pub(crate) fn fits(&self) -> bool {
        title(&self.name)
            && address(&self.address)
            && line(&self.description, MAX_DESCRIPTION)
            && line(&self.heading, MAX_TITLE)
            && self.groups.len() <= MAX_CLIENT_GROUPS
            && grouped(&self.groups).is_some()
            && prose(&self.write_up, MAX_WRITE_UP)
            && self.apps.len() <= MAX_APPS
            && self.apps.iter().all(App::fits)
            && pictured(self.banner.as_ref())
    }

    pub(crate) fn names(&self, id: &str) -> bool {
        let logos = self.apps.iter().filter_map(|app| app.logo.as_deref());
        self.banner
            .as_deref()
            .into_iter()
            .chain(logos)
            .any(|one| one == id)
            || self.write_up.contains(&format!("(picture:{id})"))
    }

    fn guides(&self) -> bool {
        !self.write_up.trim().is_empty() || !self.apps.is_empty()
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn groups(&self) -> &[String] {
        &self.groups
    }

    #[must_use]
    pub(crate) fn of_groups(self, groups: Vec<String>) -> Self {
        Self { groups, ..self }
    }

    pub(crate) fn seen_by(&self, groups: &Groups) -> bool {
        groups
            .iter()
            .any(|own| self.groups.iter().any(|named| named == own.as_str()))
    }
}

/// Those that `groups=` names, with a comma between two of them, or none.
pub(crate) fn groups_of(query: &str) -> Option<Groups> {
    let names = query.strip_prefix("groups=")?;
    let names = names.split(',').filter(|name| !name.is_empty());
    grouped(&names.map(str::to_owned).collect::<Vec<_>>())
}

#[derive(Serialize)]
pub struct Tile {
    id: String,
    name: String,
    address: String,
    description: String,
    heading: String,
    guide: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    logo: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
}

impl Tile {
    pub(crate) fn of(id: String, logo: Option<String>, service: Service) -> Self {
        Self {
            id,
            guide: service.guides(),
            logo,
            name: service.name,
            address: service.address,
            description: service.description,
            heading: service.heading,
            groups: None,
        }
    }

    pub(crate) fn administered(id: String, logo: Option<String>, service: Service) -> Self {
        let groups = Some(service.groups.clone());
        Self {
            groups,
            ..Self::of(id, logo, service)
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Texts {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    write_up: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) sections: Vec<SectionText>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SectionText {
    heading: String,
    write_up: String,
}

impl Texts {
    pub(crate) fn is_empty(&self) -> bool {
        self.write_up.is_empty() && self.sections.is_empty()
    }

    pub(crate) fn fits(&self) -> bool {
        let section = |one: &SectionText| {
            line(&one.heading, MAX_TITLE)
                && !one.write_up.is_empty()
                && prose(&one.write_up, MAX_SECTION_TEXT)
        };
        prose(&self.write_up, MAX_WRITE_UP)
            && self.sections.iter().all(section)
            && once(self.sections.iter().map(|one| one.heading.as_str()))
    }

    pub(crate) fn among(mut self, headings: &[&str]) -> Self {
        self.sections
            .retain(|one| headings.contains(&one.heading.as_str()));
        self
    }
}

fn once<'a>(texts: impl Iterator<Item = &'a str>) -> bool {
    let mut texts: Vec<&str> = texts.collect();
    let all = texts.len();
    texts.sort_unstable();
    texts.dedup();
    texts.len() == all
}

#[derive(Serialize)]
pub struct LastBackup {
    pub(crate) nightly: bool,
    pub(crate) last: Option<u64>,
    pub(crate) overdue: bool,
}

#[derive(Serialize)]
pub struct Services {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) since: Option<u64>,
    pub(crate) services: Vec<Tile>,
    #[serde(flatten)]
    pub(crate) texts: Texts,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) reminders: Vec<Reminder>,
}

#[derive(Serialize)]
pub struct UntoldList {
    pub(crate) untold: Vec<Untold>,
}

#[derive(Serialize)]
pub struct Untold {
    pub(crate) client_id: String,
    pub(crate) account: String,
    pub(crate) at: u64,
    pub(crate) why: &'static str,
}

#[derive(Serialize)]
pub struct Picture {
    pub(crate) id: String,
    pub(crate) width: u16,
    pub(crate) height: u16,
}

#[derive(Serialize)]
pub struct Guide {
    #[serde(flatten)]
    tile: Tile,
    write_up: String,
    apps: Vec<App>,
    #[serde(skip_serializing_if = "Option::is_none")]
    banner: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pictures: Vec<Picture>,
}

impl Guide {
    pub(crate) fn of(
        id: String,
        logo: Option<String>,
        pictures: Vec<Picture>,
        mut service: Service,
    ) -> Self {
        let guide = service.guides();
        let write_up = core::mem::take(&mut service.write_up);
        let apps = core::mem::take(&mut service.apps);
        let banner = service.banner.take();
        Self {
            tile: Tile {
                guide,
                ..Tile::of(id, logo, service)
            },
            write_up,
            apps,
            banner,
            pictures,
        }
    }
}

#[derive(Serialize)]
pub struct ServiceWhole {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u64>,
    /// With it the history tells who changed the service after this reading.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) since: Option<u64>,
    pub(crate) service: Service,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) pictures: Vec<Picture>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceForm {
    #[serde(default, deserialize_with = "given")]
    pub(crate) version: Option<u64>,
    pub(crate) service: Service,
}

#[derive(Serialize)]
pub struct ServiceAdded {
    pub(crate) id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicesOrder {
    #[serde(default, deserialize_with = "given")]
    pub(crate) version: Option<u64>,
    pub(crate) sections: Vec<Section>,
    #[serde(default, deserialize_with = "given")]
    write_up: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Section {
    pub(crate) heading: String,
    pub(crate) services: Vec<String>,
    #[serde(default, deserialize_with = "given")]
    write_up: Option<String>,
}

impl ServicesOrder {
    pub(crate) fn fits(&self) -> bool {
        once(self.sections.iter().map(|one| one.heading.as_str()))
            && self
                .sections
                .iter()
                .all(|one| line(&one.heading, MAX_TITLE) && !one.services.is_empty())
            && self.texts().fits()
    }

    pub(crate) fn texts(&self) -> Texts {
        let text = |one: &Section| {
            let write_up = one.write_up.clone().filter(|text| !text.is_empty())?;
            let heading = one.heading.clone();
            Some(SectionText { heading, write_up })
        };
        Texts {
            write_up: self.write_up.clone().unwrap_or_default(),
            sections: self.sections.iter().filter_map(text).collect(),
        }
    }

    pub(crate) fn says_texts(&self) -> bool {
        self.write_up.is_some() && self.sections.iter().all(|one| one.write_up.is_some())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoForm {
    pub(crate) version: u64,
    pub(crate) logo: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PictureForm {
    pub(crate) version: u64,
    pub(crate) picture: Vec<String>,
}
