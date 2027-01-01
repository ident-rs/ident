use ident_base::Digest;
use ident_oidc_provider::ClientSecret;
use serde::{Deserialize, Serialize};

use crate::client::{Entry, given, id_digest};
use crate::manage::told;
use crate::{Application, ApplicationEntry, ApplicationError, Deployment};

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Why {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) member: Option<&'static str>,
    pub(crate) reason: &'static str,
    pub(crate) detail: &'static str,
}

impl Why {
    pub(crate) fn of(fault: ApplicationError) -> Self {
        told(fault).unwrap_or(Self {
            member: None,
            reason: "unreadable",
            detail: "This release cannot read how the application is stored. Give it again under the same client_id, or remove it.",
        })
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Written<'a> {
    Stored(Box<ApplicationEntry>),
    Declared(&'a Entry),
}

#[derive(Serialize)]
pub(crate) struct Applied<'a> {
    id: String,
    declared: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    enters: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application: Option<Written<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fault: Option<Why>,
}

impl<'a> Applied<'a> {
    pub(crate) fn declared(id: &Digest, entry: &'a Entry, fault: Option<ApplicationError>) -> Self {
        Self {
            id: id.to_b64url(),
            declared: true,
            enters: Some(entry.groups.enters()),
            application: Some(Written::Declared(entry)),
            fault: fault.map(Why::of),
        }
    }

    pub(crate) fn stored(one: Application) -> Self {
        Self {
            id: one.id.to_b64url(),
            declared: false,
            enters: one.entry.as_ref().map(ApplicationEntry::enters),
            application: one
                .entry
                .map(|entry| Written::Stored(Box::new(entry.shut()))),
            fault: one.fault.map(Why::of),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct ApplicationList<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) since: Option<u64>,
    pub(crate) applications: Vec<Applied<'a>>,
    pub(crate) algorithms: Vec<&'static str>,
    /// Only while no key signs, and only once one is published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) signs_from: Option<u64>,
    pub(crate) device_grant: bool,
    pub(crate) issuer: &'a str,
}

impl<'a> ApplicationList<'a> {
    /// Before the first keys are made. None can have been added by then.
    pub(crate) fn keyless(deployment: &'a Deployment) -> Self {
        let fault = Some(ApplicationError::Preparing);
        let declared = deployment.clients.entries();
        Self {
            version: None,
            since: None,
            applications: declared
                .map(|(entry, _)| Applied::declared(&id_digest(&entry.client_id), entry, fault))
                .collect(),
            algorithms: Vec::new(),
            signs_from: None,
            device_grant: deployment.has_device_page(),
            issuer: deployment.issuer(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationForm {
    #[serde(default, deserialize_with = "given")]
    pub(crate) version: Option<u64>,
    pub(crate) application: ApplicationEntry,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationVersion {
    pub(crate) version: u64,
}

#[derive(Serialize)]
pub struct ApplicationSaved {
    id: String,
    enters: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret: Option<String>,
}

impl ApplicationSaved {
    pub(crate) fn of(id: &Digest, enters: &'static str, secret: Option<&ClientSecret>) -> Self {
        Self {
            id: id.to_b64url(),
            enters,
            secret: secret.map(ClientSecret::to_text),
        }
    }
}

#[derive(Serialize)]
pub struct ApplicationRenewed {
    secret: String,
}

impl ApplicationRenewed {
    pub(crate) fn of(secret: &ClientSecret) -> Self {
        Self {
            secret: secret.to_text(),
        }
    }
}
