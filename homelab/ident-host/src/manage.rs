use std::collections::BTreeMap;

use http::{Request, Response, StatusCode};
use ident_accounts::{Core, Relying};
use ident_base::Digest;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

use crate::api::{ApplicationForm, ApplicationSaved, Applied, Why};
use crate::audit::{Act, Acting, Change, Deed, Kind, On, settled};
use crate::authorize::bare;
use crate::client::{ALG, CLIENT_ID, DEVICES, MEMBERS, METHOD, REQUIRED, SECRET};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::{explained, refused};
use crate::services::{Answer, against, let_through, shown};
use crate::{
    Application, ApplicationEntry, ApplicationError, Applications, Deployment, EntryError,
    EntryRefusal, ProblemType, Shell, api,
};

const UNSURE: Why = Why {
    member: None,
    reason: "unsure",
    detail: "The change may have been made. Look at the list again. If the application is there and its secret was not shown, renew the secret.",
};
const UNREADABLE: Why = Why {
    member: None,
    reason: "unreadable",
    detail: "The list of applications does not read. It is made again within the hour, unless a newer release wrote it.",
};

const fn why(member: &'static str, reason: &'static str, detail: &'static str) -> Why {
    Why {
        member: Some(member),
        reason,
        detail,
    }
}

fn wanted(member: &str) -> &'static str {
    match member {
        "client_id" => "The id is 1 to 255 letters, digits and signs, without a space.",
        "client_name" => "The name is 1 to 64 characters on one line.",
        "redirect_uris" => {
            "Give 1 to 8 addresses, each whole and just as the application gives it."
        }
        "post_logout_redirect_uris" => {
            "Give at most 8 addresses, each whole and just as the application gives it. All addresses together have at most 16,384 characters."
        }
        "id_token_signed_response_alg" => "Choose ES256, RS256 or ML-DSA-65.",
        "token_endpoint_auth_method" => "Choose client_secret_basic, client_secret_post or none.",
        "groups" => "Name at most 32 groups, none twice, each as it is written for the people.",
        "resources" => {
            "Name at most 2 resource servers, none twice, each with its scopes and one space between two."
        }
        "role_claim" => {
            "Give the claim a name that no standard uses, and 1 to 8 roles, each a group with the value for it."
        }
        "backchannel_logout_uri" => {
            "Give one whole address with the name of a host, not an IP address or localhost."
        }
        "service" => "Give the id of a service as the list of services has it, or leave this out.",
        "backchannel_logout_session_required" => {
            "This is only for an application with a back-channel logout address."
        }
        _ => "This value cannot be used.",
    }
}

fn entry(refusal: EntryRefusal) -> Why {
    let EntryRefusal { member, why: error } = refusal;
    let (reason, detail) = match error {
        EntryError::Value => ("value", wanted(member)),
        EntryError::Account => (
            "account",
            "This id reads as the id of a person's account. Choose another.",
        ),
        EntryError::Duplicate => (
            "issuer",
            "This id is the address of the sign-in service. Choose another.",
        ),
        EntryError::Secret => (
            "secret",
            "The secret is made here and shown once. None can be sent.",
        ),
        EntryError::Public => ("public", "This is only for an application with a secret."),
        EntryError::Grant => (
            "grant",
            "The declared list does not have the resource server, or not with each of these scopes.",
        ),
        EntryError::Https => ("https", "Each address has to begin with https://."),
        EntryError::Everybody => (
            "everybody",
            "It is stored as open to everybody, which no application is any more. Nobody can enter it until it is saved with the groups that may.",
        ),
        EntryError::NotBuilt => ("not-built", "This release cannot do this yet."),
    };
    why(member, reason, detail)
}

pub(crate) fn told(error: ApplicationError) -> Option<Why> {
    Some(match error {
        ApplicationError::Entry(refusal) => entry(refusal),
        ApplicationError::Declared => why(
            CLIENT_ID,
            "declared",
            "The declared list has this id, and what it says holds. It is changed there and not here.",
        ),
        ApplicationError::Taken => why(CLIENT_ID, "taken", "Another application has this id."),
        ApplicationError::Keyless => why(
            ALG,
            "keyless",
            "No key signs in this algorithm yet. Choose ES256 or RS256. ML-DSA-65 has to be asked for in the declared list first.",
        ),
        ApplicationError::Preparing => Why {
            member: None,
            reason: "keyless",
            detail: "The signing keys are being prepared. Until then no application can be added or used. It can take an hour and a half.",
        },
        _ => return None,
    })
}

fn refusal(error: ApplicationError) -> Response<Vec<u8>> {
    if let Some(why) = told(error) {
        return explained(ProblemType::Application, &why);
    }
    match error {
        ApplicationError::Full => refused(ProblemType::Full),
        ApplicationError::TooLarge => refused(ProblemType::TooLarge),
        ApplicationError::Missing => refused(ProblemType::Missing),
        ApplicationError::Changed => refused(ProblemType::Changed),
        ApplicationError::Unavailable => explained(ProblemType::Unavailable, &UNSURE),
        _ => explained(ProblemType::Server, &UNREADABLE),
    }
}

pub(crate) fn unread(error: ApplicationError) -> Response<Vec<u8>> {
    match error {
        ApplicationError::Unavailable | ApplicationError::Preparing => {
            refused(ProblemType::Unavailable)
        }
        ApplicationError::Changed => refused(ProblemType::Busy),
        error => refusal(error),
    }
}

type Raw<'a> = BTreeMap<String, &'a RawValue>;

const LEAST: &str = r#"{"client_id":"a","redirect_uris":[],"token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256"}"#;

fn misread(posted: &Posted) -> Option<Why> {
    let form: Raw<'_> = serde_json::from_slice(posted.body()).ok()?;
    let sent: Raw<'_> = serde_json::from_str(form.get("application")?.get()).ok()?;
    for name in MEMBERS {
        let Some(value) = sent.get(name) else {
            if REQUIRED.contains(&name) {
                return Some(why(name, "absent", "This has to be given."));
            }
            continue;
        };
        let mut one: Raw<'_> = serde_json::from_str(LEAST).ok()?;
        one.insert(name.to_owned(), value);
        let text = serde_json::to_string(&one).ok()?;
        let read = serde_json::from_str::<ApplicationEntry>(&text);
        if !read.is_ok_and(|one| !one.is_open()) {
            return Some(why(name, "value", wanted(name)));
        }
    }
    let known = |name: &String| MEMBERS.contains(&name.as_str());
    (!sent.keys().all(known)).then_some(Why {
        member: None,
        reason: "unknown",
        detail: "The application has a member that this release does not know.",
    })
}

fn form(posted: &Posted) -> Answer<ApplicationForm> {
    let malformed = || match misread(posted) {
        Some(why) => explained(ProblemType::Application, &why),
        None => refused(ProblemType::Malformed),
    };
    body::<ApplicationForm>(posted)
        .filter(|form| !form.application.is_open())
        .ok_or_else(malformed)
}

fn target(request: &Request<Vec<u8>>) -> Answer<Digest> {
    let path = request.uri().path();
    let named = path
        .strip_suffix("/secret")
        .unwrap_or(path)
        .rsplit('/')
        .next();
    named
        .and_then(|text| Digest::from_b64url(text).ok())
        .ok_or_else(|| refused(ProblemType::Malformed))
}

fn on(id: &Digest, client: Option<&str>) -> On {
    On::one(Kind::Application, id.to_b64url(), client)
}

fn relying(client: &str) -> Answer<()> {
    Relying::parse(client).map(|_| ()).map_err(|_| {
        let id = EntryRefusal {
            member: CLIENT_ID,
            why: EntryError::Value,
        };
        refusal(ApplicationError::Entry(id))
    })
}

fn allowed(deployment: &Deployment, entry: &ApplicationEntry) -> Answer<()> {
    if let Some(member) = entry.insecure() {
        let why = EntryError::Https;
        return Err(refusal(ApplicationError::Entry(EntryRefusal {
            member,
            why,
        })));
    }
    if entry.signs_in_devices() && !deployment.has_device_page() {
        let why = EntryError::NotBuilt;
        let member = DEVICES;
        return Err(refusal(ApplicationError::Entry(EntryRefusal {
            member,
            why,
        })));
    }
    Ok(())
}

pub(crate) async fn all<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let_through(shell, core, request).await?;
        let open = match Applications::open(shell, deployment).await {
            Err(ApplicationError::Preparing) => {
                return Ok(shown(Ok(api::ApplicationList::keyless(deployment))));
            }
            open => open.map_err(unread)?,
        };
        let (version, stored, since) = open.all().await.map_err(unread)?;
        let mut applications: Vec<Applied<'_>> = open.declared().collect();
        applications.extend(stored.into_iter().map(Applied::stored));
        let list = api::ApplicationList {
            version,
            since,
            applications,
            algorithms: open.algorithms(),
            signs_from: open.signs_from(),
            device_grant: deployment.has_device_page(),
            issuer: deployment.issuer(),
        };
        Ok(shown(Ok(list)))
    };
    seen.await.unwrap_or_else(|answer| answer)
}

pub(crate) async fn add<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let added = async {
        let ApplicationForm {
            version,
            application,
        } = form(posted)?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        relying(application.client_id())?;
        let (id, enters) = (application.id(), application.enters());
        let changes = Change::between(None, Some(&application));
        let on = on(&id, Some(application.client_id()));
        let deed = Deed::new(Act::ApplicationAdded, on, changes);
        let act = async {
            allowed(deployment, &application)?;
            let open = Applications::open(shell, deployment).await;
            let open = open.map_err(|error| match error {
                ApplicationError::Preparing => refusal(error),
                error => unread(error),
            })?;
            open.add(version, application).await.map_err(refusal)
        };
        let secret = acting.recorded(deed, act).await?;
        Ok(ApplicationSaved::of(&id, enters, secret.as_ref()))
    };
    shown(added.await)
}

pub(crate) async fn replace<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let replaced = async {
        let id = target(posted.request())?;
        let ApplicationForm {
            version,
            application,
        } = form(posted)?;
        let version = version.ok_or_else(|| refused(ProblemType::Malformed))?;
        if application.id() != id {
            let fixed = why(
                CLIENT_ID,
                "fixed",
                "The id of an application cannot be changed. Remove it and add another.",
            );
            return Err(explained(ProblemType::Application, &fixed));
        }
        let acting = Acting::admin(shell, core, posted.request()).await?;
        relying(application.client_id())?;
        let enters = application.enters();
        let on = on(&id, Some(application.client_id()));
        let seen = settled(opened(shell, deployment, &id).await)?;
        let was = seen.as_ref().ok().and_then(|(_, was)| was.entry.as_ref());
        let changes = match was {
            Some(was) => Change::between(Some(was), Some(&application)),
            None => Vec::new(),
        };
        let deed = Deed::new(Act::ApplicationChanged, on, changes);
        let act = async {
            allowed(deployment, &application)?;
            let (open, _) = seen?;
            open.replace(version, application).await.map_err(refusal)
        };
        let secret = acting.recorded(deed, act).await?;
        Ok(ApplicationSaved::of(&id, enters, secret.as_ref()))
    };
    shown(replaced.await)
}

fn undeclared<S: Shell>(open: &Applications<'_, S>, id: &Digest) -> Answer<()> {
    if open.declares(id) {
        return Err(refusal(ApplicationError::Declared));
    }
    Ok(())
}

/// An application as it is before an act on it.
async fn opened<'a, S: Shell>(
    shell: &'a S,
    deployment: &'a Deployment,
    id: &Digest,
) -> Answer<(Applications<'a, S>, Application)> {
    let open = Applications::open(shell, deployment)
        .await
        .map_err(unread)?;
    undeclared(&open, id)?;
    let (_, stored, _) = open.all().await.map_err(unread)?;
    let one = stored.into_iter().find(|one| one.id == *id);
    let one = one.ok_or_else(|| refused(ProblemType::Missing))?;
    Ok((open, one))
}

pub(crate) async fn renew<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let renewed = async {
        let id = target(posted.request())?;
        let form = read::<api::ApplicationVersion>(posted)?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(opened(shell, deployment, &id).await)?;
        let was = seen.as_ref().ok().and_then(|(_, was)| was.entry.as_ref());
        let on = on(&id, was.map(ApplicationEntry::client_id));
        let deed = Deed::new(Act::SecretRenewed, on, Vec::new());
        let act = async {
            let (open, _) = seen?;
            let secret = open.renew(form.version, &id).await;
            secret.map_err(|error| match error {
                ApplicationError::Entry(EntryRefusal {
                    member: SECRET,
                    why: EntryError::Secret,
                }) => explained(
                    ProblemType::Application,
                    &why(METHOD, "public", "This application has no secret to renew."),
                ),
                ApplicationError::Server => explained(ProblemType::Server, &Why::of(error)),
                error => refusal(error),
            })
        };
        let secret = acting.recorded(deed, act).await?;
        Ok(api::ApplicationRenewed::of(&secret))
    };
    shown(renewed.await)
}

fn read<T: DeserializeOwned>(posted: &Posted) -> Answer<T> {
    body(posted).ok_or_else(|| refused(ProblemType::Malformed))
}

pub(crate) async fn remove<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let removed = async {
        let id = target(posted.request())?;
        let version = against(posted.request())?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let seen = settled(opened(shell, deployment, &id).await)?;
        let was = seen.as_ref().ok().and_then(|(_, was)| was.entry.as_ref());
        let on = on(&id, was.map(ApplicationEntry::client_id));
        let deed = Deed::new(Act::ApplicationRemoved, on, Vec::new());
        let act = async {
            let (open, _) = seen?;
            open.remove(version, &id).await.map_err(refusal)
        };
        acting.recorded(deed, act).await
    };
    match removed.await {
        Ok(_) => bare(StatusCode::NO_CONTENT, true),
        Err(answer) => answer,
    }
}
