use std::collections::BTreeMap;

use http::{Request, Response, StatusCode};
use ident_accounts::{ApplicationAction, Core, Relying, SessionToken};
use ident_base::Digest;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;

use crate::api::{ApplicationForm, ApplicationSaved, Applied, Why};
use crate::applications::name_of;
use crate::authorize::bare;
use crate::client::{ALG, CLIENT_ID, DEVICES, MEMBERS, METHOD, REQUIRED, SECRET};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::{explained, refused};
use crate::services::{Answer, against, let_through, shown};
use crate::sessions::asked;
use crate::{
    ApplicationEntry, ApplicationError, Applications, Deployment, EntryError, EntryRefusal,
    ProblemType, Shell, api,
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

fn unread(error: ApplicationError) -> Response<Vec<u8>> {
    match error {
        ApplicationError::Unavailable => refused(ProblemType::Unavailable),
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
        let Ok(_) = serde_json::from_str::<ApplicationEntry>(&text) else {
            return Some(why(name, "value", wanted(name)));
        };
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
    body::<ApplicationForm>(posted).ok_or_else(malformed)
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

async fn recorded<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
    client: &str,
    action: ApplicationAction,
) -> Answer<()> {
    let client = Relying::parse(client).map_err(|_| {
        let id = EntryRefusal {
            member: CLIENT_ID,
            why: EntryError::Value,
        };
        refusal(ApplicationError::Entry(id))
    })?;
    let step = |token: &SessionToken, now| core.application_change(token, &client, action, now);
    asked(shell, posted.request(), step).await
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
        let open = Applications::open(shell, deployment)
            .await
            .map_err(unread)?;
        let (version, stored) = open.all().await.map_err(unread)?;
        let mut applications: Vec<Applied<'_>> = open.declared().collect();
        applications.extend(stored.into_iter().map(Applied::stored));
        let list = api::ApplicationList {
            version,
            applications,
            algorithms: open.algorithms(),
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
        let action = ApplicationAction::Added;
        recorded(shell, core, posted, application.client_id(), action).await?;
        allowed(deployment, &application)?;
        let (id, enters) = (application.id(), application.enters());
        let open = Applications::open(shell, deployment)
            .await
            .map_err(unread)?;
        let secret = open.add(version, application).await.map_err(refusal)?;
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
        let action = ApplicationAction::Changed;
        recorded(shell, core, posted, application.client_id(), action).await?;
        allowed(deployment, &application)?;
        let enters = application.enters();
        let open = Applications::open(shell, deployment)
            .await
            .map_err(unread)?;
        undeclared(&open, &id)?;
        let secret = open.replace(version, application).await.map_err(refusal)?;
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

async fn opened<'a, S: Shell>(
    shell: &'a S,
    core: &Core,
    deployment: &'a Deployment,
    posted: &Posted,
    id: &Digest,
    action: ApplicationAction,
) -> Answer<Applications<'a, S>> {
    let_through(shell, core, posted.request()).await?;
    let open = Applications::open(shell, deployment)
        .await
        .map_err(unread)?;
    undeclared(&open, id)?;
    let (_, stored) = open.all().await.map_err(unread)?;
    let one = stored.iter().find(|one| one.id == *id);
    let name = one
        .map(name_of)
        .ok_or_else(|| refused(ProblemType::Missing))?;
    recorded(shell, core, posted, &name, action).await?;
    Ok(open)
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
        let action = ApplicationAction::SecretRenewed;
        let open = opened(shell, core, deployment, posted, &id, action).await?;
        let secret = open.renew(form.version, &id).await;
        let secret = secret.map_err(|error| match error {
            ApplicationError::Entry(EntryRefusal {
                member: SECRET,
                why: EntryError::Secret,
            }) => explained(
                ProblemType::Application,
                &why(METHOD, "public", "This application has no secret to renew."),
            ),
            ApplicationError::Server => explained(ProblemType::Server, &Why::of(error)),
            error => refusal(error),
        })?;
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
        let action = ApplicationAction::Removed;
        let open = opened(shell, core, deployment, posted, &id, action).await?;
        open.remove(version, &id).await.map_err(refusal)
    };
    match removed.await {
        Ok(_) => bare(StatusCode::NO_CONTENT, true),
        Err(answer) => answer,
    }
}
