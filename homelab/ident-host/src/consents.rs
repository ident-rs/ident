use http::{Request, Response, StatusCode};
use ident_accounts::{AccountId, Core};
use ident_base::{Digest, Effect, MAX_LOAD_KEYS, SecretBytes, Slot};
use ident_oidc_provider::{ClientId, Closed, Key, Name, NeedConsent, Record, ResourceId, Ticket};

use crate::applications::{ApplicationError, Asks, asks};
use crate::authorize::{bare, unavailable};
use crate::client::Clients;
use crate::consent::{Spelt, Stored, Withdrawal, spell, withdraw};
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::holder;
use crate::start::offered;
use crate::{Page, ProblemType, Shell, api, rpc};

const ATTEMPTS: u8 = 3;

pub(crate) fn spelt(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match spell(byte) {
            Spelt::Plain(byte) => out.push(char::from(byte)),
            Spelt::Escaped(high, low) => {
                out.push('%');
                out.push(char::from(high));
                out.push(char::from(low));
            }
        }
    }
    out
}

pub(crate) fn called(name: Option<&Name>) -> String {
    name.map_or_else(String::new, |name| {
        format!("&client_name={}", spelt(name.as_str()))
    })
}

fn page(ticket: &Ticket, client: &ClientId, name: Option<&Name>) -> String {
    format!(
        "{}#ticket={}&client_id={}{}",
        Page::Consent.path(),
        ticket.as_str(),
        spelt(client.as_str()),
        called(name),
    )
}

pub(crate) fn closed(who: &Closed) -> String {
    page(who.ticket(), who.client(), who.client_name())
}

/// Whether the name of the client that asks is also that of another, or that cannot be read.
async fn alike<S: Shell>(shell: &S, clients: &Clients, need: &NeedConsent) -> bool {
    let Some(name) = need.client_name() else {
        return false;
    };
    let Ok(all) = asks(shell, clients).await else {
        return true;
    };
    let plain = |text: &str| -> String {
        let letters = text.chars().filter(|letter| letter.is_alphanumeric());
        letters.flat_map(char::to_lowercase).collect()
    };
    let name = plain(name.as_str());
    all.iter()
        .filter(|one| one.client != *need.client())
        .any(|one| plain(one.name.as_deref().unwrap_or(one.client.as_str())) == name)
}

pub(crate) async fn address<S: Shell>(shell: &S, clients: &Clients, need: &NeedConsent) -> String {
    let scopes: Vec<&str> = need.scopes().iter().map(|scope| scope.as_str()).collect();
    let mut to = page(need.ticket(), need.client(), need.client_name());
    if alike(shell, clients, need).await {
        to.push_str("&alike=yes");
    }
    to.push_str("&scope=");
    to.push_str(&spelt(&scopes.join(" ")));
    if let Some(resource) = need.resource() {
        to.push_str("&resource=");
        to.push_str(&spelt(resource.as_str()));
    }
    if !need.rememberable() {
        to.push_str("&remember=no");
    }
    to
}

fn name(account: &AccountId, client: &ClientId, resource: Option<&ResourceId>) -> Digest {
    let mut name = format!("{account}\0{}", client.as_str());
    if let Some(resource) = resource {
        name.push('\0');
        name.push_str(resource.as_str());
    }
    SecretBytes::new(name.into_bytes()).digest()
}

pub(crate) async fn consents<S: Shell>(
    shell: &S,
    core: &Core,
    clients: &Clients,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let now = shell.now();
    let account = match holder(shell, core, request, now, &mut shell.entropy()).await {
        Ok(session) => session.account().clone(),
        Err(answer) => return answer,
    };
    let asks = match asks(shell, clients).await {
        Ok(asks) => asks,
        Err(error) => return unread(error),
    };
    let asked: Vec<_> = asks
        .iter()
        .map(|one| (name(&account, &one.client, one.resource.as_ref()), one))
        .collect();
    let mut kept = Vec::new();
    for part in asked.chunks(MAX_LOAD_KEYS) {
        let keys: Vec<Key> = part.iter().map(|(id, _)| Key::Consent(*id)).collect();
        let rows = match rpc::provider_load(shell, &keys, now).await {
            Ok(rows) => rows,
            Err(failed) => return rpc::lost_to(&failed),
        };
        for (id, one) in part {
            match rows.get(&Key::Consent(*id)) {
                Some(Slot::Absent) => {}
                Some(Slot::Row(row)) => {
                    let (Record::Consent(consent), Some(expires)) =
                        (row.record(), row.record().expiry())
                    else {
                        return refused(ProblemType::Server);
                    };
                    if !consent.given_to(&one.client, one.incarnation.as_ref()) {
                        continue;
                    }
                    kept.push(api::KeptConsent {
                        id: id.to_b64url(),
                        client_id: one.client.as_str().to_owned(),
                        client_name: one.name.clone(),
                        resource: one
                            .resource
                            .as_ref()
                            .map(|resource| resource.as_str().to_owned()),
                        expires: expires.secs(),
                    });
                }
                _ => return refused(ProblemType::Server),
            }
        }
    }
    let body = api::Consents { consents: kept };
    offered(serde_json::to_vec(&body).ok(), None)
}

fn unread(error: ApplicationError) -> Response<Vec<u8>> {
    match error {
        ApplicationError::Unavailable | ApplicationError::Changed => unavailable(),
        _ => refused(ProblemType::Server),
    }
}

pub(crate) async fn revoke<S: Shell>(
    shell: &S,
    core: &Core,
    clients: &Clients,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let named = posted.request().uri().path().rsplit('/').next();
    let Some(id) = named.and_then(|text| Digest::from_b64url(text).ok()) else {
        return refused(ProblemType::Malformed);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let account = match holder(shell, core, posted.request(), now, &mut e).await {
        Ok(session) => session.account().clone(),
        Err(answer) => return answer,
    };
    let asks = match asks(shell, clients).await {
        Ok(asks) => asks,
        Err(error) => return unread(error),
    };
    let named = |one: &&Asks| name(&account, &one.client, one.resource.as_ref()) == id;
    let Some(one) = asks.iter().find(named) else {
        return refused(ProblemType::Missing);
    };
    let key = Key::Consent(id);
    for _ in 0..ATTEMPTS {
        let rows = match rpc::provider_load(shell, &[key], now).await {
            Ok(rows) => rows,
            Err(failed) => return rpc::lost_to(&failed),
        };
        let (stored, row) = match rows.get(&key) {
            Some(Slot::Absent) => (Stored::Nothing, None),
            Some(Slot::Row(row)) => match row.record() {
                Record::Consent(consent)
                    if consent.given_to(&one.client, one.incarnation.as_ref()) =>
                {
                    (Stored::Consent, Some(row))
                }
                Record::Consent(_) => (Stored::Nothing, None),
                _ => (Stored::Other, None),
            },
            _ => (Stored::Other, None),
        };
        let effect = match (withdraw(stored), row) {
            (Withdrawal::Delete, Some(row)) => Effect::deleted(&mut e, key, row),
            (Withdrawal::Missing, _) => return refused(ProblemType::Missing),
            _ => return refused(ProblemType::Server),
        };
        match rpc::provider_apply(shell, &effect, now).await {
            Ok(Ok(_)) => return bare(StatusCode::NO_CONTENT, true),
            Ok(Err(_)) => {}
            Err(failed) => return rpc::lost_to(&failed),
        }
    }
    refused(ProblemType::Busy)
}
