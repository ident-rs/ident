use core::fmt;

use http::{Request, Response, StatusCode};
use ident_base::{Rows, UnixTime};

use crate::authorize::{Authn, form, state};
use crate::client::{client_key, registered};
use crate::hint::{self, Issued};
use crate::interaction::Browser;
use crate::logout_decide::{Hint, Known, known, names, returns};
use crate::names::{ClientId, Opaque};
use crate::profile::Name;
use crate::provider::Provider;
use crate::record::{ClientRecord, Key, Record};
use crate::respond::{self, Refused};
use crate::step::{Load, Next, Outcome, Step};

#[must_use]
pub struct EndSession {
    response: Response<Vec<u8>>,
}

impl EndSession {
    /// The answer, to be sent once the session has ended.
    pub fn into_response(self) -> Response<Vec<u8>> {
        self.response
    }
}

impl fmt::Debug for EndSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndSession").finish_non_exhaustive()
    }
}

#[derive(Debug)]
#[must_use]
pub struct NeedLogout {
    client: Option<Box<(ClientId, Option<Name>)>>,
    end: EndSession,
}

impl NeedLogout {
    pub fn client(&self) -> Option<&ClientId> {
        self.client.as_ref().map(|client| &client.0)
    }

    pub fn client_name(&self) -> Option<&Name> {
        self.client.as_ref()?.1.as_ref()
    }

    /// To be done once the person has said yes.
    pub fn confirmed(self) -> EndSession {
        self.end
    }
}

struct Asked {
    client: ClientId,
    hint: Option<Issued>,
    back: Option<String>,
    state: Option<Opaque>,
}

impl Provider {
    /// OpenID Connect RP-Initiated Logout 1.0, 2 to 4. It ends no session.
    pub fn end_session(
        &self,
        request: &Request<Vec<u8>>,
        browser: &Browser,
        now: UnixTime,
    ) -> Step {
        match self.asked(request, now) {
            None => Step::Done(Outcome::Respond(respond::page(Refused::Logout))),
            Some(None) => Step::Done(ask(None, respond::signed_out())),
            Some(Some(asked)) => {
                let (key, login) = (client_key(&asked.client), browser.authn_at(now));
                Step::Load(Load::new(vec![key], move |rows, _| {
                    Next::Done(decide(&asked, login.as_ref(), &key, rows))
                }))
            }
        }
    }

    fn asked(&self, request: &Request<Vec<u8>>, now: UnixTime) -> Option<Option<Asked>> {
        let form = form(request)?;
        let id = form.get("client_id").ok()?.map(ClientId::parse);
        let id = id.transpose().ok()?;
        let token = form.get("id_token_hint").ok()?;
        let hint = token.and_then(|t| hint::issued(&self.keys, &self.issuer, t, now).ok());
        let back = form.get("post_logout_redirect_uri").ok()?;
        let state = state(&form).ok()?;
        let shown = match (token, &hint) {
            (None, _) => Hint::Absent,
            (Some(_), None) => Hint::Invalid,
            (Some(_), Some(hint)) => Hint::Of(&hint.client),
        };
        let client = match known(id.as_ref(), shown) {
            Known::Differ => return None,
            Known::Nobody => None,
            Known::Client(client) => Some(client.clone()),
        };
        Some(client.map(|client| Asked {
            client,
            hint,
            back: back.map(str::to_owned),
            state,
        }))
    }
}

fn decide(asked: &Asked, login: Option<&Authn>, key: &Key, rows: &Rows<Key, Record>) -> Outcome {
    let client = match registered(rows, key) {
        Ok(Some((_, client))) => client,
        Ok(None) => return ask(None, respond::signed_out()),
        Err(code) => return Outcome::Respond(code.response()),
    };
    let response = after(asked, client);
    let own = asked.hint.as_ref().zip(login).is_some_and(|(hint, login)| {
        let (sub, .., session) = login;
        names(
            (
                hint.sub.as_str().as_bytes(),
                hint.sid.as_deref().map(str::as_bytes),
            ),
            (
                sub.as_str().as_bytes(),
                session.as_ref().map(|s| s.sid.as_str().as_bytes()),
            ),
        )
    });
    if own {
        Outcome::EndSession(EndSession { response })
    } else {
        ask(
            Some(Box::new((asked.client.clone(), client.name().cloned()))),
            response,
        )
    }
}

fn after(asked: &Asked, client: &ClientRecord) -> Response<Vec<u8>> {
    let uris: Vec<&[u8]> = client
        .logout_uris
        .iter()
        .map(|uri| uri.as_str().as_bytes())
        .collect();
    match asked
        .back
        .as_ref()
        .and_then(|back| returns(back.as_bytes(), &uris))
        .and_then(|i| client.logout_uris.get(i))
    {
        Some(uri) => {
            let state = asked.state.as_ref().map(|state| ("state", state.as_str()));
            respond::redirect(StatusCode::SEE_OTHER, uri, state.as_slice())
        }
        None => respond::signed_out(),
    }
}

const fn ask(
    client: Option<Box<(ClientId, Option<Name>)>>,
    response: Response<Vec<u8>>,
) -> Outcome {
    Outcome::NeedLogout(NeedLogout {
        client,
        end: EndSession { response },
    })
}
