use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use ident_base::{Secret, Slot, UnixTime};
use serde::Serialize;

use crate::client::{owner, registered};
use crate::error::ErrorCode;
use crate::form::{Form, form_encoded};
use crate::provider::Provider;
use crate::record::{AccessRecord, ClientRecord, Key, Record};
use crate::respond;
use crate::scope_claims::ScopeClaims;
use crate::step::{Load, Next, Outcome, Step};
use crate::token::deny;

const SCHEME: &str = "Bearer";
const PARAMETER: &str = "access_token";
const SCOPE: &str = "openid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    NoCredentials,
    InvalidRequest,
    InvalidToken,
    InsufficientScope,
}

impl Refusal {
    const fn parts(self) -> (StatusCode, &'static str) {
        match self {
            Self::NoCredentials => (StatusCode::UNAUTHORIZED, r#"Bearer realm="userinfo""#),
            Self::InvalidRequest => (StatusCode::BAD_REQUEST, r#"Bearer error="invalid_request""#),
            Self::InvalidToken => (StatusCode::UNAUTHORIZED, r#"Bearer error="invalid_token""#),
            Self::InsufficientScope => (
                StatusCode::FORBIDDEN,
                r#"Bearer error="insufficient_scope", scope="openid""#,
            ),
        }
    }

    fn response(self) -> Response<Vec<u8>> {
        let (status, challenge) = self.parts();
        let mut response = Response::new(Vec::new());
        *response.status_mut() = status;
        let headers = response.headers_mut();
        headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static(challenge));
        respond::uncached(headers);
        response
    }

    fn done(self) -> Next {
        Next::Done(Outcome::Respond(self.response()))
    }
}

#[derive(Serialize)]
struct Claims<'a> {
    sub: &'a str,
    #[serde(flatten)]
    account: ScopeClaims,
}

impl<'a> Claims<'a> {
    fn of(access: &'a AccessRecord, client: &ClientRecord) -> Self {
        Self {
            sub: access.sub.as_str(),
            account: ScopeClaims::of(&access.scopes, &access.profile, client.role_claim()),
        }
    }
}

fn b64token(text: &str) -> bool {
    let body = text.trim_end_matches('=');
    !body.is_empty()
        && body.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn header_token(request: &Request<Vec<u8>>) -> Result<Option<String>, Refusal> {
    let mut values = request.headers().get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Refusal::InvalidRequest);
    }
    let text = value.to_str().map_err(|_| Refusal::InvalidRequest)?;
    let (scheme, rest) = text.split_once(' ').unwrap_or((text, ""));
    if !scheme.eq_ignore_ascii_case(SCHEME) {
        return Ok(None);
    }
    Ok(Some(rest.trim_start_matches(' ').to_owned()))
}

fn parameter(bytes: &[u8]) -> Result<Option<String>, Refusal> {
    let form = Form::parse(bytes).map_err(|_| Refusal::InvalidRequest)?;
    let mut values = form.values(PARAMETER);
    match (values.next(), values.next()) {
        (_, Some(_)) => Err(Refusal::InvalidRequest),
        (value, None) => Ok(value.map(str::to_owned)),
    }
}

fn body_token(request: &Request<Vec<u8>>) -> Result<Option<String>, Refusal> {
    if request.method() == Method::POST && form_encoded(request) {
        parameter(request.body())
    } else {
        Ok(None)
    }
}

fn key_of(request: &Request<Vec<u8>>) -> Result<Key, Refusal> {
    if !matches!(*request.method(), Method::GET | Method::POST) {
        return Err(Refusal::InvalidRequest);
    }
    let query = request.uri().query().unwrap_or_default();
    if parameter(query.as_bytes())?.is_some() {
        return Err(Refusal::InvalidRequest);
    }
    let token = match (header_token(request)?, body_token(request)?) {
        (Some(_), Some(_)) => return Err(Refusal::InvalidRequest),
        (Some(token), None) | (None, Some(token)) => token,
        (None, None) => return Err(Refusal::NoCredentials),
    };
    if !b64token(&token) {
        return Err(Refusal::InvalidRequest);
    }
    let secret = Secret::<32>::from_b64url(&token).map_err(|_| Refusal::InvalidToken)?;
    Ok(Key::Access(secret.digest()))
}

fn answer(access: &AccessRecord, now: UnixTime) -> Next {
    if access.expires <= now {
        return Refusal::InvalidToken.done();
    }
    if !access.scopes.has(SCOPE) {
        return Refusal::InsufficientScope.done();
    }
    let client = Key::Client(access.client);
    let access = access.clone();
    Next::Load(Load::new(vec![client], move |rows, _| {
        match registered(rows, &client) {
            Ok(Some((_, stored)))
                if owner(&access.client, stored.incarnation.as_ref()) == access.owner =>
            {
                serve(&access, stored)
            }
            Ok(_) => Refusal::InvalidToken.done(),
            Err(code) => deny(code),
        }
    }))
}

fn serve(access: &AccessRecord, client: &ClientRecord) -> Next {
    match respond::serialized(&Claims::of(access, client)) {
        Ok(body) => Next::Done(Outcome::Respond(respond::json(StatusCode::OK, body))),
        Err(failure) => Next::Done(Outcome::Respond(failure)),
    }
}

fn decide(slot: Option<Slot<'_, Record>>, now: UnixTime) -> Next {
    match slot {
        Some(Slot::Absent) => Refusal::InvalidToken.done(),
        Some(Slot::Row(row)) => match row.record() {
            Record::Access(access) => answer(access, now),
            _ => deny(ErrorCode::ServerError),
        },
        _ => deny(ErrorCode::ServerError),
    }
}

impl Provider {
    /// OpenID Connect Core 5.3, RFC 6750.
    pub fn userinfo(&self, request: &Request<Vec<u8>>, now: UnixTime) -> Step {
        match key_of(request) {
            Ok(key) => Step::Load(Load::new(vec![key], move |rows, _| {
                decide(rows.get(&key), now)
            })),
            Err(refusal) => Step::Done(Outcome::Respond(refusal.response())),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use ident_base::{Row, Rows, Slot, UnixTime, Version};

    use super::decide;
    use crate::client::client_digest;
    use crate::error::ErrorCode;
    use crate::fixture::{Result, Rig, Shape, answered, profile, shape};
    use crate::names::{ClientId, Scopes, Subject};
    use crate::record::{AccessRecord, ConsentRecord, Key, Record, Refresh};
    use crate::step::{Next, Step};

    const CLIENT: &str = "pub";

    fn access(scopes: &str, expires: u64) -> Result<Row<Record>> {
        Ok(Row::new(
            Record::Access(AccessRecord {
                client: client_digest(&ClientId::parse(CLIENT)?),
                owner: client_digest(&ClientId::parse(CLIENT)?),
                sub: Subject::parse("alice")?,
                scopes: Scopes::parse(scopes)?,
                profile: profile()?,
                expires: UnixTime::new(expires),
            }),
            Version::new(1),
        ))
    }

    fn registered() -> Result<(Rig, Row<Record>)> {
        let mut rig = Rig::new()?;
        rig.client(CLIENT, None, Refresh::Denied)?;
        let record = rig.rows().remove(&client_key()?).ok_or("no client")?;
        Ok((rig, Row::new(record, Version::new(1))))
    }

    fn client_key() -> Result<Key> {
        Ok(crate::client::client_key(&ClientId::parse(CLIENT)?))
    }

    fn holding(client: &Row<Record>) -> Result<Rows<Key, Record>> {
        let mut rows = Rows::new();
        rows.insert(client_key()?, Some(client.clone()));
        Ok(rows)
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_owned(), value.to_owned())
    }

    fn challenged(status: StatusCode, challenge: &str) -> Shape {
        (
            status,
            vec![
                pair("cache-control", "no-store"),
                pair("pragma", "no-cache"),
                pair("www-authenticate", challenge),
            ],
            Vec::new(),
        )
    }

    fn invalid_token() -> Shape {
        challenged(StatusCode::UNAUTHORIZED, r#"Bearer error="invalid_token""#)
    }

    fn server_error() -> Shape {
        shape(&ErrorCode::ServerError.response())
    }

    fn finished(next: Next, rig: &mut Rig, rows: Rows<Key, Record>) -> Result<Shape> {
        answered(match next {
            Next::Done(outcome) => Step::Done(outcome),
            Next::Load(load) => load.resume(rows, &mut rig.entropy),
            _ => return Err("neither an answer nor a load".into()),
        })
    }

    #[test]
    fn a_token_without_the_openid_scope_is_insufficient_scope() -> Result {
        let (mut rig, client) = registered()?;
        let row = access("email profile", 1_000)?;
        let next = decide(Some(Slot::Row(&row)), UnixTime::new(0));
        assert_eq!(
            finished(next, &mut rig, holding(&client)?)?,
            challenged(
                StatusCode::FORBIDDEN,
                r#"Bearer error="insufficient_scope", scope="openid""#
            )
        );
        let expired = access("email", 5)?;
        let next = decide(Some(Slot::Row(&expired)), UnixTime::new(5));
        assert_eq!(
            finished(next, &mut rig, holding(&client)?)?,
            invalid_token(),
            "expiry is judged first"
        );
        Ok(())
    }

    #[test]
    fn a_row_that_is_absent_corrupt_unloaded_or_of_another_kind_is_what_the_endpoint_says() -> Result
    {
        let (mut rig, client) = registered()?;
        let other = Row::new(
            Record::Consent(ConsentRecord {
                owner: ident_base::Digest::from_bytes([1; 32]),
                scopes: Scopes::parse("openid")?,
                offline: false,
                expires: UnixTime::new(5),
            }),
            Version::new(1),
        );
        let next = decide(Some(Slot::Absent), UnixTime::new(0));
        assert_eq!(
            finished(next, &mut rig, holding(&client)?)?,
            invalid_token()
        );
        for slot in [None, Some(Slot::Corrupt), Some(Slot::Row(&other))] {
            let next = decide(slot, UnixTime::new(0));
            assert_eq!(finished(next, &mut rig, holding(&client)?)?, server_error());
        }
        Ok(())
    }

    #[test]
    fn a_token_is_served_only_for_a_client_that_is_still_registered() -> Result {
        let (mut rig, _) = registered()?;
        let row = access("openid", 1_000)?;
        let next = || decide(Some(Slot::Row(&row)), UnixTime::new(0));
        let Next::Load(load) = next() else {
            return Err("not a load".into());
        };
        assert_eq!(load.keys(), [client_key()?]);
        let mut gone = Rows::new();
        gone.insert(client_key()?, None);
        let mut corrupt = Rows::new();
        corrupt.corrupt(client_key()?);
        let mut wrong_kind = Rows::new();
        wrong_kind.insert(client_key()?, Some(row.clone()));
        for (rows, want) in [
            (gone, invalid_token()),
            (corrupt, server_error()),
            (Rows::new(), server_error()),
            (wrong_kind, server_error()),
        ] {
            assert_eq!(finished(next(), &mut rig, rows)?, want);
        }
        Ok(())
    }
}
