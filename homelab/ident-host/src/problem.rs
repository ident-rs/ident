use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderValue, Response, StatusCode};
use ident_accounts::Refusal;
use serde::Serialize;

use crate::api::Why;
use crate::authorize::unavailable;
use crate::{Cause, layer};

pub const PROBLEM_JSON: &str = "application/problem+json";

pub const PROBLEM_TYPE_PREFIX: &str = "https://ident.rs/problem/";

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProblemType {
    Anonymous,
    StepUp,
    Forbidden,
    Rejected,
    Cookieless,
    Gone,
    LastMethod,
    LastAdmin,
    Taken,
    Breached,
    Unavailable,
    Missing,
    Full,
    Busy,
    Changed,
    Origin,
    Limited,
    Malformed,
    TooLarge,
    Application,
    Group,
    MediaType,
    Method,
    Server,
}

impl ProblemType {
    pub const fn slug(self) -> &'static str {
        self.row().0
    }

    pub const fn status(self) -> u16 {
        self.row().1
    }

    pub const fn title(self) -> &'static str {
        self.row().2
    }

    const fn row(self) -> (&'static str, u16, &'static str) {
        match self {
            Self::Anonymous => ("anonymous", 403, "Sign in to continue"),
            Self::StepUp => ("step-up", 403, "Confirm your sign-in to continue"),
            Self::Forbidden => ("forbidden", 403, "Not allowed"),
            Self::Rejected => ("rejected", 400, "The request was rejected"),
            Self::Cookieless => ("cookieless", 400, "The browser sent no cookie"),
            Self::Gone => ("gone", 410, "No longer available"),
            Self::LastMethod => (
                "last-method",
                409,
                "The last sign-in method cannot be removed",
            ),
            Self::LastAdmin => (
                "last-admin",
                409,
                "The last administrator cannot be removed",
            ),
            Self::Taken => ("taken", 409, "Already in use"),
            Self::Breached => ("breached", 422, "The password appears in a known breach"),
            Self::Unavailable => ("unavailable", 503, "Temporarily unavailable"),
            Self::Missing => ("missing", 404, "Not found"),
            Self::Full => ("full", 409, "The limit is reached"),
            Self::Busy => ("busy", 503, "Busy, try again"),
            Self::Changed => ("changed", 409, "Changed in the meantime"),
            Self::Origin => ("origin", 403, "The request came from another origin"),
            Self::Limited => ("limited", 429, "Too many requests"),
            Self::Malformed => ("malformed", 400, "The request could not be read"),
            Self::TooLarge => ("too-large", 413, "The request is too large"),
            Self::Application => ("application", 422, "The application was refused"),
            Self::Group => ("group", 422, "The group was refused"),
            Self::MediaType => ("media-type", 415, "The request is not JSON"),
            Self::Method => ("method", 405, "The method is not allowed"),
            Self::Server => ("server", 500, "Server error"),
        }
    }

    pub const fn of(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Anonymous => Self::Anonymous,
            Refusal::StepUp | Refusal::NoPasskey => Self::StepUp,
            Refusal::Forbidden => Self::Forbidden,
            Refusal::Rejected => Self::Rejected,
            Refusal::Gone => Self::Gone,
            Refusal::LastMethod => Self::LastMethod,
            Refusal::LastAdmin => Self::LastAdmin,
            Refusal::Taken => Self::Taken,
            Refusal::Breached => Self::Breached,
            Refusal::Unchecked | Refusal::Unavailable => Self::Unavailable,
            Refusal::Missing => Self::Missing,
            Refusal::Full => Self::Full,
            Refusal::Busy => Self::Busy,
            Refusal::Changed => Self::Changed,
            _ => Self::Server,
        }
    }
}

/// A problem document (RFC 9457).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem(ProblemType);

impl Problem {
    pub const fn new(kind: ProblemType) -> Self {
        Self(kind)
    }

    pub fn body(&self) -> Vec<u8> {
        format!(
            "{{\"type\":\"{}{}\",\"title\":\"{}\",\"status\":{}}}",
            PROBLEM_TYPE_PREFIX,
            self.0.slug(),
            self.0.title(),
            self.0.status()
        )
        .into_bytes()
    }

    pub const fn kind(&self) -> ProblemType {
        self.0
    }
}

#[track_caller]
pub(crate) fn explained<W: Serialize>(kind: ProblemType, why: &W) -> Response<Vec<u8>> {
    explained_with(kind, kind.title(), why)
}

#[track_caller]
fn explained_with<W: Serialize>(
    kind: ProblemType,
    title: &'static str,
    why: &W,
) -> Response<Vec<u8>> {
    #[derive(Serialize)]
    struct Explained<'a, W> {
        r#type: String,
        title: &'static str,
        status: u16,
        #[serde(flatten)]
        why: &'a W,
    }
    let explained = Explained {
        r#type: format!("{PROBLEM_TYPE_PREFIX}{}", kind.slug()),
        title,
        status: kind.status(),
        why,
    };
    let mut response = refused(kind);
    if let Ok(body) = serde_json::to_vec(&explained) {
        *response.body_mut() = body;
    }
    response
}

#[track_caller]
pub(crate) fn refused(kind: ProblemType) -> Response<Vec<u8>> {
    let Ok(status) = StatusCode::from_u16(kind.status()) else {
        return unavailable();
    };
    let mut response = Response::new(Problem::new(kind).body());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(seconds) = layer::retry_after(kind) {
        headers.insert(RETRY_AFTER, HeaderValue::from(seconds));
    }
    response.extensions_mut().insert(kind);
    if matches!(kind, ProblemType::Server | ProblemType::Unavailable) {
        response.extensions_mut().insert(Cause::here());
    }
    response
}

pub(crate) fn refusing(refusal: Refusal) -> Response<Vec<u8>> {
    match refusal {
        Refusal::NoPasskey => passkey_wanted("Confirm with a passkey to change a role."),
        Refusal::Unchecked => explained(
            ProblemType::Unavailable,
            &Why {
                member: None,
                reason: "unchecked",
                detail: "The password could not be checked against the list of leaked passwords. Try again later.",
            },
        ),
        refusal => refused(ProblemType::of(refusal)),
    }
}

pub(crate) fn application_wants_passkey() -> Response<Vec<u8>> {
    passkey_wanted("This application takes a passkey only.")
}

/// A passkey is asked for where another login was given.
fn passkey_wanted(detail: &'static str) -> Response<Vec<u8>> {
    let why = Why {
        member: None,
        reason: "passkey",
        detail,
    };
    explained_with(ProblemType::StepUp, "Use a passkey to continue", &why)
}

pub(crate) fn limited(window: u32) -> Response<Vec<u8>> {
    let mut response = refused(ProblemType::Limited);
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(window));
    response
}

#[cfg(test)]
mod tests {
    use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
    use ident_accounts::Refusal;

    use super::{Problem, ProblemType, application_wants_passkey, refused, refusing};
    use crate::headers::lines;

    const EACH: [Refusal; 14] = [
        Refusal::Anonymous,
        Refusal::StepUp,
        Refusal::Forbidden,
        Refusal::Rejected,
        Refusal::Gone,
        Refusal::LastMethod,
        Refusal::LastAdmin,
        Refusal::Taken,
        Refusal::Breached,
        Refusal::Unavailable,
        Refusal::Missing,
        Refusal::Full,
        Refusal::Busy,
        Refusal::Changed,
    ];

    #[test]
    fn each_refusal_is_one_problem() {
        for refusal in EACH {
            let kind = ProblemType::of(refusal);
            let got = refused(kind);
            assert_eq!(got.status().as_u16(), kind.status(), "{kind:?}");
            assert_eq!(
                lines(&got, CONTENT_TYPE),
                ["application/problem+json"],
                "{kind:?}"
            );
            assert_eq!(lines(&got, CACHE_CONTROL), ["no-store"], "{kind:?}");
            let wait: &[&str] = if refusal == Refusal::Busy {
                &["1"]
            } else {
                &[]
            };
            assert_eq!(lines(&got, RETRY_AFTER), wait, "{kind:?}");
            assert_eq!(got.headers().len(), 2 + wait.len(), "{kind:?}");
            assert_eq!(got.body(), &Problem::new(kind).body(), "{kind:?}");
        }
    }

    #[test]
    fn a_wanted_passkey_names_a_passkey_in_its_title_and_keeps_step_up_type_and_status() {
        for (got, detail) in [
            (
                application_wants_passkey(),
                "This application takes a passkey only.",
            ),
            (
                refusing(Refusal::NoPasskey),
                "Confirm with a passkey to change a role.",
            ),
        ] {
            assert_eq!(got.status().as_u16(), 403);
            assert_eq!(
                got.body().as_slice(),
                format!(
                    r#"{{"type":"https://ident.rs/problem/step-up","title":"Use a passkey to continue","status":403,"reason":"passkey","detail":"{detail}"}}"#
                )
                .as_bytes()
            );
        }
    }

    #[test]
    fn an_unchecked_password_explains_what_could_not_be_done() {
        let got = refusing(Refusal::Unchecked);
        assert_eq!(got.status().as_u16(), 503);
        assert_eq!(
            got.body().as_slice(),
            br#"{"type":"https://ident.rs/problem/unavailable","title":"Temporarily unavailable","status":503,"reason":"unchecked","detail":"The password could not be checked against the list of leaked passwords. Try again later."}"#
        );
    }
}
