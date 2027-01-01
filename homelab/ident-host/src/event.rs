use core::fmt;
use core::panic::Location;

use http::{HeaderName, HeaderValue, Response};
use ident_base::Entropy;
use ident_oidc_provider::Route as ProviderRoute;

use crate::{API_PREFIX, PROBLEM_TYPE_PREFIX, Page, ProblemType, RESUME_PATH, Route, Target};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reached {
    Api(Route),
    Page(Page),
    Asset,
    Resume,
    Provider(ProviderRoute),
    Method,
    Missing,
    Outside,
    Unserved,
}

impl Reached {
    pub(crate) const fn of(target: &Target) -> Self {
        match target {
            Target::Api(route) => Self::Api(*route),
            Target::Page(page) => Self::Page(*page),
            Target::Resume => Self::Resume,
            Target::Method => Self::Method,
            Target::Missing => Self::Missing,
            Target::Outside => Self::Outside,
        }
    }
}

const fn provider(route: ProviderRoute) -> &'static str {
    match route {
        ProviderRoute::Authorize => "provider authorize",
        ProviderRoute::Token => "provider token",
        ProviderRoute::DeviceAuthorization => "provider device-authorization",
        ProviderRoute::Userinfo => "provider userinfo",
        ProviderRoute::EndSession => "provider end-session",
        ProviderRoute::Metadata => "provider metadata",
        ProviderRoute::AuthorizationServer => "provider authorization-server",
        ProviderRoute::Jwks => "provider jwks",
        ProviderRoute::NotFound => "provider not-found",
        ProviderRoute::TargetTooLong => "provider target-too-long",
        ProviderRoute::BodyTooLarge => "provider body-too-large",
        _ => "provider",
    }
}

impl fmt::Display for Reached {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Api(route) => write!(f, "{} {API_PREFIX}{}", route.method(), route.path()),
            Self::Page(page) => write!(f, "GET {}", page.path()),
            Self::Asset => f.write_str("asset"),
            Self::Resume => write!(f, "POST {RESUME_PATH}"),
            Self::Provider(route) => f.write_str(provider(*route)),
            Self::Method => f.write_str("method"),
            Self::Missing => f.write_str("missing"),
            Self::Outside => f.write_str("outside"),
            Self::Unserved => f.write_str("unserved"),
        }
    }
}

const REQUEST_HEADER: HeaderName = HeaderName::from_static("ident-request");

/// Twelve small letters, made for one request: its answer and its log line carry them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestId([u8; 12]);

impl RequestId {
    pub fn draw(e: &mut impl Entropy) -> Self {
        let letters = core::array::from_fn(|_| {
            let mut byte = [u8::MAX];
            // 234 is 9 times 26, so each letter is as likely as the next.
            while byte[0] >= 234 {
                e.fill(&mut byte);
            }
            b'a' + byte[0] % 26
        });
        Self(letters)
    }

    pub fn onto(self, response: &mut Response<Vec<u8>>) {
        if let Ok(value) = HeaderValue::from_bytes(&self.0) {
            response.headers_mut().insert(REQUEST_HEADER, value);
        }
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&String::from_utf8_lossy(&self.0))
    }
}

/// Why an answer is a 500 or a 503. It holds nothing of the request.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The place in the source that made the answer.
    At(&'static Location<'static>),
    Provider,
    Store(Fault),
}

/// How a call to a store failed, after it was sent again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Frame,
    Store,
    Reply,
}

impl Cause {
    #[track_caller]
    pub(crate) const fn here() -> Self {
        Self::At(Location::caller())
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At(at) => write!(f, "{}:{}", at.file(), at.line()),
            Self::Provider => f.write_str("ident-oidc-provider"),
            Self::Store(Fault::Frame) => f.write_str("store: it was not asked in its form"),
            Self::Store(Fault::Store) => f.write_str("store: it failed"),
            Self::Store(Fault::Reply) => f.write_str("store: no answer that reads"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    reached: Reached,
    status: u16,
    problem: Option<ProblemType>,
    cause: Option<Cause>,
    request: Option<RequestId>,
}

impl Event {
    pub(crate) const fn new(reached: Reached, status: u16, problem: Option<ProblemType>) -> Self {
        Self {
            reached,
            status,
            problem,
            cause: None,
            request: None,
        }
    }

    pub(crate) const fn because(self, cause: Option<Cause>) -> Self {
        Self { cause, ..self }
    }

    #[must_use]
    pub const fn asked(self, request: RequestId) -> Self {
        Self {
            request: Some(request),
            ..self
        }
    }

    pub const fn unserved(status: u16) -> Self {
        Self::new(Reached::Unserved, status, None)
    }

    pub const fn reached(&self) -> Reached {
        self.reached
    }

    pub const fn status(&self) -> u16 {
        self.status
    }

    pub const fn problem(&self) -> Option<ProblemType> {
        self.problem
    }

    pub const fn cause(&self) -> Option<Cause> {
        self.cause
    }

    pub fn line(&self) -> String {
        let Self {
            reached, status, ..
        } = self;
        let problem = self.problem.map_or_else(
            || "null".to_owned(),
            |kind| format!("\"{PROBLEM_TYPE_PREFIX}{}\"", kind.slug()),
        );
        let request = self
            .request
            .map_or_else(String::new, |id| format!("\"request\":\"{id}\","));
        let cause = self
            .cause
            .map_or_else(String::new, |cause| format!(",\"cause\":\"{cause}\""));
        format!(
            "{{{request}\"route\":\"{reached}\",\"status\":{status},\"problem\":{problem}{cause}}}"
        )
    }
}

#[cfg(test)]
mod tests {
    use ident_oidc_provider::Route as ProviderRoute;

    use http::Response;
    use ident_base::Entropy;

    use super::{Cause, Event, Reached, RequestId};
    use crate::{Page, ProblemType, Route, Target};

    struct Counting(u8);

    impl Entropy for Counting {
        fn fill(&mut self, out: &mut [u8]) {
            for byte in out {
                *byte = self.0;
                self.0 = self.0.wrapping_add(1);
            }
        }
    }

    #[test]
    fn a_request_id_is_twelve_letters_and_no_letter_is_likelier() {
        assert_eq!(
            RequestId::draw(&mut Counting(0)).to_string(),
            "abcdefghijkl"
        );
        // 233 is the last byte taken; 234 to 255 are drawn again.
        for (first, id) in [(233, "zabcdefghijk"), (235, "abcdefghijkl")] {
            assert_eq!(RequestId::draw(&mut Counting(first)).to_string(), id);
        }
    }

    #[test]
    fn the_answer_and_the_line_carry_the_same_id() {
        let id = RequestId::draw(&mut Counting(0));
        let mut response = Response::new(Vec::new());
        id.onto(&mut response);
        let header = response.headers().get("Ident-Request");
        assert_eq!(
            header.map(http::HeaderValue::as_bytes),
            Some(b"abcdefghijkl".as_slice())
        );
        assert_eq!(
            Event::unserved(503).asked(id).line(),
            r#"{"request":"abcdefghijkl","route":"unserved","status":503,"problem":null}"#
        );
        let failed = Event::new(Reached::Resume, 500, Some(ProblemType::Server));
        assert_eq!(
            failed.because(Some(Cause::Provider)).asked(id).line(),
            r#"{"request":"abcdefghijkl","route":"POST /login/resume","status":500,"problem":"https://ident.rs/problem/server","cause":"ident-oidc-provider"}"#
        );
    }

    #[test]
    fn every_route_has_its_own_fixed_name() {
        for (reached, name) in [
            (
                Reached::of(&Target::Api(Route::SessionRevoke)),
                "DELETE /api/v1/account/sessions/{id}",
            ),
            (Reached::of(&Target::Page(Page::Health)), "GET /health"),
            (Reached::of(&Target::Resume), "POST /login/resume"),
            (Reached::of(&Target::Method), "method"),
            (Reached::of(&Target::Missing), "missing"),
            (Reached::of(&Target::Outside), "outside"),
            (Reached::Asset, "asset"),
            (Reached::Unserved, "unserved"),
            (
                Reached::Provider(ProviderRoute::Authorize),
                "provider authorize",
            ),
            (Reached::Provider(ProviderRoute::Token), "provider token"),
            (
                Reached::Provider(ProviderRoute::DeviceAuthorization),
                "provider device-authorization",
            ),
            (
                Reached::Provider(ProviderRoute::Userinfo),
                "provider userinfo",
            ),
            (
                Reached::Provider(ProviderRoute::EndSession),
                "provider end-session",
            ),
            (
                Reached::Provider(ProviderRoute::Metadata),
                "provider metadata",
            ),
            (Reached::Provider(ProviderRoute::Jwks), "provider jwks"),
            (
                Reached::Provider(ProviderRoute::NotFound),
                "provider not-found",
            ),
            (
                Reached::Provider(ProviderRoute::TargetTooLong),
                "provider target-too-long",
            ),
            (
                Reached::Provider(ProviderRoute::BodyTooLarge),
                "provider body-too-large",
            ),
        ] {
            assert_eq!(reached.to_string(), name);
        }
    }

    #[test]
    fn a_line_is_one_object_of_three_members() {
        let event = Event::new(Reached::Resume, 429, Some(ProblemType::Limited));
        assert_eq!(event.reached(), Reached::Resume);
        assert_eq!(event.status(), 429);
        assert_eq!(event.problem(), Some(ProblemType::Limited));
        assert_eq!(
            event.line(),
            r#"{"route":"POST /login/resume","status":429,"problem":"https://ident.rs/problem/limited"}"#
        );
        assert_eq!(
            Event::unserved(503).line(),
            r#"{"route":"unserved","status":503,"problem":null}"#
        );
    }
}
