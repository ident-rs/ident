use core::fmt;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    reached: Reached,
    status: u16,
    problem: Option<ProblemType>,
}

impl Event {
    pub(crate) const fn new(reached: Reached, status: u16, problem: Option<ProblemType>) -> Self {
        Self {
            reached,
            status,
            problem,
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

    pub fn line(&self) -> String {
        let Self {
            reached, status, ..
        } = self;
        let problem = self.problem.map_or_else(
            || "null".to_owned(),
            |kind| format!("\"{PROBLEM_TYPE_PREFIX}{}\"", kind.slug()),
        );
        format!("{{\"route\":\"{reached}\",\"status\":{status},\"problem\":{problem}}}")
    }
}

#[cfg(test)]
mod tests {
    use ident_oidc_provider::Route as ProviderRoute;

    use super::{Event, Reached};
    use crate::{Page, ProblemType, Route, Target};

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
