use crate::common;

use common::Check;
use ident_accounts::Refusal;
use ident_host::{PROBLEM_JSON, PROBLEM_TYPE_PREFIX, Problem, ProblemType};
use serde::Deserialize;

const TABLE: [(ProblemType, &str, u16, &str); 23] = [
    (
        ProblemType::Anonymous,
        "anonymous",
        403,
        "Sign in to continue",
    ),
    (
        ProblemType::StepUp,
        "step-up",
        403,
        "Confirm your sign-in to continue",
    ),
    (ProblemType::Forbidden, "forbidden", 403, "Not allowed"),
    (
        ProblemType::Rejected,
        "rejected",
        400,
        "The request was rejected",
    ),
    (
        ProblemType::Cookieless,
        "cookieless",
        400,
        "The browser sent no cookie",
    ),
    (ProblemType::Gone, "gone", 410, "No longer available"),
    (
        ProblemType::LastMethod,
        "last-method",
        409,
        "The last sign-in method cannot be removed",
    ),
    (
        ProblemType::LastAdmin,
        "last-admin",
        409,
        "The last administrator cannot be removed",
    ),
    (ProblemType::Taken, "taken", 409, "Already in use"),
    (
        ProblemType::Breached,
        "breached",
        422,
        "The password appears in a known breach",
    ),
    (
        ProblemType::Unavailable,
        "unavailable",
        503,
        "Temporarily unavailable",
    ),
    (ProblemType::Missing, "missing", 404, "Not found"),
    (ProblemType::Full, "full", 409, "The limit is reached"),
    (ProblemType::Busy, "busy", 503, "Busy, try again"),
    (
        ProblemType::Changed,
        "changed",
        409,
        "Changed in the meantime",
    ),
    (
        ProblemType::Origin,
        "origin",
        403,
        "The request came from another origin",
    ),
    (ProblemType::Limited, "limited", 429, "Too many requests"),
    (
        ProblemType::Malformed,
        "malformed",
        400,
        "The request could not be read",
    ),
    (
        ProblemType::TooLarge,
        "too-large",
        413,
        "The request is too large",
    ),
    (
        ProblemType::Application,
        "application",
        422,
        "The application was refused",
    ),
    (
        ProblemType::MediaType,
        "media-type",
        415,
        "The request is not JSON",
    ),
    (
        ProblemType::Method,
        "method",
        405,
        "The method is not allowed",
    ),
    (ProblemType::Server, "server", 500, "Server error"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    #[serde(rename = "type")]
    kind: String,
    title: String,
    status: u16,
}

fn read(body: &[u8]) -> Result<Document, String> {
    serde_json::from_slice(body).map_err(|e| e.to_string())
}

#[test]
fn each_type_is_one_document() -> Check {
    assert_eq!(PROBLEM_JSON, "application/problem+json");
    assert_eq!(PROBLEM_TYPE_PREFIX, "https://ident.rs/problem/");
    for (kind, slug, status, title) in TABLE {
        assert_eq!(kind.slug(), slug);
        assert_eq!(kind.status(), status);
        assert_eq!(kind.title(), title);
        let problem = Problem::new(kind);
        assert_eq!(problem.kind(), kind);
        let body = problem.body();
        assert_eq!(
            body,
            format!(
                r#"{{"type":"https://ident.rs/problem/{slug}","title":"{title}","status":{status}}}"#
            )
            .into_bytes()
        );
        let document = read(&body)?;
        assert_eq!(document.kind, format!("https://ident.rs/problem/{slug}"));
        assert_eq!(document.title, title);
        assert_eq!(document.status, status);
        assert!((400..=599).contains(&status), "{slug}");
        assert!(
            title
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | ',' | '-')),
            "{title}"
        );
    }
    let slugs: std::collections::BTreeSet<_> = TABLE.iter().map(|row| row.1).collect();
    let titles: std::collections::BTreeSet<_> = TABLE.iter().map(|row| row.3).collect();
    assert_eq!(slugs.len(), 23);
    assert_eq!(titles.len(), 23);
    let planted =
        br#"{"type":"https://ident.rs/problem/server","title":"Server error","status":500,"detail":"x"}"#;
    assert!(read(planted).is_err_and(|e| e.contains("unknown field")));
    Ok(())
}

#[test]
fn each_refusal_is_its_own_type() {
    let want = [
        (Refusal::Anonymous, ProblemType::Anonymous, 403),
        (Refusal::StepUp, ProblemType::StepUp, 403),
        (Refusal::Forbidden, ProblemType::Forbidden, 403),
        (Refusal::Rejected, ProblemType::Rejected, 400),
        (Refusal::Gone, ProblemType::Gone, 410),
        (Refusal::LastMethod, ProblemType::LastMethod, 409),
        (Refusal::LastAdmin, ProblemType::LastAdmin, 409),
        (Refusal::Taken, ProblemType::Taken, 409),
        (Refusal::Breached, ProblemType::Breached, 422),
        (Refusal::Unavailable, ProblemType::Unavailable, 503),
        (Refusal::Missing, ProblemType::Missing, 404),
        (Refusal::Full, ProblemType::Full, 409),
        (Refusal::Busy, ProblemType::Busy, 503),
    ];
    for (refusal, kind, status) in want {
        assert_eq!(ProblemType::of(refusal), kind);
        assert_eq!(ProblemType::of(refusal).status(), status);
    }
    let kinds: std::collections::BTreeSet<_> = want
        .iter()
        .map(|row| ProblemType::of(row.0).slug())
        .collect();
    assert_eq!(kinds.len(), 13);
}
