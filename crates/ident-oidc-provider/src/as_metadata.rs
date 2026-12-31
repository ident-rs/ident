/// RFC 8414 3.1.
const SERVER_METADATA: &str = "/.well-known/oauth-authorization-server";

pub(crate) fn is_at(path: &str, issuer: &str) -> bool {
    path.strip_prefix(SERVER_METADATA) == Some(issuer)
}
