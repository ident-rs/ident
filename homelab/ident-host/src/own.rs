use crate::origin::OriginVerdict;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Disagreement {
    OwnOrigin,
    RpId,
}

const HTTPS: &[u8] = b"https://";
const LOCALHOST: &[u8] = b"http://localhost";

const fn from(text: &[u8], end: u8) -> &[u8] {
    let mut rest = text;
    while let [first, after @ ..] = rest
        && *first != end
    {
        rest = after;
    }
    rest
}

fn before(text: &[u8], end: u8) -> &[u8] {
    text.strip_suffix(from(text, end)).unwrap_or(text)
}

pub(crate) fn path(url: &[u8]) -> &[u8] {
    from(url.strip_prefix(HTTPS).unwrap_or_default(), b'/')
}

fn covers(rp: &[u8], host: &[u8]) -> bool {
    match host.strip_suffix(rp) {
        Some([]) => true,
        Some([.., b'.']) => !from(rp, b'.').is_empty(),
        _ => false,
    }
}

pub(crate) fn disagreement(issuer: &[u8], own: &[u8], rp: &[u8]) -> Option<Disagreement> {
    if issuer.strip_suffix(path(issuer)) != Some(own) {
        return Some(Disagreement::OwnOrigin);
    }
    let host = before(own.strip_prefix(HTTPS).unwrap_or_default(), b':');
    (!covers(rp, host)).then_some(Disagreement::RpId)
}

pub(crate) fn on_this_machine(own: &[u8]) -> bool {
    matches!(own.strip_prefix(LOCALHOST), Some([] | [b':', ..]))
}

pub(crate) const fn judge(own: &[u8], header: Option<&[u8]>) -> OriginVerdict {
    match header {
        None => OriginVerdict::Absent,
        Some(given) => {
            let mut left = own;
            let mut right = given;
            let mut equal = left.len() == right.len();
            while let ([a, a_rest @ ..], [b, b_rest @ ..]) = (left, right) {
                equal = equal && *a == *b;
                left = a_rest;
                right = b_rest;
            }
            if equal {
                OriginVerdict::Same
            } else {
                OriginVerdict::Foreign
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{covers, judge, on_this_machine, path};
    use crate::origin::OriginVerdict;

    #[test]
    fn an_issuers_origin_ends_before_its_path() {
        for (url, want) in [
            ("https://example.org", ""),
            ("https://example.org:8443", ""),
            ("https://example.org/a/b", "/a/b"),
            ("https://example.org:8443/a", "/a"),
        ] {
            assert_eq!(path(url.as_bytes()), want.as_bytes(), "{url}");
        }
    }

    #[test]
    fn a_relying_party_id_is_the_host_or_a_parent_domain_of_it() {
        for (rp, host, want) in [
            ("example.com", "example.com", true),
            ("example.com", "id.example.com", true),
            ("example.com", "a.id.example.com", true),
            ("localhost", "localhost", true),
            ("example.com", "badexample.com", false),
            ("id.example.com", "example.com", false),
            ("com", "example.com", false),
            ("example.org", "example.com", false),
        ] {
            assert_eq!(
                covers(rp.as_bytes(), host.as_bytes()),
                want,
                "{rp} for {host}"
            );
        }
    }

    #[test]
    fn this_machine_is_http_localhost_with_a_port_or_without() {
        for (own, want) in [
            ("http://localhost", true),
            ("http://localhost:80", true),
            ("http://localhost:49152", true),
            ("https://localhost", false),
            ("https://localhost:8443", false),
            ("http://localhost.example", false),
            ("http://localhost.example:80", false),
            ("http://localhosts", false),
            ("http://127.0.0.1", false),
            ("http://127.0.0.1:80", false),
            ("http://[::1]:80", false),
            ("http://id.example", false),
            ("https://id.example", false),
            ("", false),
        ] {
            assert_eq!(on_this_machine(own.as_bytes()), want, "{own}");
        }
    }

    #[test]
    fn only_the_same_bytes_are_the_same_origin() {
        let own: &[u8] = b"https://example.org";
        assert_eq!(judge(own, None), OriginVerdict::Absent);
        assert_eq!(judge(own, Some(own)), OriginVerdict::Same);
        let foreign: [&[u8]; 6] = [
            b"https://example.or",
            b"https://example.orgg",
            b"https://example.orG",
            b"Https://example.org",
            b"https://EXAMPLE.org",
            b"",
        ];
        for given in foreign {
            assert_eq!(judge(own, Some(given)), OriginVerdict::Foreign, "{given:?}");
        }
        assert_eq!(judge(b"", Some(b"")), OriginVerdict::Same);
    }
}
