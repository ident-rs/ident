use http::Uri;

use crate::error::{Error, ErrorKind};

const MAX_REDIRECT_URI: usize = 2_048;

const MAX_URI_BYTES: usize = 16_384;

/// Compared byte for byte (RFC 6749 3.1.2.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedirectUri(String);

impl RedirectUri {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_REDIRECT_URI {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let malformed = Error::new(ErrorKind::Malformed);
        let (scheme, rest) = text.split_once(':').ok_or(malformed)?;
        let mut chars = scheme.bytes();
        let scheme_ok = chars.next().is_some_and(|b| b.is_ascii_alphabetic())
            && chars.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        let mut escapes = rest.bytes().peekable();
        let mut rest_ok = !rest.is_empty();
        while let Some(b) = escapes.next() {
            rest_ok &= if b == b'%' {
                let hex = [escapes.next(), escapes.next()];
                hex.iter().all(|h| h.is_some_and(|h| h.is_ascii_hexdigit()))
            } else {
                b.is_ascii_alphanumeric() || b"-._~:/?[]@!$&'()*+,;=".contains(&b)
            };
        }
        if scheme_ok && rest_ok {
            Ok(Self(text.to_owned()))
        } else {
            Err(malformed)
        }
    }

    /// RFC 9700 2.6.
    pub(crate) fn registrable(self) -> Result<Self, Error> {
        let scheme = self.0.split_once(':').map_or("", |(scheme, _)| scheme);
        let ok = match scheme {
            "https" => host_is(&self.0, |_| true),
            "http" => host_is(&self.0, |h| matches!(h, "127.0.0.1" | "[::1]")),
            _ => scheme.contains('.') && !scheme.bytes().any(|b| b.is_ascii_uppercase()),
        };
        if ok {
            Ok(self)
        } else {
            Err(Error::new(ErrorKind::Malformed))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// RFC 9700 4.1.3.
    pub(crate) fn matches(&self, registered: &Self) -> bool {
        self == registered
            || loopback(&self.0)
                .zip(loopback(&registered.0))
                .is_some_and(|(a, b)| a == b)
    }
}

/// OpenID Connect Back-Channel Logout 2.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackchannelLogout {
    uri: RedirectUri,
    session_required: bool,
}

impl BackchannelLogout {
    /// What its name resolves to is not checked here.
    pub fn new(text: &str, session_required: bool) -> Result<Self, Error> {
        let uri = RedirectUri::parse(text)?;
        if !text.starts_with("https://") || !host_is(text, is_name) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self {
            uri,
            session_required,
        })
    }

    pub fn uri(&self) -> &str {
        self.uri.as_str()
    }

    pub const fn session_required(&self) -> bool {
        self.session_required
    }
}

/// WHATWG URL Standard 3.5: a host whose last label is a number is an IPv4 address.
fn is_name(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    let last = host.rsplit('.').next().unwrap_or_default();
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    host.split('.').all(|label| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }) && !hex
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last.eq_ignore_ascii_case("localhost")
}

pub(crate) fn fit(
    redirect: &[RedirectUri],
    logout: &[RedirectUri],
    backchannel: Option<&BackchannelLogout>,
) -> bool {
    let told = backchannel.map(|told| &told.uri);
    let uris = redirect.iter().chain(logout).chain(told);
    uris.map(|uri| uri.0.len()).sum::<usize>() <= MAX_URI_BYTES
}

fn loopback(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix("http://")?;
    let (host, tail) = ["127.0.0.1", "[::1]"]
        .into_iter()
        .find_map(|h| rest.strip_prefix(h).map(|t| (h, t)))?;
    let after = match tail.strip_prefix(':') {
        Some(port) => {
            let (digits, after) =
                port.split_at(port.bytes().take_while(u8::is_ascii_digit).count());
            if !digits.parse::<u16>().is_ok_and(|p| p != 0) {
                return None;
            }
            after
        }
        None => tail,
    };
    (after.is_empty() || after.starts_with(['/', '?'])).then_some((host, after))
}

fn host_is(text: &str, accept: impl FnOnce(&str) -> bool) -> bool {
    text.split_once("://")
        .and_then(|_| text.parse::<Uri>().ok())
        .and_then(|uri| uri.into_parts().authority)
        .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@') && accept(a.host()))
}

#[cfg(test)]
mod tests {
    use super::RedirectUri;

    type Result<T = ()> = core::result::Result<T, crate::error::Error>;

    fn matches(request: &str, registered: &str) -> Result<bool> {
        Ok(RedirectUri::parse(request)?.matches(&RedirectUri::parse(registered)?))
    }

    #[test]
    fn only_the_port_of_a_loopback_uri_is_free() -> Result {
        for (request, registered, want) in [
            ("https://a.example/cb", "https://a.example/cb", true),
            ("https://a.example:81/cb", "https://a.example/cb", false),
            ("http://127.0.0.1:1/cb", "http://127.0.0.1:2/cb", true),
            ("http://127.0.0.1/cb", "http://127.0.0.1:2/cb", true),
            ("http://127.0.0.1:2/cb", "http://127.0.0.1/cb", true),
            ("http://[::1]:7/cb", "http://[::1]:2/cb", true),
            ("http://[::1]:7/cb", "http://127.0.0.1:7/cb", false),
            (
                "http://127.0.0.1:1/cb?a=1",
                "http://127.0.0.1:2/cb?a=1",
                true,
            ),
            ("http://127.0.0.1:1?a=1", "http://127.0.0.1:2?a=1", true),
            ("http://127.0.0.1:1", "http://127.0.0.1:2", true),
            (
                "http://127.0.0.1:1/cb?a=2",
                "http://127.0.0.1:2/cb?a=1",
                false,
            ),
            ("http://127.0.0.1:1/c", "http://127.0.0.1:2/cb", false),
            ("http://127.0.0.1:65535/cb", "http://127.0.0.1/cb", true),
            ("http://127.0.0.1:65536/cb", "http://127.0.0.1/cb", false),
            ("http://127.0.0.1:0/cb", "http://127.0.0.1/cb", false),
            ("http://127.0.0.1:1/cb", "https://127.0.0.1:1/cb", false),
            ("http://127.0.0.1x/cb", "http://127.0.0.1/cb", false),
            ("http://127.0.0.1:1x/cb", "http://127.0.0.1/cb", false),
            ("http://127.0.0.1@a/cb", "http://127.0.0.1/cb", false),
            ("http://localhost:1/cb", "http://localhost:2/cb", false),
        ] {
            assert_eq!(
                matches(request, registered)?,
                want,
                "{request} for {registered}"
            );
        }
        Ok(())
    }
}
