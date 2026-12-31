use http::header::{CONTENT_TYPE, ORIGIN};
use http::{HeaderValue, Method, Request};

use crate::sessions::held;
use crate::{OwnOrigin, ProblemType, body_bound, layer};

const ACCOUNT: &str = "ident-account";

fn media(request: &Request<Vec<u8>>) -> Option<&[u8]> {
    let mut given = request.headers().get_all(CONTENT_TYPE).iter();
    match (given.next(), given.next()) {
        (Some(one), None) => Some(one.as_bytes()),
        _ => None,
    }
}

fn origin(request: &Request<Vec<u8>>) -> (Option<&[u8]>, bool) {
    let mut given = request.headers().get_all(ORIGIN).iter();
    (
        given.next().map(HeaderValue::as_bytes),
        given.next().is_some(),
    )
}

fn elsewhere(request: &Request<Vec<u8>>) -> bool {
    let Some(token) = held(request) else {
        return false;
    };
    let own = token.account().to_string();
    let mut named = request.headers().get_all(ACCOUNT).iter();
    named.any(|line| line.as_bytes() != own.as_bytes())
}

pub(crate) struct Posted(Request<Vec<u8>>);

impl Posted {
    pub(crate) fn read(own: &OwnOrigin, request: Request<Vec<u8>>) -> Result<Self, ProblemType> {
        let (first, more) = origin(&request);
        let verdict = own.judge(first);
        let len = request.body().len();
        let refusal = if request.method() == Method::DELETE {
            layer::bodiless(verdict, more, len)
        } else {
            let most = body_bound(request.method().as_str(), request.uri().path());
            layer::admit(verdict, more, media(&request), len, most)
        };
        match refusal {
            Some(kind) => Err(kind),
            None if elsewhere(&request) => Err(ProblemType::Anonymous),
            None => Ok(Self(request)),
        }
    }

    pub(crate) fn body(&self) -> &[u8] {
        self.0.body()
    }

    pub(crate) const fn request(&self) -> &Request<Vec<u8>> {
        &self.0
    }
}
