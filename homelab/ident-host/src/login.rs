use http::Response;
use ident_accounts::{BrowserToken, Core, LoggedIn, SessionToken};
use ident_base::UnixTime;
use ident_webauthn_rp::AuthenticationResponse;

use crate::authorize::unavailable;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::{held, run};
use crate::start::{known, offered};
use crate::{CookieName, ProblemType, SetCookie, Shell, agent, cookie, layer};

pub const LOGIN_PASSKEY_PATH: &str = "/api/v1/login/passkey";

fn welcome(
    token: &SessionToken,
    life: Option<u64>,
    fresh: Option<&BrowserToken>,
) -> Response<Vec<u8>> {
    let Some(life) = life else {
        return unavailable();
    };
    let line = SetCookie::set(CookieName::Session, &format!("{}", token.display()), life);
    cookie::onto(offered(Some(b"{}".to_vec()), fresh), [line], false)
}

pub(crate) fn entered(
    logged: &LoggedIn,
    now: UnixTime,
    fresh: Option<&BrowserToken>,
) -> Response<Vec<u8>> {
    welcome(
        logged.token(),
        layer::session_life(
            logged.context().auth_time().secs(),
            logged.absolute(),
            now.secs(),
        ),
        fresh,
    )
}

pub(crate) async fn login<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let now = shell.now();
    let mut e = shell.entropy();
    let Ok(response) = serde_json::from_slice::<AuthenticationResponse>(posted.body()) else {
        return refused(ProblemType::Malformed);
    };
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Cookieless);
    };
    let name = agent::named(posted.request().headers());
    let step = core.login_passkey(response, &browser, name, now);
    match run(shell, step, now, &mut e).await {
        Ok(logged) => {
            replaced(shell, core, posted, now, &mut e).await;
            entered(&logged, now, None)
        }
        Err(answer) => answer,
    }
}

pub(crate) async fn replaced<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
    now: UnixTime,
    e: &mut S::Entropy,
) {
    if let Some(token) = held(posted.request()) {
        let _ended = run(shell, core.session_replaced(&token, now), now, e).await;
    }
}

#[cfg(test)]
mod tests {
    use http::header::{CACHE_CONTROL, CONTENT_TYPE, SET_COOKIE};
    use ident_accounts::{AccountId, SessionToken};

    use super::welcome;
    use crate::headers::lines;

    #[test]
    fn a_welcome_is_written_exactly() -> Result<(), String> {
        let id = AccountId::generate(&mut ident_testkit::seeded(3));
        let text = format!("{id}.{}", ident_base::b64url_encode(&[0xab; 32]));
        let token = SessionToken::parse(&text)
            .map_err(|_| String::from("the token text is not well formed"))?;
        let lived = welcome(&token, Some(7), None);
        assert_eq!(lived.status().as_u16(), 200);
        assert_eq!(lived.headers().len(), 3);
        assert_eq!(lived.body().as_slice(), b"{}");
        assert_eq!(lines(&lived, CONTENT_TYPE), ["application/json"]);
        assert_eq!(lines(&lived, CACHE_CONTROL), ["no-store"]);
        assert_eq!(
            lines(&lived, SET_COOKIE),
            [format!(
                "__Host-ident={text}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=7"
            )]
        );
        let dead = welcome(&token, None, None);
        assert_eq!(dead.status().as_u16(), 503);
        assert!(dead.body().is_empty());
        assert_eq!(dead.headers().len(), 1);
        assert_eq!(lines(&dead, CACHE_CONTROL), ["no-store"]);
        assert!(dead.headers().get(SET_COOKIE).is_none());
        Ok(())
    }
}
