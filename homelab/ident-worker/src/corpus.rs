use ident_accounts::{
    BreachRange, BrowserToken, Config, Core, Email, EnrolToken, Founder, FullName, KeyVersion,
    PasswordChoice, PepperVersion, Secrets, ServiceName, SetupToken, Username,
};
use ident_base::Secret;
use ident_host::Outbound;
use ident_testkit::{Framed, MemStore};
use ident_webauthn_rp::{Origin, RpId};
use web_sys::{Request, Response};

use crate::fetch::now;
use crate::js::{self, Error, Result, rust};
use crate::os_entropy;
use crate::outbound::{RangeUrl, WorkerOutbound};

pub(crate) async fn route(path: &str, request: &Request) -> Result<Response> {
    let password = path.strip_prefix("/range/").unwrap_or_default();
    let text = String::from_utf8(js::body(request).await?).map_err(rust)?;
    let at = RangeUrl::parse(&text);
    if at.is_none() && !text.is_empty() {
        return js::text(200, "no such address");
    }
    let range = asked(password)?;
    match WorkerOutbound::new(at).range(&range).await {
        Ok(body) => js::respond(200, &body, &[]),
        Err(error) => js::text(200, &format!("{error:?}")),
    }
}

fn asked(password: &str) -> Result<BreachRange> {
    let (mut store, mut entropy) = (Framed::new(MemStore::new()), os_entropy());
    let (setup, browser) = (
        SetupToken::generate(&mut entropy),
        BrowserToken::generate(&mut entropy),
    );
    let core = Core::new(Config::new(
        RpId::parse("example.org").map_err(rust)?,
        Origin::parse("https://example.org").map_err(rust)?,
        ServiceName::parse("Example").map_err(rust)?,
        Secrets::new(
            KeyVersion::new(1),
            Secret::new([1; 32]),
            PepperVersion::new(1),
        ),
        Some(setup.digest()),
    ));
    let founder = Founder::new(
        Username::parse("ada").map_err(rust)?,
        Email::parse("ada@example.org").map_err(rust)?,
        FullName::parse("Ada").map_err(rust)?,
    );
    let opened = core
        .setup(&setup, founder, &browser, now())
        .drive(&mut store, &mut |_| None, &mut entropy)
        .map_err(rust)?;
    let opened = opened.into_parts().0.map_err(rust)?;
    let enrol = EnrolToken::parse(&opened.token().display().to_string()).map_err(rust)?;
    let choice = PasswordChoice::new(password).map_err(rust)?;
    let mut seen = None;
    let mut note = |range: &BreachRange| {
        seen = Some(range.clone());
        None
    };
    let _ = core
        .enrol_pair_start(&enrol, choice, &browser, now())
        .drive(&mut store, &mut note, &mut entropy)
        .map_err(rust)?;
    seen.ok_or_else(|| Error::new("core asked for no range"))
}
