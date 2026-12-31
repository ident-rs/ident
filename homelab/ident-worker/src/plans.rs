use std::collections::{BTreeMap, BTreeSet};

use ident_base::{Secret, b64url_decode, b64url_encode};
use ident_host::{Address, BackupFile, OwnOrigin};
use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::RpId;
use serde::{Deserialize, Serialize};
use web_sys::{Request, Response};

use crate::fetch::now;
use crate::js::{self, Error, Result, rust};
use crate::os_entropy;

#[derive(Deserialize)]
struct Asked {
    clear: String,
    kek: String,
    key: String,
    issuer: String,
    rp: String,
}

#[derive(Default, Serialize)]
struct Planned {
    id: String,
    pieces: BTreeMap<String, String>,
    refused: Option<String>,
}

pub(crate) async fn route(request: &Request) -> Result<Response> {
    let asked: Asked = serde_json::from_slice(&js::body(request).await?).map_err(rust)?;
    let planned = plan(&asked)?;
    js::respond(200, &serde_json::to_vec(&planned).map_err(rust)?, &[])
}

fn plan(asked: &Asked) -> Result<Planned> {
    let issuer = IssuerUrl::parse(&asked.issuer).map_err(rust)?;
    let own = OwnOrigin::of(&issuer).map_err(rust)?;
    let rp = RpId::parse(&asked.rp).map_err(rust)?;
    let address = Address::new(issuer, own, rp).map_err(rust)?;
    let secret = |text: &str| Secret::<32>::from_b64url(text).map_err(rust);
    let keks = BTreeMap::from([(1, secret(&asked.kek)?)]);
    let clear = b64url_decode(&asked.clear).map_err(rust)?;
    let file = match BackupFile::read(&clear, &address, &keks, &BTreeSet::from([1])) {
        Ok(file) => file,
        Err(error) => {
            return Ok(Planned {
                refused: Some(format!("{error:?}")),
                ..Planned::default()
            });
        }
    };
    let chosen = file.administrators(now()).into_iter().take(1);
    let chosen = chosen.map(|admin| admin.account().clone()).collect();
    let plan = file.plan(
        &chosen,
        &secret(&asked.kek)?,
        &secret(&asked.key)?,
        &mut os_entropy(),
    );
    let plan = plan.ok_or_else(|| Error::new("no plan"))?.map_err(rust)?;
    let pieces = plan
        .pieces()
        .map(|(name, piece)| (name, b64url_encode(piece)));
    Ok(Planned {
        id: plan.id().to_string(),
        pieces: pieces.collect(),
        refused: None,
    })
}
