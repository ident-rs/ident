use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};
use ident_accounts::Key;
use ident_base::Digest;

use crate::serve::provider;
use crate::{Deployment, LastBackup, Object, Shell, rpc};

pub(crate) async fn health<S: Shell>(shell: &S, deployment: &Deployment) -> Response<Vec<u8>> {
    match loaded(shell, deployment).await {
        Some(()) => plain(StatusCode::OK, "ready"),
        None => plain(StatusCode::SERVICE_UNAVAILABLE, "not ready"),
    }
}

pub(crate) async fn backup<S: Shell>(shell: &S) -> Response<Vec<u8>> {
    let last = shell.last_backup().await;
    match last {
        LastBackup::Off => plain(StatusCode::NOT_FOUND, "no backups"),
        LastBackup::Unknown => plain(StatusCode::SERVICE_UNAVAILABLE, "not known"),
        LastBackup::At(_) if last.overdue(shell.now()) => {
            plain(StatusCode::SERVICE_UNAVAILABLE, "overdue")
        }
        LastBackup::At(_) => plain(StatusCode::OK, "made"),
    }
}

fn plain(status: StatusCode, body: &str) -> Response<Vec<u8>> {
    let mut response = Response::new(body.as_bytes().to_vec());
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

async fn loaded<S: Shell>(shell: &S, deployment: &Deployment) -> Option<()> {
    let ceremony = ident_webauthn_rp::Key::Ceremony(Digest::from_bytes([0; 32]));
    provider(shell, deployment).await?;
    one(shell, &Object::Passkeys, Key::Passkey(ceremony)).await?;
    one(shell, &Object::Directory, Key::Founded).await
}

async fn one<S: Shell>(shell: &S, object: &Object, key: Key) -> Option<()> {
    let row = rpc::load::<S, Key, Vec<u8>>(shell, object, &[key], shell.now()).await;
    row.ok().map(|_| ())
}
