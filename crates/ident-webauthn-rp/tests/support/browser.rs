use ident_base::{BrowserBinding, Secret};

pub(crate) fn browser(bytes: &[u8]) -> Result<BrowserBinding, &'static str> {
    let secret = <[u8; 32]>::try_from(bytes).map_err(|_| "browser")?;
    Ok(BrowserBinding::from(&Secret::new(secret)))
}
