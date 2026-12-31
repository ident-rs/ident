use ident_oidc_provider::{Lifetimes, LifetimesBuilder};

pub const fn default_lifetimes() -> LifetimesBuilder {
    Lifetimes::builder()
        .code(60)
        .access_token(600)
        .id_token(600)
        .ticket(600)
        .refresh(2_592_000)
        .machine_token(300)
        .device_code(600)
}
