/// OpenID Connect Core 11.
pub(crate) const fn issues(held: bool, allowed: bool) -> bool {
    held && allowed
}

#[cfg(test)]
mod tests {
    use super::issues;

    #[test]
    fn a_refresh_token_needs_a_code_that_holds_offline_access_and_a_client_that_may_refresh() {
        for (held, allowed, want) in [
            (true, true, true),
            (true, false, false),
            (false, true, false),
            (false, false, false),
        ] {
            assert_eq!(issues(held, allowed), want, "{held} {allowed}");
        }
    }
}
