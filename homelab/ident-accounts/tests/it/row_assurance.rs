use ident_accounts::{Acr, Amr, Method};

#[test]
fn the_acr_is_the_one_multi_factor_uri() {
    assert_eq!(Acr::Mfa.as_str(), "https://ident.rs/acr/mfa");
}

#[test]
fn a_passkey_states_pop_user_mfa_and_the_pair_pwd_otp_mfa() {
    assert_eq!(Method::Passkey.amr(), &[Amr::Pop, Amr::User, Amr::Mfa]);
    assert_eq!(Method::PasswordTotp.amr(), &[Amr::Pwd, Amr::Otp, Amr::Mfa]);
    let text = |method: Method| method.amr().iter().map(|a| a.as_str()).collect::<Vec<_>>();
    assert_eq!(text(Method::Passkey), ["pop", "user", "mfa"]);
    assert_eq!(text(Method::PasswordTotp), ["pwd", "otp", "mfa"]);
}

#[test]
fn each_amr_is_its_registered_value() {
    for (amr, value) in [
        (Amr::Pop, "pop"),
        (Amr::User, "user"),
        (Amr::Pwd, "pwd"),
        (Amr::Otp, "otp"),
        (Amr::Mfa, "mfa"),
    ] {
        assert_eq!(amr.as_str(), value);
    }
}
