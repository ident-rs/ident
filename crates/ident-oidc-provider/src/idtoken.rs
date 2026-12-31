use ident_base::UnixTime;
use ident_jose::{AnyUnsigned, Es256, Header, MlDsa65, Rs256, TokenKind, Typ, Unsigned};
use serde::{Deserialize, Serialize};

use crate::alg::{PublishedKey, TokenAlg};
use crate::error::Error;
use crate::record::Session;
use crate::scope_claims::ScopeClaims;

pub(crate) struct IdToken;

#[derive(Serialize, Deserialize)]
pub(crate) struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    auth_time: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    at_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acr: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    amr: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sid: Option<String>,
    #[serde(flatten)]
    account: ScopeClaims,
}

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

pub(crate) struct Fields<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) sub: &'a str,
    pub(crate) client: &'a str,
    pub(crate) nonce: Option<&'a str>,
    pub(crate) auth_time: UnixTime,
    pub(crate) now: UnixTime,
    pub(crate) life: u64,
    pub(crate) access_token: &'a str,
    pub(crate) session: Option<&'a Session>,
    pub(crate) account: ScopeClaims,
}

pub(crate) fn at_hash(alg: TokenAlg, access_token: &str) -> Option<String> {
    alg.signing_alg().half_hash(access_token.as_bytes())
}

pub(crate) fn unsigned(key: &PublishedKey, token: Fields<'_>) -> Result<AnyUnsigned, Error> {
    let claims = Claims {
        iss: token.issuer.to_owned(),
        sub: token.sub.to_owned(),
        aud: token.client.to_owned(),
        exp: token.now.saturating_add(token.life).secs(),
        iat: token.now.secs(),
        auth_time: token.auth_time.secs(),
        nonce: token.nonce.map(str::to_owned),
        at_hash: at_hash(key.alg(), token.access_token),
        acr: token.session.map(|s| s.acr.as_str().to_owned()),
        amr: token
            .session
            .map(|s| s.amr.iter().map(|a| a.as_str().to_owned()).collect()),
        sid: token.session.map(|s| s.sid.as_str().to_owned()),
        account: token.account,
    };
    under::<IdToken>(key, &claims)
}

pub(crate) fn under<K>(key: &PublishedKey, claims: &K::Claims) -> Result<AnyUnsigned, Error>
where
    K: TokenKind,
    K::Claims: Serialize,
{
    let kid = key.kid().clone();
    Ok(match key.alg() {
        TokenAlg::Rs256 => Unsigned::<Rs256>::jwt::<K>(Header::new().with_kid(kid), claims)?.into(),
        TokenAlg::Es256 => Unsigned::<Es256>::jwt::<K>(Header::new().with_kid(kid), claims)?.into(),
        TokenAlg::MlDsa65 => {
            Unsigned::<MlDsa65>::jwt::<K>(Header::new().with_kid(kid), claims)?.into()
        }
    })
}

#[cfg(test)]
mod tests {
    use ident_jose::MAX_COMPACT_LEN;

    use super::{Claims, at_hash};
    use crate::admission::{MAX_ROLE, MAX_ROLE_CLAIM, RoleClaim};
    use crate::alg::TokenAlg;
    use crate::fixture::Result;
    use crate::issuer::MAX_ISSUER;
    use crate::names::{MAX_CLIENT_ID, MAX_OPAQUE, MAX_SUBJECT, Scopes};
    use crate::profile::{
        Email, Group, MAX_ACR, MAX_AMR, MAX_GROUP, MAX_GROUPS, MAX_NAME, MAX_SID, Name, Profile,
        Username,
    };
    use crate::scope_claims::ScopeClaims;

    fn claims(at_hash: Option<String>) -> Claims {
        Claims {
            iss: "i".to_owned(),
            sub: "s".to_owned(),
            aud: "a".to_owned(),
            exp: 2,
            iat: 1,
            auth_time: 1,
            nonce: None,
            at_hash,
            acr: None,
            amr: None,
            sid: None,
            account: ScopeClaims::default(),
        }
    }

    const fn encoded(bytes: usize) -> usize {
        (bytes * 4).div_ceil(3)
    }

    #[test]
    fn the_longest_token_is_one_that_the_signer_and_a_hint_take() -> Result {
        let groups = (0..MAX_GROUPS)
            .map(|i| Group::parse(&format!("{i:0>MAX_GROUP$}")))
            .collect::<core::result::Result<_, _>>()?;
        let email = format!(
            "{}@{}.{}.{}",
            "l".repeat(64),
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(61)
        );
        let account = Profile::new(
            Username::parse(&"u".repeat(MAX_NAME))?,
            Email::parse(&email)?,
            false,
            Name::parse(&"\u{1f600}".repeat(MAX_NAME))?,
            groups,
        )?;
        let quoted = |bytes: usize| "\"".repeat(bytes);
        let named = format!("r{}", quoted(MAX_ROLE_CLAIM - 1));
        let role = Group::parse(&format!("{:0>MAX_GROUP$}", 1))?;
        let role = RoleClaim::new(&named, vec![(role, quoted(MAX_ROLE))])?;
        let scopes = Scopes::parse("openid profile email groups")?;
        let account = ScopeClaims::of(&scopes, &account, Some(&role));
        let claims = Claims {
            iss: "i".repeat(MAX_ISSUER),
            sub: quoted(MAX_SUBJECT),
            aud: quoted(MAX_CLIENT_ID),
            exp: u64::MAX,
            iat: u64::MAX,
            auth_time: u64::MAX,
            nonce: Some(quoted(MAX_OPAQUE)),
            at_hash: Some("h".repeat(22)),
            acr: Some(quoted(MAX_ACR)),
            amr: Some(vec!["retina".to_owned(); MAX_AMR]),
            sid: Some(quoted(MAX_SID)),
            account,
        };
        let header = format!(
            r#"{{"alg":"ML-DSA-65","kid":"{}","typ":"JWT"}}"#,
            "k".repeat(256)
        );
        let payload = serde_json::to_vec(&claims)?.len();
        let token = encoded(header.len()) + encoded(payload) + encoded(3_309) + 2;
        assert_eq!(token, 16_307);
        assert!(token <= MAX_COMPACT_LEN);
        Ok(())
    }

    #[test]
    fn at_hash_is_written_only_when_there_is_one() {
        assert_eq!(
            serde_json::to_string(&claims(Some("h".to_owned()))).ok(),
            Some(
                r#"{"iss":"i","sub":"s","aud":"a","exp":2,"iat":1,"auth_time":1,"at_hash":"h"}"#
                    .to_owned()
            )
        );
        assert_eq!(
            serde_json::to_string(&claims(None)).ok(),
            Some(r#"{"iss":"i","sub":"s","aud":"a","exp":2,"iat":1,"auth_time":1}"#.to_owned())
        );
        assert_eq!(at_hash(TokenAlg::Rs256, "x").map(|h| h.len()), Some(22));
        assert_eq!(at_hash(TokenAlg::Es256, "x").map(|h| h.len()), Some(22));
        assert_eq!(at_hash(TokenAlg::MlDsa65, "x"), None);
    }
}
