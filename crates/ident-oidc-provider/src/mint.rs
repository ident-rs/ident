use ident_base::{Digest, Entropy, Secret, b64url_encode};
use ident_expose::Expose;

#[derive(Clone)]
pub(crate) struct Minted {
    pub(crate) text: String,
    pub(crate) digest: Digest,
}

/// RFC 6749 10.10.
pub(crate) fn mint(e: &mut impl Entropy) -> Minted {
    let secret = Secret::<32>::generate(e);
    Minted {
        text: b64url_encode(secret.expose()),
        digest: secret.digest(),
    }
}

#[cfg(test)]
mod tests {
    use ident_base::Secret;
    use ident_testkit::{Counting, Same};

    use super::mint;

    type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

    #[test]
    fn a_minted_value_is_url_safe_and_unpadded() -> Result {
        let m = mint(&mut Same(0xfb));
        assert_eq!(m.text, "-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_v7-_s");
        Ok(())
    }

    #[test]
    fn a_minted_value_is_its_text_and_the_digest_of_the_secret_it_names() -> Result {
        let m = mint(&mut Counting);
        assert_eq!(m.text, "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
        let bytes: Vec<u8> = (0..32).collect();
        let want = Secret::<32>::new(bytes.try_into().map_err(|_| "32 bytes")?).digest();
        assert_eq!(m.digest, want);
        Ok(())
    }
}
