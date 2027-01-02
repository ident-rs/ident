use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::hmac::{Hmac, Key, Tag};
use sha2::Digest as _;

pub(crate) static SHA256: Sha256Provider = Sha256Provider;
pub(crate) static SHA384: Sha384Provider = Sha384Provider;
pub(crate) static HMAC_SHA256: HmacSha256Provider = HmacSha256Provider;
pub(crate) static HMAC_SHA384: HmacSha384Provider = HmacSha384Provider;

pub(crate) struct Sha256Provider;

impl Hash for Sha256Provider {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha256Context(sha2::Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest = sha2::Sha256::digest(data);
        Output::new(&digest)
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

struct Sha256Context(sha2::Sha256);

impl Context for Sha256Context {
    fn fork_finish(&self) -> Output {
        let digest = self.0.clone().finalize();
        Output::new(&digest)
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        let digest = self.0.finalize();
        Output::new(&digest)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

pub(crate) struct Sha384Provider;

impl Hash for Sha384Provider {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Sha384Context(sha2::Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let digest = sha2::Sha384::digest(data);
        Output::new(&digest)
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

struct Sha384Context(sha2::Sha384);

impl Context for Sha384Context {
    fn fork_finish(&self) -> Output {
        let digest = self.0.clone().finalize();
        Output::new(&digest)
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        let digest = self.0.finalize();
        Output::new(&digest)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

pub(crate) struct HmacSha256Provider;

impl Hmac for HmacSha256Provider {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacSha256Key(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        32
    }
}

struct HmacSha256Key(Vec<u8>);

impl Drop for HmacSha256Key {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

impl Key for HmacSha256Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        use hmac::{Hmac as HmacImpl, KeyInit as _, Mac as _};
        let Ok(mut mac) = HmacImpl::<sha2::Sha256>::new_from_slice(&self.0) else {
            return Tag::new(&[]);
        };
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        let bytes = mac.finalize().into_bytes();
        Tag::new(&bytes)
    }

    fn tag_len(&self) -> usize {
        32
    }
}

pub(crate) struct HmacSha384Provider;

impl Hmac for HmacSha384Provider {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(HmacSha384Key(key.to_vec()))
    }

    fn hash_output_len(&self) -> usize {
        48
    }
}

struct HmacSha384Key(Vec<u8>);

impl Drop for HmacSha384Key {
    fn drop(&mut self) {
        use zeroize::Zeroize as _;
        self.0.zeroize();
    }
}

impl Key for HmacSha384Key {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        use hmac::{Hmac as HmacImpl, KeyInit as _, Mac as _};
        let Ok(mut mac) = HmacImpl::<sha2::Sha384>::new_from_slice(&self.0) else {
            return Tag::new(&[]);
        };
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        let bytes = mac.finalize().into_bytes();
        Tag::new(&bytes)
    }

    fn tag_len(&self) -> usize {
        48
    }
}
