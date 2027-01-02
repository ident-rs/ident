use p256::ecdh::EphemeralSecret as P256Secret;
use p256::elliptic_curve::Generate as _;
use p384::ecdh::EphemeralSecret as P384Secret;
use rustls::crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};

use crate::fill_random;

pub(crate) static X25519: X25519Group = X25519Group;
pub(crate) static SECP256R1: Secp256r1Group = Secp256r1Group;
pub(crate) static SECP384R1: Secp384r1Group = Secp384r1Group;

#[derive(Debug)]
pub(crate) struct X25519Group;

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut raw = [0u8; 32];
        fill_random(&mut raw).map_err(|_| Error::FailedToGetRandomBytes)?;
        let secret = X25519Secret::from(raw);
        let pub_bytes = X25519PublicKey::from(&secret).to_bytes();
        zeroize::Zeroize::zeroize(&mut raw);
        Ok(Box::new(ActiveX25519 { secret, pub_bytes }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct ActiveX25519 {
    secret: X25519Secret,
    pub_bytes: [u8; 32],
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let arr: [u8; 32] = peer_pub_key
            .try_into()
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let peer = X25519PublicKey::from(arr);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(Error::from(PeerMisbehaved::InvalidKeyShare));
        }
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

#[derive(Debug)]
pub(crate) struct Secp256r1Group;

impl SupportedKxGroup for Secp256r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = crate::OsCryptoRng::seeded().map_err(|_| Error::FailedToGetRandomBytes)?;
        let secret = P256Secret::generate_from_rng(&mut rng);
        let pub_bytes = secret.public_key().to_sec1_bytes().into_vec();
        Ok(Box::new(ActiveP256 { secret, pub_bytes }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

struct ActiveP256 {
    secret: P256Secret,
    pub_bytes: Vec<u8>,
}

impl ActiveKeyExchange for ActiveP256 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.first() != Some(&0x04) {
            return Err(Error::from(PeerMisbehaved::InvalidKeyShare));
        }
        let peer = p256::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

#[derive(Debug)]
pub(crate) struct Secp384r1Group;

impl SupportedKxGroup for Secp384r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut rng = crate::OsCryptoRng::seeded().map_err(|_| Error::FailedToGetRandomBytes)?;
        let secret = P384Secret::generate_from_rng(&mut rng);
        let pub_bytes = secret.public_key().to_sec1_bytes().into_vec();
        Ok(Box::new(ActiveP384 { secret, pub_bytes }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}

struct ActiveP384 {
    secret: P384Secret,
    pub_bytes: Vec<u8>,
}

impl ActiveKeyExchange for ActiveP384 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.first() != Some(&0x04) {
            return Err(Error::from(PeerMisbehaved::InvalidKeyShare));
        }
        let peer = p384::PublicKey::from_sec1_bytes(peer_pub_key)
            .map_err(|_| Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let shared = self.secret.diffie_hellman(&peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_bytes
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}

#[cfg(test)]
mod tests {
    use super::{SECP256R1, SECP384R1};
    use rustls::crypto::SupportedKxGroup as _;
    use rustls::{Error, PeerMisbehaved};

    #[test]
    fn rejects_compressed_ec_key_shares() -> Result<(), Error> {
        let p256_kx = SECP256R1.start()?;
        let mut p256_compressed = [0u8; 33];
        if let Some(tag) = p256_compressed.get_mut(0) {
            *tag = 0x02;
        }
        assert!(matches!(
            p256_kx.complete(&p256_compressed),
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));

        let p384_kx = SECP384R1.start()?;
        let mut p384_compressed = [0u8; 49];
        if let Some(tag) = p384_compressed.get_mut(0) {
            *tag = 0x03;
        }
        assert!(matches!(
            p384_kx.complete(&p384_compressed),
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        ));
        Ok(())
    }
}
