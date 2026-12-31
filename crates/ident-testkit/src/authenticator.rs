//! It uses nothing of the relying party that it judges.
#![expect(
    clippy::panic,
    clippy::disallowed_macros,
    reason = "a harness reports a failed claim by panicking"
)]
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest as _, Sha256};

const PRESENT: u8 = 0x01;
const VERIFIED: u8 = 0x04;
const ATTESTED: u8 = 0x40;
const EXTENDED: u8 = 0x80;

pub fn client_data(kind: &str, origin: &str, challenge: &[u8]) -> Vec<u8> {
    format!(
        r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}"}}"#,
        ident_base::b64url_encode(challenge)
    )
    .into_bytes()
}

pub struct Created {
    pub client_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

pub struct Asserted {
    pub client_data: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

pub struct Authenticator {
    rp_id: String,
    origin: String,
    id: Vec<u8>,
    key: SigningKey,
    pub aaguid: [u8; 16],
    pub count: u32,
    /// The extension outputs, as one CBOR map or nothing.
    pub extensions: Vec<u8>,
}

impl Authenticator {
    pub fn new(rp_id: &str, origin: &str, id: &[u8], scalar: &[u8; 32]) -> Self {
        let Ok(key) = SigningKey::from_slice(scalar) else {
            panic!("the scalar is no P-256 private key");
        };
        Self {
            rp_id: rp_id.to_owned(),
            origin: origin.to_owned(),
            id: id.to_vec(),
            key,
            aaguid: [7; 16],
            count: 0,
            extensions: Vec::new(),
        }
    }

    pub fn id(&self) -> &[u8] {
        &self.id
    }

    pub fn cose(&self) -> Vec<u8> {
        let point = self.key.verifying_key().to_sec1_point(false);
        let Some((x, y)) = point
            .as_bytes()
            .get(1..)
            .and_then(|xy| xy.split_at_checked(32))
        else {
            panic!("the public key is no uncompressed point");
        };
        [
            &[0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 0x20][..],
            x,
            &[0x22, 0x58, 0x20],
            y,
        ]
        .concat()
    }

    fn authenticator_data(&self, flags: u8, uv: bool) -> Vec<u8> {
        let extended = if self.extensions.is_empty() {
            0
        } else {
            EXTENDED
        };
        let flags = flags | extended | if uv { VERIFIED } else { 0 };
        let mut data = Sha256::digest(self.rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&self.count.to_be_bytes());
        data
    }

    pub fn create(&self, challenge: &[u8], uv: bool) -> Created {
        let mut data = self.authenticator_data(PRESENT | ATTESTED, uv);
        data.extend_from_slice(&self.aaguid);
        data.extend_from_slice(
            &u16::try_from(self.id.len())
                .unwrap_or(u16::MAX)
                .to_be_bytes(),
        );
        data.extend_from_slice(&self.id);
        data.extend_from_slice(&self.cose());
        data.extend_from_slice(&self.extensions);
        let Ok(length) = u8::try_from(data.len()) else {
            panic!("the credential id and the extension outputs are too long");
        };
        let mut attestation_object = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58".to_vec();
        attestation_object.push(length);
        attestation_object.extend_from_slice(&data);
        Created {
            client_data: client_data("webauthn.create", &self.origin, challenge),
            attestation_object,
        }
    }

    pub fn get(&mut self, challenge: &[u8], uv: bool) -> Asserted {
        let key = self.key.clone();
        self.signed(&key, challenge, uv)
    }

    pub fn get_signed_by(&mut self, other: &Self, challenge: &[u8], uv: bool) -> Asserted {
        self.signed(&other.key, challenge, uv)
    }

    fn signed(&mut self, key: &SigningKey, challenge: &[u8], uv: bool) -> Asserted {
        self.count = self.count.saturating_add(1);
        let mut authenticator_data = self.authenticator_data(PRESENT, uv);
        authenticator_data.extend_from_slice(&self.extensions);
        let client_data = client_data("webauthn.get", &self.origin, challenge);
        let message = [&authenticator_data[..], &Sha256::digest(&client_data)].concat();
        let signature: Signature = key.sign(&message);
        Asserted {
            client_data,
            authenticator_data,
            signature: signature.to_der().as_bytes().to_vec(),
        }
    }
}
