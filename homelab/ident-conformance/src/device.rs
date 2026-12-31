use ident_base::{Entropy, Error, b64url_decode, b64url_encode};

pub(crate) struct Authenticator {
    device: ident_testkit::Authenticator,
    user: String,
}

impl Authenticator {
    pub(crate) fn new(rp: &str, origin: &str, e: &mut impl Entropy) -> Self {
        let (mut id, mut scalar) = ([0; 32], [0; 32]);
        e.fill(&mut id);
        e.fill(&mut scalar);
        let mut device = ident_testkit::Authenticator::new(rp, origin, &id, &scalar);
        device.aaguid = [0; 16];
        Self {
            device,
            user: String::new(),
        }
    }

    pub(crate) fn create(&mut self, challenge: &str, user: &str) -> Result<String, Error> {
        let made = self.device.create(&b64url_decode(challenge)?, true);
        user.clone_into(&mut self.user);
        let id = b64url_encode(self.device.id());
        Ok(format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","attestationObject":"{}","transports":["internal"]}},"clientExtensionResults":{{}}}}"#,
            b64url_encode(&made.client_data),
            b64url_encode(&made.attestation_object),
        ))
    }

    pub(crate) fn get(&mut self, challenge: &str) -> Result<String, Error> {
        let said = self.device.get(&b64url_decode(challenge)?, true);
        let id = b64url_encode(self.device.id());
        Ok(format!(
            r#"{{"id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{}","authenticatorData":"{}","signature":"{}","userHandle":"{}"}},"clientExtensionResults":{{}}}}"#,
            b64url_encode(&said.client_data),
            b64url_encode(&said.authenticator_data),
            b64url_encode(&said.signature),
            self.user,
        ))
    }
}
