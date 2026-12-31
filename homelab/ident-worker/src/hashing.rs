use ident_accounts::{HashReply, HashRequest};
use ident_base::{Secret, SecretBytes};
use ident_expose::Expose as _;
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};
use ident_host::SecretsError;
use js_sys::Uint8Array;
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;

use crate::EnvSecrets;
use crate::js::console_error;

#[wasm_bindgen]
pub fn hash(frame: &Uint8Array, env: JsValue) -> Uint8Array {
    let secrets = EnvSecrets::new(env);
    let made = reply(SecretBytes::new(frame.to_vec()), |n| secrets.pepper(n));
    let reply = made.unwrap_or_else(|Untagged { reply, why }| {
        console_error(&format!("no hash was computed: {why}"));
        reply
    });
    Uint8Array::from(reply.encode().expose())
}

struct Untagged {
    reply: HashReply,
    why: String,
}

impl From<String> for Untagged {
    fn from(why: String) -> Self {
        Self {
            reply: HashReply::Unavailable,
            why,
        }
    }
}

fn reply(
    frame: SecretBytes,
    pepper: impl FnOnce(u32) -> Result<Option<Secret<32>>, SecretsError>,
) -> Result<HashReply, Untagged> {
    let request = HashRequest::decode(frame).map_err(|e| format!("the frame is {:?}", e.kind()))?;
    let version = request.pepper().get();
    let held = pepper(version).map_err(|e| format!("the pepper {version} is {e:?}"))?;
    let (Some(id), Some(key)) = (u8::try_from(version).ok(), held) else {
        return Err(Untagged {
            reply: HashReply::PepperMissing,
            why: format!("the pepper {version} is not held"),
        });
    };
    let refused = |e: ident_factor::Error| format!("the hash is refused: {:?}", e.kind());
    let pepper = Pepper::new(PepperId::new(id), key.expose().to_vec()).map_err(refused)?;
    let cost = Cost::new(
        Memory::kib(request.memory_kib()),
        Passes::new(request.passes()),
        Lanes::new(request.lanes()),
    )
    .map_err(refused)?;
    let tag = password_tag(request.password(), request.salt(), cost, &pepper).map_err(refused)?;
    Ok(HashReply::Tag(tag))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use ident_accounts::HashReply;
    use ident_base::{Secret, SecretBytes};
    use ident_expose::Expose as _;
    use ident_host::SecretsError;

    use super::{Untagged, reply};

    /// By node's `crypto.argon2Sync`.
    const TAG: [u8; 32] = [
        16, 228, 240, 128, 139, 136, 213, 175, 160, 111, 62, 92, 167, 10, 46, 215, 133, 126, 237,
        186, 83, 89, 202, 229, 218, 38, 67, 206, 50, 249, 137, 240,
    ];

    fn frame(pepper: u32) -> Vec<u8> {
        let mut frame = vec![1];
        for number in [pepper, 19_456, 2, 1] {
            frame.extend(number.to_be_bytes());
        }
        frame.extend([7; 16]);
        frame.extend(b"correct horse battery staple");
        frame
    }

    type Said = (Vec<u8>, Option<String>);

    fn said(made: Result<HashReply, Untagged>) -> Said {
        let (reply, why) = match made {
            Ok(reply) => (reply, None),
            Err(Untagged { reply, why }) => (reply, Some(why)),
        };
        (reply.encode().expose().to_vec(), why)
    }

    fn asked(bytes: Vec<u8>, held: u32) -> (Said, Option<u32>) {
        let seen = Cell::new(None);
        let made = reply(SecretBytes::new(bytes), |version| {
            seen.set(Some(version));
            Ok((version == held).then(|| Secret::new([9; 32])))
        });
        (said(made), seen.get())
    }

    #[test]
    fn a_frame_is_answered_by_the_tag_under_the_pepper_it_names() {
        let tag = [&[1, 1], TAG.as_slice()].concat();
        assert_eq!(asked(frame(3), 3), ((tag, None), Some(3)));
    }

    #[test]
    fn a_version_that_is_not_held_is_a_missing_pepper() {
        let missing = |why: &str| (vec![1, 2], Some(why.to_owned()));
        for (version, held, why) in [
            (2, 3, "the pepper 2 is not held"),
            (256, 256, "the pepper 256 is not held"),
        ] {
            assert_eq!(asked(frame(version), held), (missing(why), Some(version)));
        }
    }

    #[test]
    fn what_is_no_frame_or_no_pepper_is_refused_without_a_byte_of_it() {
        let refused = |why: &str| (vec![1, 3], Some(why.to_owned()));
        for (length, why) in [
            (9, "the frame is Malformed"),
            (546, "the frame is TooLarge"),
        ] {
            assert_eq!(asked(vec![1; length], 3), (refused(why), None));
        }
        let broken = reply(SecretBytes::new(frame(3)), |_| Err(SecretsError::Malformed));
        assert_eq!(said(broken), refused("the pepper 3 is Malformed"));
    }
}
