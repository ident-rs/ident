use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

use super::shape::{self, Created, Inner, Outer};
use crate::cose::LONGEST_SIGNATURE;
use crate::error::{Error, ErrorKind};
use crate::options::Transport;
use crate::response::{AuthenticationResponse, RegistrationResponse};
use crate::{
    MAX_ATTESTATION_OBJECT, MAX_AUTHENTICATOR_DATA, MAX_CLIENT_DATA_JSON, MAX_CREDENTIAL_ID,
    MAX_USER_HANDLE,
};

fn refuse<E: de::Error>(kind: ErrorKind) -> E {
    E::custom(Error::new(kind))
}

fn once<T, E: de::Error>(slot: &mut Option<T>, value: T) -> Result<(), E> {
    if slot.is_some() {
        return Err(refuse(ErrorKind::Malformed));
    }
    *slot = Some(value);
    Ok(())
}

fn decode<E: de::Error>(text: &str) -> Result<Vec<u8>, E> {
    ident_base::b64url_decode(text).map_err(|_| refuse(ErrorKind::Malformed))
}

macro_rules! refusing {
    () => {};
    (bool $($rest:tt)*) => {
        fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (i64 $($rest:tt)*) => {
        fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (u64 $($rest:tt)*) => {
        fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (f64 $($rest:tt)*) => {
        fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (str $($rest:tt)*) => {
        fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (unit $($rest:tt)*) => {
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (seq $($rest:tt)*) => {
        fn visit_seq<A: SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
    (map $($rest:tt)*) => {
        fn visit_map<A: MapAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Err(refuse(ErrorKind::Malformed))
        }
        refusing!($($rest)*);
    };
}

struct Name<T>(&'static str, fn(&[u8]) -> T);

impl<T> Visitor<'_> for Name<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a member name of ")?;
        f.write_str(self.0)
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<T, E> {
        Ok((self.1)(name.as_bytes()))
    }
}

impl<'de, T> DeserializeSeed<'de> for Name<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<T, D::Error> {
        d.deserialize_str(self)
    }
}

struct Any<V>(V);

impl<'de, V: Visitor<'de>> DeserializeSeed<'de> for Any<V> {
    type Value = V::Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<V::Value, D::Error> {
        d.deserialize_any(self.0)
    }
}

struct Text(usize);

impl<'de> Visitor<'de> for Text {
    type Value = String;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a base64url text")
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<String, E> {
        if shape::fits(text.len(), self.0) {
            Ok(String::from(text))
        } else {
            Err(refuse(ErrorKind::TooLarge))
        }
    }

    refusing!(bool i64 u64 f64 unit seq map);
}

struct Kind;

impl<'de> Visitor<'de> for Kind {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the credential type")
    }

    fn visit_str<E: de::Error>(self, kind: &str) -> Result<(), E> {
        if shape::public_key(kind.as_bytes()) {
            Ok(())
        } else {
            Err(refuse(ErrorKind::Malformed))
        }
    }

    refusing!(bool i64 u64 f64 unit seq map);
}

struct Results;

impl<'de> Visitor<'de> for Results {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("client extension results")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key::<IgnoredAny>()?.is_some() {
            map.next_value::<IgnoredAny>()?;
        }
        Ok(())
    }

    refusing!(bool i64 u64 f64 str unit seq);
}

struct Entry;

impl<'de> Visitor<'de> for Entry {
    type Value = Option<Transport>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a transport name")
    }

    fn visit_str<E: de::Error>(self, name: &str) -> Result<Option<Transport>, E> {
        Ok(Transport::parse(name).ok())
    }

    refusing!(bool i64 u64 f64 unit seq map);
}

struct Transports;

impl<'de> Visitor<'de> for Transports {
    type Value = Vec<Transport>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of transport names")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut names: A) -> Result<Vec<Transport>, A::Error> {
        let mut named = Vec::new();
        while let Some(transport) = names.next_element_seed(Any(Entry))? {
            named.extend(transport);
        }
        Ok(named)
    }

    refusing!(bool i64 u64 f64 str unit map);
}

trait Parts: Sized {
    type Response;
    const WHOLE: &'static str;
    const MEMBER: &'static str;

    fn read<'de, A: MapAccess<'de>>(map: A) -> Result<Self, A::Error>;

    fn build(parts: Self, raw_id: &[u8]) -> Result<Self::Response, Error>;
}

struct Asserted {
    client_data: Vec<u8>,
    authenticator_data: Vec<u8>,
    signature: Vec<u8>,
    user_handle: Option<Vec<u8>>,
}

impl Parts for Asserted {
    type Response = AuthenticationResponse;
    const WHOLE: &'static str = "an authentication response";
    const MEMBER: &'static str = "an assertion response";

    fn read<'de, A: MapAccess<'de>>(mut map: A) -> Result<Self, A::Error> {
        let mut client_data = None;
        let mut authenticator_data = None;
        let mut signature = None;
        let mut user_handle = None;
        while let Some(name) = map.next_key_seed(Name(Self::MEMBER, shape::inner))? {
            match name {
                Inner::ClientData => once::<_, A::Error>(
                    &mut client_data,
                    map.next_value_seed(Any(Text(MAX_CLIENT_DATA_JSON)))?,
                )?,
                Inner::AuthenticatorData => once::<_, A::Error>(
                    &mut authenticator_data,
                    map.next_value_seed(Any(Text(MAX_AUTHENTICATOR_DATA)))?,
                )?,
                Inner::Signature => once::<_, A::Error>(
                    &mut signature,
                    map.next_value_seed(Any(Text(LONGEST_SIGNATURE)))?,
                )?,
                Inner::UserHandle => once::<_, A::Error>(
                    &mut user_handle,
                    map.next_value_seed(Any(Text(MAX_USER_HANDLE)))?,
                )?,
                Inner::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(client_data), Some(authenticator_data), Some(signature)) =
            (client_data, authenticator_data, signature)
        else {
            return Err(refuse(ErrorKind::Malformed));
        };
        Ok(Self {
            client_data: decode(&client_data)?,
            authenticator_data: decode(&authenticator_data)?,
            signature: decode(&signature)?,
            user_handle: user_handle.as_deref().map(decode::<A::Error>).transpose()?,
        })
    }

    fn build(parts: Self, raw_id: &[u8]) -> Result<AuthenticationResponse, Error> {
        AuthenticationResponse::new(
            raw_id,
            &parts.client_data,
            &parts.authenticator_data,
            &parts.signature,
            parts.user_handle.as_deref(),
        )
    }
}

struct Attested {
    client_data: Vec<u8>,
    attestation_object: Vec<u8>,
    transports: Vec<Transport>,
}

impl Parts for Attested {
    type Response = RegistrationResponse;
    const WHOLE: &'static str = "a registration response";
    const MEMBER: &'static str = "an attestation response";

    fn read<'de, A: MapAccess<'de>>(mut map: A) -> Result<Self, A::Error> {
        let mut client_data = None;
        let mut attestation_object = None;
        let mut transports = None;
        while let Some(name) = map.next_key_seed(Name(Self::MEMBER, shape::created))? {
            match name {
                Created::ClientData => once::<_, A::Error>(
                    &mut client_data,
                    map.next_value_seed(Any(Text(MAX_CLIENT_DATA_JSON)))?,
                )?,
                Created::AttestationObject => once::<_, A::Error>(
                    &mut attestation_object,
                    map.next_value_seed(Any(Text(MAX_ATTESTATION_OBJECT)))?,
                )?,
                Created::Transports => {
                    once::<_, A::Error>(&mut transports, map.next_value_seed(Any(Transports))?)?;
                }
                Created::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(client_data), Some(attestation_object)) = (client_data, attestation_object)
        else {
            return Err(refuse(ErrorKind::Malformed));
        };
        Ok(Self {
            client_data: decode(&client_data)?,
            attestation_object: decode(&attestation_object)?,
            transports: transports.unwrap_or_default(),
        })
    }

    fn build(parts: Self, raw_id: &[u8]) -> Result<RegistrationResponse, Error> {
        RegistrationResponse::new(
            raw_id,
            &parts.client_data,
            &parts.attestation_object,
            &parts.transports,
        )
    }
}

struct Member<P>(PhantomData<P>);

impl<'de, P: Parts> Visitor<'de> for Member<P> {
    type Value = P;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(P::MEMBER)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<P, A::Error> {
        P::read(map)
    }

    refusing!(bool i64 u64 f64 str unit seq);
}

struct Whole<P>(PhantomData<P>);

impl<'de, P: Parts> Visitor<'de> for Whole<P> {
    type Value = P::Response;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(P::WHOLE)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<P::Response, A::Error> {
        let mut id = None;
        let mut raw_id = None;
        let mut kind = None;
        let mut parts = None;
        let mut results = None;
        while let Some(name) = map.next_key_seed(Name(P::WHOLE, shape::outer))? {
            match name {
                Outer::Id => once::<_, A::Error>(
                    &mut id,
                    map.next_value_seed(Any(Text(MAX_CREDENTIAL_ID)))?,
                )?,
                Outer::RawId => once::<_, A::Error>(
                    &mut raw_id,
                    map.next_value_seed(Any(Text(MAX_CREDENTIAL_ID)))?,
                )?,
                Outer::Kind => once::<_, A::Error>(&mut kind, map.next_value_seed(Any(Kind))?)?,
                Outer::Response => {
                    once::<_, A::Error>(
                        &mut parts,
                        map.next_value_seed(Any(Member::<P>(PhantomData)))?,
                    )?;
                }
                Outer::Results => {
                    once::<_, A::Error>(&mut results, map.next_value_seed(Any(Results))?)?;
                }
                Outer::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(id), Some(raw_id), Some(()), Some(parts), Some(())) =
            (id, raw_id, kind, parts, results)
        else {
            return Err(refuse(ErrorKind::Malformed));
        };
        if !shape::same(id.as_bytes(), raw_id.as_bytes()) {
            return Err(refuse(ErrorKind::Malformed));
        }
        let raw_id = decode::<A::Error>(&raw_id)?;
        P::build(parts, &raw_id).map_err(<A::Error as de::Error>::custom)
    }

    refusing!(bool i64 u64 f64 str unit seq);
}

impl<'de> Deserialize<'de> for AuthenticationResponse {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Whole::<Asserted>(PhantomData))
    }
}

impl<'de> Deserialize<'de> for RegistrationResponse {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Whole::<Attested>(PhantomData))
    }
}
