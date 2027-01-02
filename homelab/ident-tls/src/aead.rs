use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{AeadInOut as _, KeyInit as _};
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, KeyBlockShape, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls12AeadAlgorithm, Tls13AeadAlgorithm, UnsupportedOperationError, make_tls12_aad,
    make_tls13_aad,
};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

const TAG_LEN: usize = 16;
const TLS12_FIXED_IV_LEN: usize = 4;
const TLS12_EXPLICIT_NONCE_LEN: usize = 8;

pub(crate) static TLS13_AES_128_GCM: Tls13Aes128GcmAlg = Tls13Aes128GcmAlg;
pub(crate) static TLS13_AES_256_GCM: Tls13Aes256GcmAlg = Tls13Aes256GcmAlg;
pub(crate) static TLS13_CHACHA20_POLY1305: Tls13ChaChaAlg = Tls13ChaChaAlg;
pub(crate) static TLS12_AES_128_GCM: Tls12Aes128GcmAlg = Tls12Aes128GcmAlg;
pub(crate) static TLS12_AES_256_GCM: Tls12Aes256GcmAlg = Tls12Aes256GcmAlg;

macro_rules! impl_tls13_aead {
    ($alg:ident, $cipher:ty, $key_len:literal, $enc:ident, $dec:ident, $secret_variant:ident) => {
        pub(crate) struct $alg;

        impl Tls13AeadAlgorithm for $alg {
            fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
                Box::new($enc {
                    key: key.as_ref().to_vec(),
                    iv,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
                Box::new($dec {
                    key: key.as_ref().to_vec(),
                    iv,
                })
            }

            fn key_len(&self) -> usize {
                $key_len
            }

            fn extract_keys(
                &self,
                key: AeadKey,
                iv: Iv,
            ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                Ok(ConnectionTrafficSecrets::$secret_variant { key, iv })
            }
        }

        struct $enc {
            key: Vec<u8>,
            iv: Iv,
        }

        impl Drop for $enc {
            fn drop(&mut self) {
                use zeroize::Zeroize as _;
                self.key.zeroize();
            }
        }

        impl MessageEncrypter for $enc {
            fn encrypt(
                &mut self,
                msg: OutboundPlainMessage<'_>,
                seq: u64,
            ) -> Result<OutboundOpaqueMessage, Error> {
                let cipher = <$cipher>::new_from_slice(&self.key)
                    .map_err(|_| Error::General("invalid AEAD key length".to_owned()))?;
                let total_len = self.encrypted_payload_len(msg.payload.len());
                let mut payload = PrefixedPayload::with_capacity(total_len);
                payload.extend_from_chunks(&msg.payload);
                payload.extend_from_slice(&msg.typ.to_array());
                let aad = make_tls13_aad(total_len);
                let nonce = Nonce::new(&self.iv, seq);
                let tag = cipher
                    .encrypt_inout_detached((&nonce.0).into(), &aad, payload.as_mut().into())
                    .map_err(|_| Error::EncryptError)?;
                payload.extend_from_slice(tag.as_slice());
                Ok(OutboundOpaqueMessage::new(
                    ContentType::ApplicationData,
                    ProtocolVersion::TLSv1_2,
                    payload,
                ))
            }

            fn encrypted_payload_len(&self, payload_len: usize) -> usize {
                payload_len.saturating_add(1).saturating_add(TAG_LEN)
            }
        }

        struct $dec {
            key: Vec<u8>,
            iv: Iv,
        }

        impl Drop for $dec {
            fn drop(&mut self) {
                use zeroize::Zeroize as _;
                self.key.zeroize();
            }
        }

        impl MessageDecrypter for $dec {
            fn decrypt<'a>(
                &mut self,
                mut msg: InboundOpaqueMessage<'a>,
                seq: u64,
            ) -> Result<InboundPlainMessage<'a>, Error> {
                if msg.payload.len() < TAG_LEN {
                    return Err(Error::DecryptError);
                }
                let cipher =
                    <$cipher>::new_from_slice(&self.key).map_err(|_| Error::DecryptError)?;
                let aad = make_tls13_aad(msg.payload.len());
                let nonce = Nonce::new(&self.iv, seq);
                let ct_len = msg.payload.len().saturating_sub(TAG_LEN);
                let (ct, tag_bytes) = msg
                    .payload
                    .split_at_mut_checked(ct_len)
                    .ok_or(Error::DecryptError)?;
                let tag_arr: [u8; TAG_LEN] =
                    (*tag_bytes).try_into().map_err(|_| Error::DecryptError)?;
                cipher
                    .decrypt_inout_detached((&nonce.0).into(), &aad, ct.into(), (&tag_arr).into())
                    .map_err(|_| Error::DecryptError)?;
                msg.payload.truncate(ct_len);
                msg.into_tls13_unpadded_message()
            }
        }
    };
}

impl_tls13_aead!(
    Tls13Aes128GcmAlg,
    Aes128Gcm,
    16,
    Tls13Aes128Enc,
    Tls13Aes128Dec,
    Aes128Gcm
);
impl_tls13_aead!(
    Tls13Aes256GcmAlg,
    Aes256Gcm,
    32,
    Tls13Aes256Enc,
    Tls13Aes256Dec,
    Aes256Gcm
);
impl_tls13_aead!(
    Tls13ChaChaAlg,
    ChaCha20Poly1305,
    32,
    Tls13ChaChaEnc,
    Tls13ChaChaDec,
    Chacha20Poly1305
);

macro_rules! impl_tls12_gcm {
    ($alg:ident, $cipher:ty, $key_len:literal, $enc:ident, $dec:ident, $secret_variant:ident) => {
        pub(crate) struct $alg;

        impl Tls12AeadAlgorithm for $alg {
            fn encrypter(
                &self,
                key: AeadKey,
                write_iv: &[u8],
                explicit: &[u8],
            ) -> Box<dyn MessageEncrypter> {
                let mut fixed_iv = [0u8; TLS12_FIXED_IV_LEN];
                if let Some(src) = write_iv.first_chunk::<TLS12_FIXED_IV_LEN>() {
                    fixed_iv = *src;
                }
                let mut iv_salt = [0u8; TLS12_EXPLICIT_NONCE_LEN];
                if let Some(src) = explicit.first_chunk::<TLS12_EXPLICIT_NONCE_LEN>() {
                    iv_salt = *src;
                }
                Box::new($enc {
                    key: key.as_ref().to_vec(),
                    fixed_iv,
                    iv_salt,
                })
            }

            fn decrypter(&self, key: AeadKey, iv: &[u8]) -> Box<dyn MessageDecrypter> {
                let mut fixed_iv = [0u8; TLS12_FIXED_IV_LEN];
                if let Some(src) = iv.first_chunk::<TLS12_FIXED_IV_LEN>() {
                    fixed_iv = *src;
                }
                Box::new($dec {
                    key: key.as_ref().to_vec(),
                    fixed_iv,
                })
            }

            fn key_block_shape(&self) -> KeyBlockShape {
                KeyBlockShape {
                    enc_key_len: $key_len,
                    fixed_iv_len: TLS12_FIXED_IV_LEN,
                    explicit_nonce_len: TLS12_EXPLICIT_NONCE_LEN,
                }
            }

            fn extract_keys(
                &self,
                key: AeadKey,
                write_iv: &[u8],
                explicit: &[u8],
            ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
                let mut iv_bytes = [0u8; 12];
                if let Some(dst) = iv_bytes.get_mut(..TLS12_FIXED_IV_LEN)
                    && let Some(src) = write_iv.get(..TLS12_FIXED_IV_LEN)
                {
                    dst.copy_from_slice(src);
                }
                if let Some(dst) = iv_bytes.get_mut(TLS12_FIXED_IV_LEN..)
                    && let Some(src) = explicit.get(..TLS12_EXPLICIT_NONCE_LEN)
                {
                    dst.copy_from_slice(src);
                }
                Ok(ConnectionTrafficSecrets::$secret_variant {
                    key,
                    iv: Iv::new(iv_bytes),
                })
            }
        }

        struct $enc {
            key: Vec<u8>,
            fixed_iv: [u8; TLS12_FIXED_IV_LEN],
            iv_salt: [u8; TLS12_EXPLICIT_NONCE_LEN],
        }

        impl Drop for $enc {
            fn drop(&mut self) {
                use zeroize::Zeroize as _;
                self.key.zeroize();
            }
        }

        impl MessageEncrypter for $enc {
            fn encrypt(
                &mut self,
                msg: OutboundPlainMessage<'_>,
                seq: u64,
            ) -> Result<OutboundOpaqueMessage, Error> {
                let cipher = <$cipher>::new_from_slice(&self.key)
                    .map_err(|_| Error::General("invalid AEAD key length".to_owned()))?;
                let seq_bytes = seq.to_be_bytes();
                let mut explicit = [0u8; TLS12_EXPLICIT_NONCE_LEN];
                for ((dst, salt), s) in explicit
                    .iter_mut()
                    .zip(self.iv_salt.iter())
                    .zip(seq_bytes.iter())
                {
                    *dst = salt ^ s;
                }
                let mut nonce = [0u8; 12];
                if let Some(dst) = nonce.get_mut(..TLS12_FIXED_IV_LEN) {
                    dst.copy_from_slice(&self.fixed_iv);
                }
                if let Some(dst) = nonce.get_mut(TLS12_FIXED_IV_LEN..) {
                    dst.copy_from_slice(&explicit);
                }
                let aad = make_tls12_aad(seq, msg.typ, msg.version, msg.payload.len());
                let total_len = self.encrypted_payload_len(msg.payload.len());
                let mut payload = PrefixedPayload::with_capacity(total_len);
                payload.extend_from_slice(&explicit);
                payload.extend_from_chunks(&msg.payload);
                let ct_slice = payload
                    .as_mut()
                    .get_mut(TLS12_EXPLICIT_NONCE_LEN..)
                    .ok_or(Error::EncryptError)?;
                let tag = cipher
                    .encrypt_inout_detached((&nonce).into(), &aad, ct_slice.into())
                    .map_err(|_| Error::EncryptError)?;
                payload.extend_from_slice(tag.as_slice());
                Ok(OutboundOpaqueMessage::new(msg.typ, msg.version, payload))
            }

            fn encrypted_payload_len(&self, payload_len: usize) -> usize {
                TLS12_EXPLICIT_NONCE_LEN
                    .saturating_add(payload_len)
                    .saturating_add(TAG_LEN)
            }
        }

        struct $dec {
            key: Vec<u8>,
            fixed_iv: [u8; TLS12_FIXED_IV_LEN],
        }

        impl Drop for $dec {
            fn drop(&mut self) {
                use zeroize::Zeroize as _;
                self.key.zeroize();
            }
        }

        impl MessageDecrypter for $dec {
            fn decrypt<'a>(
                &mut self,
                mut msg: InboundOpaqueMessage<'a>,
                seq: u64,
            ) -> Result<InboundPlainMessage<'a>, Error> {
                let min_len = TLS12_EXPLICIT_NONCE_LEN.saturating_add(TAG_LEN);
                if msg.payload.len() < min_len {
                    return Err(Error::DecryptError);
                }
                let cipher =
                    <$cipher>::new_from_slice(&self.key).map_err(|_| Error::DecryptError)?;
                let mut nonce = [0u8; 12];
                if let Some(dst) = nonce.get_mut(..TLS12_FIXED_IV_LEN) {
                    dst.copy_from_slice(&self.fixed_iv);
                }
                if let Some(src) = msg.payload.get(..TLS12_EXPLICIT_NONCE_LEN)
                    && let Some(dst) = nonce.get_mut(TLS12_FIXED_IV_LEN..)
                {
                    dst.copy_from_slice(src);
                }
                let pt_len = msg.payload.len().saturating_sub(min_len);
                let aad = make_tls12_aad(seq, msg.typ, msg.version, pt_len);
                let tag_offset = TLS12_EXPLICIT_NONCE_LEN.saturating_add(pt_len);
                let (_, after_nonce) = msg
                    .payload
                    .split_at_mut_checked(TLS12_EXPLICIT_NONCE_LEN)
                    .ok_or(Error::DecryptError)?;
                let (ct, tag_bytes) = after_nonce
                    .split_at_mut_checked(pt_len)
                    .ok_or(Error::DecryptError)?;
                let tag_arr: [u8; TAG_LEN] =
                    (*tag_bytes).try_into().map_err(|_| Error::DecryptError)?;
                cipher
                    .decrypt_inout_detached((&nonce).into(), &aad, ct.into(), (&tag_arr).into())
                    .map_err(|_| Error::DecryptError)?;
                let _ = tag_offset;
                msg.payload
                    .copy_within(TLS12_EXPLICIT_NONCE_LEN..tag_offset, 0);
                msg.payload.truncate(pt_len);
                Ok(msg.into_plain_message())
            }
        }
    };
}

impl_tls12_gcm!(
    Tls12Aes128GcmAlg,
    Aes128Gcm,
    16,
    Tls12Aes128Enc,
    Tls12Aes128Dec,
    Aes128Gcm
);
impl_tls12_gcm!(
    Tls12Aes256GcmAlg,
    Aes256Gcm,
    32,
    Tls12Aes256Enc,
    Tls12Aes256Dec,
    Aes256Gcm
);
