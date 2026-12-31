use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use ident_base::Secret;
use ident_expose::Expose as _;
use zeroize::Zeroizing;

use crate::FOLLOWUP_MAX_AGE_SECS;

const MAIL: u8 = 1;
const PURGE: u8 = 2;
const DATED: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Plain<'a> {
    Mail {
        template: u8,
        account: &'a [u8; 16],
        username: &'a str,
        to: &'a str,
        link: Option<&'a str>,
        end: Option<u64>,
    },
    Purge {
        account: &'a [u8; 16],
    },
}

#[derive(Clone, Copy)]
pub(crate) struct Sealed<'a> {
    version: u32,
    at: u64,
    nonce: [u8; 12],
    body: &'a [u8],
}

impl Sealed<'_> {
    pub(crate) const fn version(&self) -> u32 {
        self.version
    }

    pub(crate) const fn at(&self) -> u64 {
        self.at
    }
}

pub(crate) const fn expired(at: u64, now: u64) -> bool {
    now.saturating_sub(at) > FOLLOWUP_MAX_AGE_SECS
}

pub(crate) fn write(plain: Plain<'_>) -> Option<Zeroizing<Vec<u8>>> {
    match plain {
        Plain::Mail {
            template,
            account,
            username,
            to,
            link,
            end,
        } => {
            let named = u8::try_from(username.len()).ok()?;
            let length = u8::try_from(to.len()).ok()?;
            let link = link.unwrap_or_default();
            let kind = end.map_or_else(
                || vec![MAIL],
                |end| [&[DATED][..], &end.to_be_bytes()].concat(),
            );
            let parts: [&[u8]; 8] = [
                &kind,
                &[template],
                account,
                &[named],
                username.as_bytes(),
                &[length],
                to.as_bytes(),
                link.as_bytes(),
            ];
            Some(Zeroizing::new(parts.concat()))
        }
        Plain::Purge { account } => {
            let parts: [&[u8]; 2] = [&[PURGE], account];
            Some(Zeroizing::new(parts.concat()))
        }
    }
}

fn counted(bytes: &[u8]) -> Option<(&str, &[u8])> {
    let (&length, rest) = bytes.split_first()?;
    let (text, rest) = rest.split_at_checked(usize::from(length))?;
    Some((core::str::from_utf8(text).ok()?, rest))
}

pub(crate) fn read(bytes: &[u8]) -> Option<Plain<'_>> {
    match bytes.split_first()? {
        (&kind @ (MAIL | DATED), rest) => {
            let (end, rest) = if kind == DATED {
                let (end, rest) = rest.split_first_chunk()?;
                (Some(u64::from_be_bytes(*end)), rest)
            } else {
                (None, rest)
            };
            let (&template, rest) = rest.split_first()?;
            let (account, rest) = rest.split_first_chunk()?;
            let (username, rest) = counted(rest)?;
            let (to, link) = counted(rest)?;
            let link = core::str::from_utf8(link).ok()?;
            Some(Plain::Mail {
                template,
                account,
                username,
                to,
                link: (!link.is_empty()).then_some(link),
                end,
            })
        }
        (&PURGE, rest) => Some(Plain::Purge {
            account: rest.try_into().ok()?,
        }),
        _ => None,
    }
}

pub(crate) fn parts(sealed: &[u8]) -> Option<Sealed<'_>> {
    let (version, rest) = sealed.split_first_chunk()?;
    let (at, rest) = rest.split_first_chunk()?;
    let (nonce, body) = rest.split_first_chunk()?;
    Some(Sealed {
        version: u32::from_be_bytes(*version),
        at: u64::from_be_bytes(*at),
        nonce: *nonce,
        body,
    })
}

pub(crate) fn seal(
    key: &Secret<32>,
    label: &[u8],
    (version, at): (u32, u64),
    nonce: [u8; 12],
    plain: &[u8],
) -> Option<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key.expose()).ok()?;
    let aad = aad(label, version, at);
    let body = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plain,
                aad: &aad,
            },
        )
        .ok()?;
    let parts: [&[u8]; 4] = [&version.to_be_bytes(), &at.to_be_bytes(), &nonce, &body];
    Some(parts.concat())
}

pub(crate) fn open(
    key: &Secret<32>,
    label: &[u8],
    sealed: &Sealed<'_>,
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key.expose()).ok()?;
    let aad = aad(label, sealed.version, sealed.at);
    cipher
        .decrypt(
            &sealed.nonce.into(),
            Payload {
                msg: sealed.body,
                aad: &aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

fn aad(label: &[u8], version: u32, at: u64) -> Vec<u8> {
    [label, &version.to_be_bytes(), &at.to_be_bytes()].concat()
}

#[cfg(test)]
mod tests {
    use ident_base::Secret;

    use crate::{LOGOUT_AAD_LABEL, QUEUE_AAD_LABEL};

    use super::{Plain, expired, open, parts, read, seal, write};

    const ACCOUNT: [u8; 16] = [7; 16];

    fn written(plain: Plain<'_>) -> Option<Vec<u8>> {
        write(plain).map(|bytes| bytes.to_vec())
    }

    #[test]
    fn a_followup_is_past_its_age_only_after_the_bound() {
        for (at, now, over) in [
            (1_000, 1_000, false),
            (1_000, 87_399, false),
            (1_000, 87_400, false),
            (1_000, 87_401, true),
            (1_001, 1_000, false),
            (0, u64::MAX, true),
        ] {
            assert_eq!(expired(at, now), over, "{at} {now}");
        }
    }

    #[test]
    fn a_followup_in_clear_is_written_exactly_and_read_back() {
        let bare = Plain::Mail {
            template: 3,
            account: &ACCOUNT,
            username: "u-1",
            to: "a@b",
            link: None,
            end: None,
        };
        let linked = Plain::Mail {
            template: 1,
            account: &ACCOUNT,
            username: "u-1",
            to: "a@b",
            link: Some("/x"),
            end: None,
        };
        let dated = Plain::Mail {
            template: 6,
            account: &ACCOUNT,
            username: "u-1",
            to: "a@b",
            link: None,
            end: Some(258),
        };
        let purge = Plain::Purge { account: &ACCOUNT };
        let head = |start: &[u8], rest: &[u8]| [start, &ACCOUNT, rest].concat();
        for (plain, bytes) in [
            (bare, head(&[1, 3], b"\x03u-1\x03a@b")),
            (linked, head(&[1, 1], b"\x03u-1\x03a@b/x")),
            (
                dated,
                head(&[3, 0, 0, 0, 0, 0, 0, 1, 2, 6], b"\x03u-1\x03a@b"),
            ),
            (purge, head(&[2], b"")),
        ] {
            assert_eq!(written(plain).as_deref(), Some(bytes.as_slice()));
            assert!(read(&bytes) == Some(plain));
        }
        let long = "a".repeat(256);
        for (username, to) in [("u", long.as_str()), (&long, "a@b")] {
            let mail = Plain::Mail {
                template: 3,
                account: &ACCOUNT,
                username,
                to,
                link: None,
                end: None,
            };
            assert_eq!(written(mail), None);
        }
    }

    #[test]
    fn bytes_that_are_no_followup_are_not_read() {
        let name = [&[1, 3][..], &ACCOUNT, b"\x04u-1"].concat();
        let short = [&[1, 3][..], &ACCOUNT, b"\x01u\x04a@b"].concat();
        let text = [&[1, 3][..], &ACCOUNT, b"\x01u\x01\xff"].concat();
        let link = [&[1, 3][..], &ACCOUNT, b"\x01u\x01a\xff"].concat();
        let after = [&[2][..], &ACCOUNT, &[0]].concat();
        let kind = [&[4][..], &ACCOUNT].concat();
        for bytes in [
            &[][..],
            &[1],
            &[2, 7],
            &name,
            &short,
            &text,
            &link,
            &after,
            &kind,
        ] {
            assert!(read(bytes).is_none(), "{bytes:?}");
        }
    }

    #[test]
    fn a_link_is_sealed_as_another_implementation_seals_it() -> Result<(), String> {
        let text = |text: &str| ident_base::b64url_decode(text).map_err(|e| format!("{e:?}"));
        let key = Secret::from_b64url("cuLxH5eZyEV4LBe2HpP8n1hZIDVcIS2KlxGonZ7WSsE")
            .map_err(|e| format!("{e:?}"))?;
        let link = "/link#BwcHBwcHBwcHBwcHBwcHBw.q6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s";
        let plain = written(Plain::Mail {
            template: 2,
            account: &ACCOUNT,
            username: "ada",
            to: "ada@example.org",
            link: Some(link),
            end: None,
        })
        .ok_or("nothing written")?;
        let sealed =
            seal(&key, QUEUE_AAD_LABEL, (2, 1_000_005), [3; 12], &plain).ok_or("nothing sealed")?;
        assert_eq!(
            sealed,
            text(
                "AAAAAgAAAAAAD0JFAwMDAwMDAwMDAwMDplw9aZMZySpzjpDGpKKvjI_4C_ubFRVcV04_gB6dXSvJDE-xFaxB1WXyi_gnc19-J3yqdLSpt78jpRivkb6PnOEGUX7Wak0z7QGRaquQaBfTUnIqr5FiYHkvX3XRNdHPF7nvAW2MFIv5gIqgo2DLqWGU584ODtNKbcJGaM38"
            )?
        );
        Ok(())
    }

    #[test]
    fn a_sealed_followup_opens_only_as_it_was_sealed() -> Result<(), String> {
        let key = Secret::new([1; 32]);
        let sealed =
            seal(&key, QUEUE_AAD_LABEL, (2, 9), [3; 12], b"plain").ok_or("nothing sealed")?;
        assert_eq!(sealed.len(), 4 + 8 + 12 + 5 + 16);
        let opened = |bytes: &[u8], key: &Secret<32>| {
            let cut = parts(bytes)?;
            open(key, QUEUE_AAD_LABEL, &cut).map(|plain| plain.to_vec())
        };
        assert_eq!(opened(&sealed, &key).as_deref(), Some(&b"plain"[..]));
        assert_eq!(opened(&sealed, &Secret::new([2; 32])), None);
        for at in 0..sealed.len() {
            let mut bent = sealed.clone();
            if let Some(byte) = bent.get_mut(at) {
                *byte ^= 1;
            }
            assert_eq!(opened(&bent, &key), None, "byte {at}");
        }
        let cut = parts(&sealed).ok_or("no parts")?;
        assert_eq!((cut.version(), cut.at()), (2, 9));
        assert!(open(&key, LOGOUT_AAD_LABEL, &cut).is_none());
        assert!(parts(sealed.get(..23).ok_or("short")?).is_none());
        assert_eq!(opened(sealed.get(..24).ok_or("short")?, &key), None);
        Ok(())
    }
}
