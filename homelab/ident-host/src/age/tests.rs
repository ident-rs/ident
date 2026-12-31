use base64ct::{Base64Unpadded, Encoding as _};
use ident_base::Secret;
use ident_expose::Expose as _;
use ident_testkit::vectors::{Outcome, Vector, run};
use ident_testkit::{seeded, unhex, vector};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use x_wing::DecapsulationKey;

use super::{
    AgeError, AgeIdentity, AgeRecipient, AgeSealer, BackupMac, backup_key, bech32, header,
};

const HYBRID: Vector = vector!("cctv-age/hybrid.json");

fn hybrid(part: &str) -> String {
    HYBRID.string("hybrid", part)
}

fn array<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], String> {
    <[u8; N]>::try_from(bytes).map_err(|bytes| format!("{} bytes and not {N}", bytes.len()))
}

fn identity() -> Result<AgeIdentity, String> {
    let text = hybrid("identity").to_ascii_lowercase();
    let bytes = bech32("age-secret-key-pq-", &text).ok_or("no identity")?;
    array::<32>(bytes).map(|seed| AgeIdentity(DecapsulationKey::from(seed)))
}

fn recipient() -> Result<AgeRecipient, String> {
    AgeRecipient::parse(&hybrid("recipient")).map_err(|e| e.to_string())
}

fn opened(file: &[u8]) -> Result<(&[u8], Secret<16>, &[u8]), String> {
    let (key, payload) = identity()?.file_key(file).ok_or("not opened")?;
    let head = file.len() - payload.len();
    Ok((file.split_at(head).0, key, payload))
}

fn payload(
    key: &Secret<16>,
    nonce: [u8; 16],
    plain: &[u8],
    piece: usize,
) -> Result<Vec<u8>, AgeError> {
    let mut out = Vec::new();
    let mut sealer = AgeSealer::payload(key, nonce, &mut out)?;
    for piece in plain.chunks(piece) {
        sealer.write(piece, &mut out)?;
    }
    sealer.finish(&mut out)?;
    Ok(out)
}

#[test]
fn a_recipient_is_read_as_age_writes_it() -> Result<(), String> {
    let read = recipient()?;
    assert_eq!(read.0, identity()?.recipient().0);
    let again = AgeRecipient::from_bytes(&read.as_bytes());
    assert_eq!(again.map(|to| to.0), Ok(read.0));
    let good = hybrid("recipient");
    let bent = |at: usize| {
        let turned = |(n, c)| match (n == at, c) {
            (true, 'q') => 'p',
            (true, _) => 'q',
            (false, c) => c,
        };
        good.chars().enumerate().map(turned).collect::<String>()
    };
    let cut: String = good.chars().take(good.len() - 1).collect();
    for wrong in [
        String::new(),
        "age1pq1".to_owned(),
        good.to_ascii_uppercase(),
        format!("{good}\n"),
        good.replacen("age1pq1", "age1", 1),
        cut,
        bent(7),
        bent(900),
        bent(good.len() - 1),
    ] {
        let read = AgeRecipient::parse(&wrong).map(|_| ());
        assert_eq!(read, Err(AgeError::Recipient), "{wrong}");
    }
    Ok(())
}

#[test]
fn a_published_file_is_written_again_byte_for_byte() -> Result<(), String> {
    let mut file = hybrid("header").into_bytes();
    let follows = unhex(&hybrid("payload"));
    file.extend_from_slice(&follows);
    let (head, key, rest) = opened(&file)?;
    let plain = unhex(&hybrid("plain"));
    let read = |file: &[u8]| Ok::<_, String>(identity()?.open(file).map(|plain| plain.to_vec()));
    assert_eq!(read(&file)?, Some(plain));
    for at in [30, 1_000, file.len() - 60, file.len() - 1] {
        let mut bent = file.clone();
        *bent.get_mut(at).ok_or("short")? ^= 1;
        assert_eq!(read(&bent)?, None, "{at}");
    }
    assert_eq!(read(file.split_at(file.len() - 1).0)?, None);
    assert_eq!(key.expose().as_slice(), unhex(&hybrid("file_key")));
    let stanza = hybrid("header");
    let part = |line: usize, word: usize| {
        let text = stanza.lines().nth(line)?.split(' ').nth(word)?;
        Base64Unpadded::decode_vec(text).ok()
    };
    let enc = part(1, 2).ok_or("no enc")?;
    let body = part(2, 0).ok_or("no body")?;
    assert_eq!(header(&key, &enc, &body).as_deref(), Some(head));
    let nonce = *rest.first_chunk().ok_or("no nonce")?;
    let again = payload(&key, nonce, &unhex(&hybrid("plain")), 1).map_err(|e| e.to_string())?;
    assert_eq!(again, follows);
    Ok(())
}

#[test]
fn a_long_file_is_opened_whole() -> Result<(), String> {
    let identity = AgeIdentity::generate(&mut seeded(7));
    for length in [0, 65_536, 65_537] {
        let mut file = Vec::new();
        let mut entropy = seeded(8);
        let sealer = AgeSealer::new(&identity.recipient(), &mut entropy, &mut file);
        let mut sealer = sealer.map_err(|e| e.to_string())?;
        let plain = vec![7; length];
        let done = sealer.write(&plain, &mut file);
        let done = done.and_then(|()| sealer.finish(&mut file));
        done.map_err(|e| e.to_string())?;
        assert_eq!(identity.open(&file).as_deref(), Some(&plain), "{length}");
        let (cut, _) = file.split_at(file.len() - 16 - length % 65_536);
        assert!(identity.open(cut).is_none(), "{length}");
    }
    let mut file = Vec::new();
    let sealer = AgeSealer::new(&identity.recipient(), &mut seeded(9), &mut file);
    let mut sealer = sealer.map_err(|e| e.to_string())?;
    let done = sealer.write(&vec![0; 65_536], &mut file);
    let done = done.and_then(|()| sealer.close(false, &mut file));
    let done = done.and_then(|()| sealer.finish(&mut file));
    done.map_err(|e| e.to_string())?;
    assert!(identity.open(&file).is_none());
    Ok(())
}

#[derive(Deserialize)]
struct Stream {
    id: String,
    file_key: String,
    nonce: String,
    length: usize,
    plain: String,
    payload: String,
}

/// The ciphertext is zeros, so what the file holds in clear is the key stream.
#[test]
fn published_streams_are_sealed_byte_for_byte() {
    let tally = run(vector!("cctv-age/stream.json"), 5, |case: &Stream| {
        let sealed = |plain: &[u8]| {
            let key = Secret::new(array(unhex(&case.file_key))?);
            let nonce = array(unhex(&case.nonce))?;
            payload(&key, nonce, plain, 65_535).map_err(|e| e.to_string())
        };
        let check = || {
            let zeros = sealed(&vec![0; case.length])?;
            let mut plain = Vec::with_capacity(case.length);
            for chunk in zeros.split_at(16).1.chunks(65_536 + 16) {
                plain.extend_from_slice(chunk.split_at(chunk.len() - 16).0);
            }
            Ok::<_, String>((Sha256::digest(&plain), Sha256::digest(sealed(&plain)?)))
        };
        let (plain, payload) = (unhex(&case.plain), unhex(&case.payload));
        let made = check().map(|(a, b)| (a.to_vec(), b.to_vec()));
        assert_eq!(made, Ok((plain, payload)), "{}", case.id);
        Outcome::Checked
    });
    assert_eq!(tally.not_applicable(), 0);
}

#[test]
fn a_new_file_is_for_its_recipient_and_no_two_are_alike() -> Result<(), String> {
    let mut entropy = seeded(1);
    let to = recipient()?;
    let mut file = || {
        let mut out = Vec::new();
        let mut sealer = AgeSealer::new(&to, &mut entropy, &mut out)?;
        sealer.write(b"in clear", &mut out)?;
        sealer.finish(&mut out)?;
        Ok(out)
    };
    let one = file().map_err(|e: AgeError| e.to_string())?;
    let two = file().map_err(|e: AgeError| e.to_string())?;
    let (_, first, rest) = opened(&one)?;
    let (_, second, other) = opened(&two)?;
    assert!(!first.ct_eq(&second));
    assert_ne!(rest.first_chunk::<16>(), other.first_chunk());
    for (key, rest) in [(first, rest), (second, other)] {
        let nonce = *rest.first_chunk().ok_or("no nonce")?;
        let again = payload(&key, nonce, b"in clear", 8).map_err(|e| e.to_string())?;
        assert_eq!(again, rest);
    }
    Ok(())
}

/// The tag is from Node's crypto, for a key of 0x22 bytes.
#[test]
fn a_mac_is_as_another_implementation_makes_it() -> Result<(), String> {
    let mac = |kek: u8, parts: &[&str]| {
        let key = backup_key(&Secret::new([kek; 32])).ok_or("no key")?;
        let mut mac = BackupMac::new(&key).ok_or("no MAC")?;
        parts.iter().for_each(|part| mac.update(part.as_bytes()));
        Ok::<_, String>(mac)
    };
    let tag = unhex("66e24bf7addaaf69858f0d52a44d03802dd79661ad5b1226bbecc75e1ba5dac2");
    let whole = "one line\nand another";
    let cut = ["one li", "", "ne\nand another"];
    assert_eq!(mac(0x22, &[whole])?.finish().as_slice(), tag);
    assert!(mac(0x22, &cut)?.verify(&tag));
    assert!(!mac(0x23, &cut)?.verify(&tag));
    assert!(!mac(0x22, &["one line\nand anothe"])?.verify(&tag));
    assert!(!mac(0x22, &cut)?.verify(tag.split_at(31).0));
    assert!(!mac(0x22, &cut)?.verify(b""));
    Ok(())
}
