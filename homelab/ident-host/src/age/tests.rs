use base64ct::{Base64Unpadded, Encoding as _};
use ident_base::Secret;
use ident_expose::Expose as _;
use ident_testkit::vectors::{Outcome, Vector, run};
use ident_testkit::{seeded, unhex, vector};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use super::{
    AgeError, AgeIdentity, AgeRecipient, AgeSealer, BackupMac, IDENTITY, age_armor, age_unarmor,
    backup_key, header, to_bech32,
};

const HYBRID: Vector = vector!("cctv-age/hybrid.json");
const KEYGEN: Vector = vector!("age/keygen.json");

fn hybrid(part: &str) -> String {
    HYBRID.string("hybrid", part)
}

fn array<const N: usize>(bytes: Vec<u8>) -> Result<[u8; N], String> {
    <[u8; N]>::try_from(bytes).map_err(|bytes| format!("{} bytes and not {N}", bytes.len()))
}

fn identity() -> Result<AgeIdentity, String> {
    AgeIdentity::parse(&hybrid("identity")).map_err(|e| e.to_string())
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

fn bent(text: &str, at: usize) -> String {
    let turned = |(n, c)| match (n == at, c) {
        (true, '2') => '3',
        (true, _) => '2',
        (false, c) => c,
    };
    text.chars().enumerate().map(turned).collect()
}

#[test]
fn identity_and_recipient_are_printed_as_age_prints_them() -> Result<(), String> {
    for (vector, id) in [(HYBRID, "hybrid"), (KEYGEN, "keygen")] {
        let line = vector.string(id, "identity");
        let identity = AgeIdentity::parse(&line).map_err(|e| e.to_string())?;
        assert_eq!(*identity.line(), line);
        let recipient = identity.recipient().to_string();
        assert_eq!(recipient, vector.string(id, "recipient"));
    }
    Ok(())
}

#[test]
fn a_mistyped_identity_is_refused() {
    let good = hybrid("identity");
    let short = to_bech32(IDENTITY, &[7; 31]).to_ascii_uppercase();
    let long = to_bech32(IDENTITY, &[7; 33]).to_ascii_uppercase();
    let of_x25519 = to_bech32("age-secret-key-", &[7; 32]).to_ascii_uppercase();
    let mut wrong = vec![
        String::new(),
        "AGE-SECRET-KEY-PQ-1".to_owned(),
        good.to_ascii_lowercase(),
        good.replacen("AGE", "age", 1),
        format!("{good}\n"),
        format!(" {good}"),
        good.chars().take(good.len() - 1).collect(),
        short,
        long,
        of_x25519,
    ];
    wrong.extend((0..good.len()).map(|at| bent(&good, at)));
    for line in wrong {
        let read = AgeIdentity::parse(&line).map(|_| ());
        assert_eq!(read, Err(AgeError::Identity), "{line}");
    }
}

#[derive(Deserialize)]
struct Armor {
    id: String,
    armor: String,
    file: Option<String>,
}

#[test]
fn published_armor_is_read_or_refused_as_age_does() {
    let tally = run(vector!("cctv-age/armor.json"), 36, |case: &Armor| {
        let read = age_unarmor(&case.armor).map(|file| Sha256::digest(file).to_vec());
        assert_eq!(read, case.file.as_deref().map(unhex), "{}", case.id);
        Outcome::Checked
    });
    assert_eq!(tally.not_applicable(), 0);
}

#[test]
fn armor_is_written_as_age_writes_it() -> Result<(), String> {
    let published = vector!("cctv-age/armor.json");
    for armor in [
        published.string("armor_x25519", "armor"),
        published.string("armor_full_last_line", "armor"),
        published.string("armor_hybrid", "armor"),
        published.string("armor_empty", "armor"),
        KEYGEN.string("keygen", "armor"),
    ] {
        let file = age_unarmor(&armor).ok_or("refused")?;
        assert_eq!(age_armor(&file), armor);
    }
    Ok(())
}

#[test]
fn an_armored_file_of_the_age_program_is_opened_with_its_line() -> Result<(), String> {
    let part = |name| KEYGEN.string("keygen", name);
    let identity = AgeIdentity::parse(&part("identity")).map_err(|e| e.to_string())?;
    let file = age_unarmor(&part("armor")).ok_or("refused")?;
    let plain = identity.open(&file).ok_or("not opened")?;
    assert_eq!(plain.as_slice(), part("plain").as_bytes());
    Ok(())
}

#[test]
fn a_recipient_is_read_as_age_writes_it() -> Result<(), String> {
    let read = recipient()?;
    assert_eq!(read.0, identity()?.recipient().0);
    let again = AgeRecipient::from_bytes(&read.as_bytes());
    assert_eq!(again.map(|to| to.0), Ok(read.0));
    let good = hybrid("recipient");
    let cut: String = good.chars().take(good.len() - 1).collect();
    for wrong in [
        String::new(),
        "age1pq1".to_owned(),
        good.to_ascii_uppercase(),
        format!("{good}\n"),
        good.replacen("age1pq1", "age1", 1),
        cut,
        bent(&good, 7),
        bent(&good, 900),
        bent(&good, good.len() - 1),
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
