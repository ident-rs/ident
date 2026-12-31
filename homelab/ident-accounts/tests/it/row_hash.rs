//! `golden/hash.txt` holds the two frames of one hash; the tag is node's `crypto.argon2Sync`.
use ident_accounts::{ErrorKind, HashReply, HashRequest};
use ident_base::{SecretBytes, b64url_decode};
use ident_expose::Expose as _;
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};

const GOLDEN: &str = include_str!("../golden/hash.txt");
const PASSWORD: &[u8] = b"correct horse battery staple";

type Check = Result<(), Box<dyn std::error::Error>>;

fn golden(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let text = GOLDEN
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .ok_or("no golden")?;
    Ok(b64url_decode(text)?)
}

fn hasher(frame: Vec<u8>, held: u32) -> Result<HashReply, Box<dyn std::error::Error>> {
    let request = HashRequest::decode(SecretBytes::new(frame))?;
    if request.pepper().get() != held {
        return Ok(HashReply::PepperMissing);
    }
    let pepper = Pepper::new(PepperId::new(u8::try_from(held)?), vec![0x50; 32])?;
    let cost = Cost::new(
        Memory::kib(request.memory_kib()),
        Passes::new(request.passes()),
        Lanes::new(request.lanes()),
    )?;
    let tag = password_tag(request.password(), request.salt(), cost, &pepper)?;
    Ok(HashReply::Tag(tag))
}

fn refused(frame: Vec<u8>) -> Option<ErrorKind> {
    HashRequest::decode(SecretBytes::new(frame))
        .err()
        .map(|e| e.kind())
}

#[test]
fn the_request_says_what_to_hash_at_the_one_cost() -> Check {
    let request = HashRequest::decode(SecretBytes::new(golden("request")?))?;
    assert_eq!(request.password().expose(), PASSWORD);
    assert_eq!(request.salt(), &[7; 16]);
    assert_eq!(request.pepper().get(), 3);
    assert_eq!(
        (request.memory_kib(), request.passes(), request.lanes()),
        (65_536, 3, 4)
    );
    assert_eq!(request.encode().expose(), golden("request")?);
    Ok(())
}

#[test]
fn a_hasher_outside_the_crate_answers_with_the_tag() -> Check {
    let reply = hasher(golden("request")?, 3)?;
    assert_eq!(reply.encode().expose(), golden("reply")?);
    let reply = hasher(golden("request")?, 4)?;
    assert_eq!(reply.encode().expose(), [1, 2]);
    Ok(())
}

#[test]
fn a_request_in_another_form_or_at_another_cost_is_refused() -> Check {
    let good = golden("request")?;
    let with = |at: usize, value: u32| {
        let mut frame = good.clone();
        let field = frame.get_mut(at..at + 4).ok_or("no field")?;
        field.copy_from_slice(&value.to_be_bytes());
        Ok::<_, &str>(frame)
    };
    for version in [0, 2] {
        let mut frame = good.clone();
        *frame.first_mut().ok_or("empty")? = version;
        assert_eq!(refused(frame), Some(ErrorKind::Malformed), "{version}");
    }
    for length in 0..=33 {
        let frame = good.get(..length).ok_or("short")?.to_vec();
        assert_eq!(refused(frame), Some(ErrorKind::Malformed), "{length}");
    }
    let mut long = good.clone();
    long.resize(545, b'x');
    assert_eq!(refused(long.clone()), None);
    long.push(b'x');
    *long.first_mut().ok_or("empty")? = 0;
    assert_eq!(refused(long), Some(ErrorKind::TooLarge));
    for (at, value, kind) in [
        (5, 65_537, Some(ErrorKind::OutOfRange)),
        (5, 12_288, None),
        (5, 12_287, Some(ErrorKind::OutOfRange)),
        (9, 4, Some(ErrorKind::OutOfRange)),
        (9, 1, None),
        (9, 0, Some(ErrorKind::OutOfRange)),
        (13, 5, Some(ErrorKind::OutOfRange)),
        (13, 1, None),
        (13, 0, Some(ErrorKind::OutOfRange)),
    ] {
        assert_eq!(refused(with(at, value)?), kind, "{value} at {at}");
    }
    Ok(())
}

#[test]
fn a_reply_in_another_form_is_unavailable() -> Check {
    let good = golden("reply")?;
    assert!(matches!(
        HashReply::decode(SecretBytes::new(good.clone())),
        HashReply::Tag(_)
    ));
    assert!(matches!(
        HashReply::decode(SecretBytes::new(vec![1, 2])),
        HashReply::PepperMissing
    ));
    let mut frames = vec![vec![], vec![1], vec![1, 0], vec![1, 3], vec![1, 4]];
    frames.push(vec![1, 2, 0]);
    frames.push(vec![2, 2]);
    frames.push(good.get(..33).ok_or("short")?.to_vec());
    frames.push([good.as_slice(), &[0]].concat());
    frames.push([&[2], good.get(1..).ok_or("short")?].concat());
    for frame in frames {
        let reply = HashReply::decode(SecretBytes::new(frame.clone()));
        assert!(matches!(reply, HashReply::Unavailable), "{frame:?}");
    }
    assert_eq!(HashReply::Unavailable.encode().expose(), [1, 3]);
    Ok(())
}

#[test]
fn neither_frame_is_shown_by_debug() -> Check {
    let request = HashRequest::decode(SecretBytes::new(golden("request")?))?;
    assert_eq!(
        format!("{request:?}"),
        "HashRequest { pepper: PepperVersion(3), .. }"
    );
    assert_eq!(format!("{:?}", request.encode()), "SecretBytes(redacted)");
    assert_eq!(
        format!(
            "{:?}",
            HashReply::decode(SecretBytes::new(golden("reply")?))
        ),
        "Tag(Secret<32>(redacted))"
    );
    Ok(())
}
