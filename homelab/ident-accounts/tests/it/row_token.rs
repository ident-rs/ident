use ident_accounts::{BrowserToken, EnrolToken, ErrorKind, LinkToken, SessionToken, SetupToken};
use ident_base::{BrowserBinding, Entropy, Secret};
use sha2::{Digest as _, Sha256};

const ACCOUNT: &str = "AAECAwQFBgcICQoLDA0ODw";
const SECRET: &str = "EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywtLi8";

struct Counting(u8);

impl Entropy for Counting {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
}

fn joined() -> String {
    format!("{ACCOUNT}.{SECRET}")
}

fn kind<T>(parsed: Result<T, ident_accounts::Error>) -> Option<ErrorKind> {
    parsed.err().map(|e| e.kind())
}

fn kinds(text: &str) -> [Option<ErrorKind>; 5] {
    [
        kind(BrowserToken::parse(text)),
        kind(SetupToken::parse(text)),
        kind(SessionToken::parse(text)),
        kind(EnrolToken::parse(text)),
        kind(LinkToken::parse(text)),
    ]
}

#[test]
fn a_cookie_value_is_the_account_a_period_and_the_secret() -> Result<(), ident_accounts::Error> {
    let text = joined();
    assert_eq!(text.len(), 22 + 1 + 43);
    let session = SessionToken::parse(&text)?;
    assert_eq!(session.display().to_string(), text);
    assert_eq!(session.account().to_string(), ACCOUNT);
    let enrol = EnrolToken::parse(&text)?;
    assert_eq!(enrol.display().to_string(), text);
    assert_eq!(enrol.account().to_string(), ACCOUNT);
    let link = LinkToken::parse(&text)?;
    assert_eq!(link.display().to_string(), text);
    assert_eq!(link.account().to_string(), ACCOUNT);
    Ok(())
}

#[test]
fn a_browser_or_setup_token_is_the_secret_alone() -> Result<(), ident_accounts::Error> {
    assert_eq!(BrowserToken::parse(SECRET)?.display().to_string(), SECRET);
    assert_eq!(SetupToken::parse(SECRET)?.display().to_string(), SECRET);
    assert_eq!(SECRET.len(), 43);
    Ok(())
}

#[test]
fn a_generated_token_has_the_stated_shape_and_reads_back() -> Result<(), ident_accounts::Error> {
    let browser = BrowserToken::generate(&mut Counting(0));
    assert_eq!(
        browser.display().to_string(),
        "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    );
    let setup = SetupToken::generate(&mut Counting(16));
    assert_eq!(setup.display().to_string(), SECRET);
    assert_eq!(
        SetupToken::parse(&setup.display().to_string())?.digest(),
        setup.digest()
    );
    Ok(())
}

#[test]
fn the_setup_digest_is_the_sha256_of_the_secret() -> Result<(), ident_accounts::Error> {
    let bytes: Vec<u8> = (16..48).collect();
    let want: [u8; 32] = Sha256::digest(&bytes).into();
    assert_eq!(SetupToken::parse(SECRET)?.digest().as_bytes(), &want);
    Ok(())
}

#[test]
fn a_browser_binding_follows_the_secret() -> Result<(), ident_accounts::Error> {
    let token = BrowserToken::parse(SECRET)?;
    let same = BrowserToken::parse(SECRET)?;
    let other = BrowserToken::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")?;
    assert_eq!(token.binding(), same.binding());
    assert_ne!(token.binding(), other.binding());
    let bytes: [u8; 32] = core::array::from_fn(|i| 16 + u8::try_from(i).unwrap_or(0));
    assert_eq!(token.binding(), BrowserBinding::from(&Secret::new(bytes)));
    Ok(())
}

#[test]
fn text_past_128_bytes_is_too_large_and_other_refusals_are_malformed() {
    let too_large = [Some(ErrorKind::TooLarge); 5];
    let malformed = [Some(ErrorKind::Malformed); 5];
    assert_eq!(kinds(&"A".repeat(129)), too_large);
    assert_eq!(kinds(&format!("{ACCOUNT}.{}", "A".repeat(200))), too_large);
    assert_eq!(kinds(&"\u{e9}".repeat(65)), too_large);
    assert_eq!(kinds(&"A".repeat(128)), malformed);
    assert_eq!(kinds(""), malformed);
}

#[test]
fn the_secret_is_exactly_43_characters_of_canonical_base64url() {
    let browser = |text: &str| kind(BrowserToken::parse(text));
    assert_eq!(browser(&"A".repeat(44)), Some(ErrorKind::Malformed));
    assert_eq!(browser(&"A".repeat(42)), Some(ErrorKind::Malformed));
    assert_eq!(
        browser(&format!("{}=", "A".repeat(43))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        browser(&format!("{}+", "A".repeat(42))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        browser(&format!("{}B", "A".repeat(42))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        browser(&format!("{}\u{e9}", "A".repeat(41))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(browser(&"A".repeat(43)), None);
    assert_eq!(
        kind(SetupToken::parse(&"A".repeat(44))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(kind(SetupToken::parse(&"A".repeat(43))), None);
}

#[test]
fn a_cookie_value_without_its_account_or_with_a_second_period_is_malformed() {
    let want = Some(ErrorKind::Malformed);
    let cases = [
        SECRET.to_owned(),
        format!(".{SECRET}"),
        format!("{ACCOUNT}."),
        format!("{ACCOUNT}.{SECRET}."),
        format!("{ACCOUNT}..{SECRET}"),
        format!("{}.{SECRET}", &ACCOUNT[..21]),
        format!("{ACCOUNT}A.{SECRET}"),
        format!("AAAAAAAAAAAAAAAAAAAAAB.{SECRET}"),
        format!("{ACCOUNT}.{}", "A".repeat(44)),
        format!("{ACCOUNT}.{}", "A".repeat(42)),
        format!("{ACCOUNT}:{SECRET}"),
    ];
    for text in cases {
        assert_eq!(kind(SessionToken::parse(&text)), want, "{text}");
        assert_eq!(kind(EnrolToken::parse(&text)), want, "{text}");
        assert_eq!(kind(LinkToken::parse(&text)), want, "{text}");
    }
    assert_eq!(kind(BrowserToken::parse(&joined())), want);
    assert_eq!(kind(SetupToken::parse(&joined())), want);
}
