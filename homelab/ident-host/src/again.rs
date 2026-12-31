use core::fmt::Write as _;

enum Unit {
    End,
    Equals,
    Byte(u8),
    Broken,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Before,
    Name,
    Value,
}

const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit.checked_sub(b'a' - 10),
        b'A'..=b'F' => digit.checked_sub(b'A' - 10),
        _ => None,
    }
}

const fn pair(high: u8, low: u8) -> Unit {
    match (hex(high), hex(low)) {
        (Some(high), Some(low)) => Unit::Byte(high * 16 + low),
        _ => Unit::Broken,
    }
}

const fn unit(first: u8, tail: &[u8]) -> (Unit, &[u8]) {
    match (first, tail) {
        (b'&', _) => (Unit::End, tail),
        (b'=', _) => (Unit::Equals, tail),
        (b'+', _) => (Unit::Byte(b' '), tail),
        (b'%', [high, low, after @ ..]) => (pair(*high, *low), after),
        (b'%', _) => (Unit::Broken, tail),
        _ => (Unit::Byte(first), tail),
    }
}

fn write(byte: u8, out: &mut String) {
    match byte {
        b' ' => out.push('+'),
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'*' | b'-' | b'.' | b'_' => {
            out.push(char::from(byte));
        }
        _ => {
            let _ = write!(out, "%{byte:02X}");
        }
    }
}

const SECRET: &str = "client_secret";

fn withhold(out: &mut String, start: usize) {
    let field = out.get(start..).unwrap_or_default();
    let name = field.split('=').next().unwrap_or_default();
    if name.trim_start_matches(['?', '&']) == SECRET {
        out.truncate(start);
    }
}

pub(crate) fn target(path: &str, form: &[u8], longest: usize) -> Option<String> {
    let mut out = String::from(path);
    let mut whole = true;
    let mut place = Place::Before;
    let mut start = out.len();
    let mut rest = form;
    while let [first, tail @ ..] = rest {
        let (next, after) = unit(*first, tail);
        rest = after;
        if place == Place::Before && !matches!(next, Unit::End) {
            start = out.len();
            out.push(if start == path.len() { '?' } else { '&' });
            place = Place::Name;
        }
        match next {
            Unit::End => {
                withhold(&mut out, start);
                place = Place::Before;
            }
            Unit::Equals if place == Place::Name => {
                out.push('=');
                place = Place::Value;
            }
            Unit::Equals => write(b'=', &mut out),
            Unit::Byte(byte) => write(byte, &mut out),
            Unit::Broken => whole = false,
        }
    }
    withhold(&mut out, start);
    (whole && out.len() <= longest).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::target;

    #[test]
    fn a_form_is_written_again_field_by_field() {
        for (form, want) in [
            (&b""[..], "/a"),
            (b"&&", "/a"),
            (b"x=1&y=2", "/a?x=1&y=2"),
            (b"&x=1&&y=2&", "/a?x=1&y=2"),
            (b"x=1&x=2&x=1", "/a?x=1&x=2&x=1"),
            (b"x&y=&=z", "/a?x&y=&=z"),
            (b"x=a=b%3dc", "/a?x=a%3Db%3Dc"),
            (b"%78%3D=1%262", "/a?x%3D=1%262"),
            (b"x=a b+c%20d%2Be", "/a?x=a+b+c+d%2Be"),
            (b"x=AZaz09*-._~", "/a?x=AZaz09*-._%7E"),
            (b"x=%5a%5A%c3%A9\xc3\xa9", "/a?x=ZZ%C3%A9%C3%A9"),
            (b"client_secret=s&x=1", "/a?x=1"),
            (b"x=1&client%5Fsecret=a%26b&y=2&client_secret", "/a?x=1&y=2"),
            (b"client_secret=s&", "/a"),
            (
                b"x=client_secret&client_secrets=1",
                "/a?x=client_secret&client_secrets=1",
            ),
            (b"x=#?/\r\n%00\"", "/a?x=%23%3F%2F%0D%0A%00%22"),
        ] {
            assert_eq!(target("/a", form, 64).as_deref(), Some(want), "{form:?}");
        }
    }

    #[test]
    fn a_percent_that_begins_no_byte_and_a_target_past_the_bound_are_none() {
        for form in [
            &b"x=%"[..],
            b"x=%4",
            b"x=%4g",
            b"x=%g4",
            b"%/0=1",
            b"x=%:0",
            b"x=%@0",
            b"x=%`0",
            b"x=1&%&y=2",
        ] {
            assert_eq!(target("/a", form, 64), None, "{form:?}");
        }
        assert_eq!(target("/a", b"x=~", 8).as_deref(), Some("/a?x=%7E"));
        assert_eq!(target("/a", b"x=~", 7), None);
        assert_eq!(target("/a", b"", 2).as_deref(), Some("/a"));
        assert_eq!(target("/a", b"", 1), None);
    }
}
