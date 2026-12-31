use http::header::USER_AGENT;
use http::{HeaderMap, HeaderValue};
use ident_accounts::BrowserName;

pub(crate) const UNKNOWN: &str = "A browser";

const BROWSERS: [(&str, &str); 13] = [
    ("Edg/", "Edge"),
    ("EdgA/", "Edge"),
    ("EdgiOS/", "Edge"),
    ("OPR/", "Opera"),
    ("OPT/", "Opera"),
    ("SamsungBrowser/", "Samsung Internet"),
    ("DuckDuckGo/", "DuckDuckGo"),
    ("Ddg/", "DuckDuckGo"),
    ("FxiOS/", "Firefox"),
    ("Firefox/", "Firefox"),
    ("CriOS/", "Chrome"),
    ("Chrome/", "Chrome"),
    ("Safari/", "Safari"),
];

const SYSTEMS: [(&str, &str); 7] = [
    ("iPhone", "iPhone"),
    ("iPad", "iPad"),
    ("Android", "Android"),
    ("CrOS", "ChromeOS"),
    ("Windows", "Windows"),
    ("Macintosh", "Mac"),
    ("Linux", "Linux"),
];

fn first(marks: &[(&str, &'static str)], sent: &str) -> Option<&'static str> {
    marks
        .iter()
        .find(|(mark, _)| sent.contains(mark))
        .map(|(_, name)| *name)
}

pub(crate) fn named(headers: &HeaderMap<HeaderValue>) -> Option<BrowserName> {
    let mut sent = headers.get_all(USER_AGENT).iter();
    let (Some(one), None) = (sent.next(), sent.next()) else {
        return None;
    };
    let sent = one.to_str().ok()?;
    let name = match (first(&BROWSERS, sent), first(&SYSTEMS, sent)) {
        (Some(browser), Some(system)) => format!("{browser} on {system}"),
        (Some(browser), None) => browser.to_owned(),
        (None, Some(system)) => format!("{UNKNOWN} on {system}"),
        (None, None) => return None,
    };
    BrowserName::parse(&name).ok()
}

#[cfg(test)]
mod tests {
    use http::header::USER_AGENT;
    use http::{HeaderMap, HeaderValue};

    use super::{BROWSERS, SYSTEMS, named};

    fn of(sent: &[&str]) -> Result<Option<String>, String> {
        let mut headers = HeaderMap::new();
        for one in sent {
            let value = HeaderValue::from_bytes(one.as_bytes()).map_err(|e| e.to_string())?;
            headers.append(USER_AGENT, value);
        }
        Ok(named(&headers).map(|name| name.as_str().to_owned()))
    }

    #[test]
    fn a_browser_is_named_from_a_fixed_list() -> Result<(), String> {
        let apple = "AppleWebKit/605.1.15 (KHTML, like Gecko)";
        let blink = "AppleWebKit/537.36 (KHTML, like Gecko)";
        for (sent, want) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0"
                    .to_owned(),
                "Firefox on Windows",
            ),
            (
                format!(
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) {apple} Version/26.1 Mobile/15E148 Safari/604.1"
                ),
                "Safari on iPhone",
            ),
            (
                format!(
                    "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) {apple} CriOS/143.0 Mobile/15E148 Safari/604.1"
                ),
                "Chrome on iPhone",
            ),
            (
                format!(
                    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) {apple} Version/26.1 Safari/605.1.15"
                ),
                "Safari on Mac",
            ),
            (
                format!(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) {blink} Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0"
                ),
                "Edge on Windows",
            ),
            (
                format!(
                    "Mozilla/5.0 (Linux; Android 10; K) {blink} Chrome/143.0.0.0 Mobile Safari/537.36"
                ),
                "Chrome on Android",
            ),
            (
                format!(
                    "Mozilla/5.0 (Linux; Android 10; K) {blink} SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36"
                ),
                "Samsung Internet on Android",
            ),
            (
                format!(
                    "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) {blink} Chrome/143.0.0.0 Safari/537.36"
                ),
                "Chrome on ChromeOS",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0".to_owned(),
                "Firefox on Linux",
            ),
            ("Firefox/1".to_owned(), "Firefox"),
            ("Something (Windows)".to_owned(), "A browser on Windows"),
        ] {
            assert_eq!(of(&[&sent])?.as_deref(), Some(want), "{sent}");
        }
        for sent in [
            &[][..],
            &[""],
            &["curl/8.9"],
            &["<b>Ada</b>"],
            &["Firefox/1", "Firefox/1"],
            &["Firefox/1 \u{e9}"],
        ] {
            assert_eq!(of(sent)?, None, "{sent:?}");
        }
        for (browser, _) in BROWSERS {
            for (system, name) in SYSTEMS {
                let got = of(&[&format!("{system} {browser}")])?;
                assert!(
                    got.is_some_and(|got| got.ends_with(name)),
                    "{system} {browser}"
                );
            }
        }
        Ok(())
    }
}
