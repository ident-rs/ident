use ident_accounts::{EMAIL_LINK_SECS, INVITE_SECS, MailTemplate};
use ident_base::UnixTime;
use ident_host::{Day, OutboxError};

pub(crate) fn words(
    template: MailTemplate,
    service: &str,
    username: &str,
    at: &str,
    when: UnixTime,
) -> Option<(String, String)> {
    match template {
        MailTemplate::Invite => Some((
            format!("Your invitation to {service}"),
            format!(
                "An administrator of {service} made an account for you. Your username is {username}. If you did not expect this, do nothing. To set the account up, open this link. It works once, for {} days, until {}:",
                INVITE_SECS / 86_400,
                utc(when.saturating_add(INVITE_SECS))
            ),
        )),
        MailTemplate::Recovery => Some((
            format!("Recover your account at {service}"),
            format!(
                "A recovery of the account {username} at {service} was asked for. If it was not you, do nothing. If it was you, open this link. It works once, for {} minutes, until {}:",
                EMAIL_LINK_SECS / 60,
                utc(when.saturating_add(EMAIL_LINK_SECS))
            ),
        )),
        MailTemplate::Notice => Some((
            format!("Your account at {service} was recovered"),
            format!(
                "A recovery added a new way to sign in to the account {username} at {service} and ended every session. If it was not you, tell your administrator."
            ),
        )),
        MailTemplate::EmailChanged => Some((
            format!("The email address of your account at {service} was changed"),
            format!(
                "An administrator changed the email address of the account {username} at {service}. If you did not expect this, tell your administrator."
            ),
        )),
        MailTemplate::NewBrowser => Some((
            format!("A new sign-in to your account at {service}"),
            format!(
                "Somebody signed in to the account {username} at {service} on {}, in a browser that was not known for this account. If it was you, do nothing. If it was not you, open {at}/account and, under \"Where you are signed in\", press \"End all, here too\". Then tell your administrator.",
                utc(when)
            ),
        )),
        MailTemplate::LastDay => Some((
            format!("The last day of your account at {service}"),
            format!(
                "The account {username} at {service} ends on {}. From then on you cannot sign in with it. This is the time in UTC: by the clock where you are it may be another hour, and the day before or after. If you need the account for longer, ask your administrator before it ends.",
                utc(when)
            ),
        )),
        MailTemplate::DeviceAdded => Some((
            format!("A new passkey for your account at {service}"),
            format!(
                "The account {username} at {service} has a new passkey since {}. It was made with a link from \"Set up another device\". If it was you, do nothing. If it was not you, open {at}/account, remove it under \"Passkeys\" and, under \"Where you are signed in\", press \"End all, here too\". Then tell your administrator.",
                utc(when)
            ),
        )),
        _ => None,
    }
}

fn utc(when: UnixTime) -> String {
    let secs = when.secs() % 86_400;
    let (hour, minute) = (secs / 3_600, secs % 3_600 / 60);
    format!("{} at {hour:02}:{minute:02} UTC", Day(when))
}

/// What means something in an address line (RFC 5322, 3.2.3) or begins an encoded word (RFC 2047, 2) is a space here.
pub(crate) fn shown(service: &str) -> Option<String> {
    let plain = service.replace(
        |c: char| c.is_control() || "()<>[]:;@\\,\"=?".contains(c),
        " ",
    );
    let words: Vec<_> = plain.split_whitespace().collect();
    (!words.is_empty()).then(|| words.join(" "))
}

pub(crate) fn text(body: &str, at: &str, link: Option<&str>) -> String {
    match link {
        Some(link) => format!("{body}\n\n{at}{link}\n"),
        None => format!("{body}\n"),
    }
}

pub(crate) fn code(code: Option<&str>) -> &str {
    let plain = |code: &&str| {
        code.starts_with("E_")
            && code.len() <= 64
            && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
    };
    code.filter(plain).unwrap_or("no code")
}

pub(crate) fn failure(code: Option<&str>) -> OutboxError {
    match code {
        Some("E_VALIDATION_ERROR" | "E_RECIPIENT_SUPPRESSED") => OutboxError::Refused,
        _ => OutboxError::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use ident_accounts::MailTemplate;
    use ident_base::UnixTime;
    use ident_host::OutboxError;

    use super::{code, failure, shown, text, utc, words};

    const AT: &str = "https://id.example.org";

    /// Each minute is GNU date's.
    #[test]
    fn a_new_browser_or_passkey_is_told_of_with_its_minute_and_what_the_page_calls_it() {
        for (secs, told) in [
            (0, "1970-01-01 at 00:00 UTC"),
            (978_220_800, "2000-12-31 at 00:00 UTC"),
            (1_798_362_359, "2026-12-27 at 09:05 UTC"),
            (1_835_481_599, "2028-02-29 at 23:59 UTC"),
            (4_107_542_400, "2100-03-01 at 00:00 UTC"),
        ] {
            assert_eq!(utc(UnixTime::new(secs)), told);
        }
        let when = UnixTime::new(1_798_362_359);
        let page = include_str!("../../ui/screens/account.tsx");
        for template in [MailTemplate::NewBrowser, MailTemplate::DeviceAdded] {
            let (_, body) = words(template, "Hearth", "ada", AT, when).unwrap_or_default();
            assert!(body.contains("2026-12-27 at 09:05 UTC"), "{body}");
            assert!(body.contains("https://id.example.org/account"), "{body}");
            for named in body.split('"').skip(1).step_by(2) {
                let drawn = [format!(">{named}<"), format!("=\"{named}\"")];
                assert!(drawn.iter().any(|one| page.contains(one)), "{named}");
            }
        }
    }

    /// The minute is GNU date's.
    #[test]
    fn a_last_day_is_told_with_its_minute_and_zone() {
        let end = UnixTime::new(1_798_362_359);
        let (_, body) = words(MailTemplate::LastDay, "Hearth", "ada", AT, end).unwrap_or_default();
        assert!(body.contains(" ends on 2026-12-27 at 09:05 UTC."), "{body}");
        assert!(!body.contains(AT), "{body}");
    }

    #[test]
    fn each_mail_names_the_service_and_the_account() {
        for template in [
            MailTemplate::Invite,
            MailTemplate::Recovery,
            MailTemplate::Notice,
            MailTemplate::EmailChanged,
            MailTemplate::NewBrowser,
            MailTemplate::LastDay,
            MailTemplate::DeviceAdded,
        ] {
            let (subject, body) =
                words(template, "Hearth", "ada-1", AT, UnixTime::new(0)).unwrap_or_default();
            assert!(subject.contains("Hearth"), "{subject}");
            assert!(body.contains("Hearth"), "{body}");
            assert!(body.contains(" ada-1"), "{body}");
        }
    }

    #[test]
    fn a_link_is_mailed_with_how_long_and_how_often_it_works() {
        for (template, told) in [
            (
                MailTemplate::Invite,
                "It works once, for 7 days, until 2027-01-03 at 09:05 UTC:",
            ),
            (
                MailTemplate::Recovery,
                "It works once, for 15 minutes, until 2026-12-27 at 09:20 UTC:",
            ),
        ] {
            let (_, body) = words(template, "Hearth", "ada", AT, UnixTime::new(1_798_362_359))
                .unwrap_or_default();
            assert!(body.ends_with(told), "{body}");
        }
    }

    #[test]
    fn the_senders_name_is_one_name_and_no_address() {
        for (service, name) in [
            ("Our house", Some("Our house")),
            ("id.example.org", Some("id.example.org")),
            ("Zoë's & Đorđe's", Some("Zoë's & Đorđe's")),
            ("A\" <eve@example.com>, \"B", Some("A eve example.com B")),
            ("A\r\nBcc: eve@example.com", Some("A Bcc eve example.com")),
            ("=?utf-8?q?=0D=0A?=", Some("utf-8 q 0D 0A")),
            ("A\\", Some("A")),
            ("\"<>\"", None),
        ] {
            assert_eq!(shown(service).as_deref(), name, "{service:?}");
        }
    }

    #[test]
    fn a_link_stands_under_the_body_at_the_origin() {
        assert_eq!(
            text("Open:", AT, Some("/link#a.b")),
            "Open:\n\nhttps://id.example.org/link#a.b\n"
        );
        assert_eq!(text("Read.", AT, None), "Read.\n");
    }

    #[test]
    fn only_a_code_of_the_binding_is_said() {
        assert_eq!(code(Some("E_DELIVERY_FAILED")), "E_DELIVERY_FAILED");
        let long = format!("E_{}", "A".repeat(63));
        for other in ["", "ada@example.org", "E_ada", "E_1", "ADA", long.as_str()] {
            assert_eq!(code(Some(other)), "no code", "{other}");
        }
        assert_eq!(code(None), "no code");
    }

    #[test]
    fn a_mail_is_given_up_only_when_no_retry_can_help() {
        for lasting in ["E_VALIDATION_ERROR", "E_RECIPIENT_SUPPRESSED"] {
            assert_eq!(failure(Some(lasting)), OutboxError::Refused, "{lasting}");
        }
        for passing in [
            Some("E_EMAIL_SENDING_NOT_READY"),
            Some("E_RATE_LIMIT_EXCEEDED"),
            Some("E_DELIVERY_FAILED"),
            Some("E_SENDER_DOMAIN_NOT_CONFIGURED"),
            Some("E_NEW"),
            None,
        ] {
            assert_eq!(failure(passing), OutboxError::Unavailable, "{passing:?}");
        }
    }
}
