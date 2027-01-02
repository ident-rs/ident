use std::collections::BTreeMap;

use ident_host::RestoreStage;
use serde::Deserialize;
use serde_json::from_str;

use super::requests::{NO_RIGHT, good, missing};
use super::restoring::{lost, restored};
use super::stating::typed;
use super::{
    Answer, DIGEST, FIRST, Fake, MAIN, Stop, answer, asked, backed_up, deploy, founded, listed,
    run, sent, settled,
};
use crate::deploy::cloudflare::mail::MAIL_DOMAIN;

type Check = Result<(), String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MailDomain {
    pub(super) tag: String,
    pub(super) enabled: bool,
    pub(super) dns_fixed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DnsRecord {
    pub(super) id: String,
    pub(super) kind: String,
    pub(super) name: String,
    pub(super) content: String,
    pub(super) priority: Option<u16>,
}

#[derive(Clone, Default)]
pub(super) struct MailFake {
    /// Zone id -> zone name (e.g. `"z1"` -> `"example.org"`).
    pub(super) zones: BTreeMap<String, String>,
    pub(super) right: bool,
    /// When `Some`, overrides `right` for `zones/{zone}/dns_records` calls.
    pub(super) dns_right: Option<bool>,
    pub(super) read_only: bool,
    pub(super) bare_delete: bool,
    /// When set, `list_subdomains` returns at most this many entries per page with `result_info`.
    pub(super) page_size: Option<usize>,
    /// `(zone_id, domain)` -> sending subdomain state.
    pub(super) subdomains: BTreeMap<(String, String), MailDomain>,
    /// `zone_id` -> DNS records in the zone.
    pub(super) dns_records: BTreeMap<String, Vec<DnsRecord>>,
    /// `domain` -> raw JSON array items for `preview.errors`.
    pub(super) conflicts: BTreeMap<String, String>,
    pub(super) next_tag: usize,
    pub(super) next_dns_id: usize,
}

impl MailFake {
    fn dns_allowed(&self) -> bool {
        self.dns_right.unwrap_or(self.right)
    }

    pub(super) fn add_dns(
        &mut self,
        zone: &str,
        kind: &str,
        name: &str,
        content: &str,
        priority: Option<u16>,
    ) -> String {
        self.next_dns_id += 1;
        let id = format!("dns{}", self.next_dns_id);
        self.dns_records
            .entry(zone.to_owned())
            .or_default()
            .push(DnsRecord {
                id: id.clone(),
                kind: kind.to_owned(),
                name: name.to_owned(),
                content: content.to_owned(),
                priority,
            });
        id
    }

    fn has_dmarc(&self, zone: &str, domain: &str) -> bool {
        let target = format!("_dmarc.{domain}");
        self.dns_records.get(zone).is_some_and(|list| {
            list.iter()
                .any(|r| r.kind.eq_ignore_ascii_case("TXT") && r.name.eq_ignore_ascii_case(&target))
        })
    }

    fn has_record(
        &self,
        zone: &str,
        kind: &str,
        name: &str,
        content: &str,
        priority: Option<u16>,
    ) -> bool {
        fn unquoted(s: &str) -> &str {
            s.strip_prefix('"')
                .and_then(|r| r.strip_suffix('"'))
                .unwrap_or(s)
        }
        self.dns_records.get(zone).is_some_and(|list| {
            list.iter().any(|r| {
                r.kind.eq_ignore_ascii_case(kind)
                    && r.name.eq_ignore_ascii_case(name)
                    && unquoted(&r.content) == unquoted(content)
                    && r.priority == priority
            })
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MailName {
    name: String,
}

impl Fake {
    pub(super) fn mail_got(&self, path: &str) -> Option<Answer> {
        if let Some(name) = path.strip_prefix("zones?account.id=a1&name=") {
            let held = self
                .mail
                .zones
                .iter()
                .filter(|(_, zone)| zone.eq_ignore_ascii_case(name))
                .map(|(id, zone)| format!(r#"{{"id":"{id}","name":"{zone}"}}"#));
            return Some(good(&listed(held)));
        }
        let rest = path.strip_prefix("zones/")?;
        let (zone, tail) = rest.split_once('/')?;
        let (tail, query) = tail.split_once('?').unwrap_or((tail, ""));
        if tail == "dns_records" {
            if !self.mail.zones.contains_key(zone) {
                return None;
            }
            if !self.mail.dns_allowed() {
                return Some(answer(true, NO_RIGHT));
            }
            let kind = query.split('&').find_map(|pair| pair.strip_prefix("type="));
            let name = query.split('&').find_map(|pair| pair.strip_prefix("name="));
            let all = self
                .mail
                .dns_records
                .get(zone)
                .into_iter()
                .flatten()
                .filter(|rec| kind.is_none_or(|k| rec.kind.eq_ignore_ascii_case(k)))
                .filter(|rec| name.is_none_or(|n| rec.name.eq_ignore_ascii_case(n)))
                .map(|rec| {
                    let content = serde_json::to_string(&rec.content).unwrap_or_default();
                    match rec.priority {
                        Some(p) => format!(
                            r#"{{"id":"{}","type":"{}","name":"{}","content":{content},"priority":{p}}}"#,
                            rec.id, rec.kind, rec.name
                        ),
                        None => format!(
                            r#"{{"id":"{}","type":"{}","name":"{}","content":{content}}}"#,
                            rec.id, rec.kind, rec.name
                        ),
                    }
                });
            return Some(good(&listed(all)));
        }
        if tail != "email/sending/subdomains" {
            return None;
        }
        if !self.mail.right {
            return Some(answer(true, NO_RIGHT));
        }
        let all: Vec<String> = self
            .mail
            .subdomains
            .iter()
            .filter(|((z, _), _)| z == zone)
            .map(|((_, domain), one)| {
                format!(
                    r#"{{"tag":"{}","name":"{domain}","enabled":{}}}"#,
                    one.tag, one.enabled
                )
            })
            .collect();
        if let Some(size) = self.mail.page_size.filter(|size| *size > 0) {
            let page: usize = query
                .split('&')
                .find_map(|pair| pair.strip_prefix("page="))
                .and_then(|value| value.parse().ok())
                .unwrap_or(1);
            let total_count = all.len();
            let total_pages = total_count.div_ceil(size).max(1);
            let start = page.saturating_sub(1).saturating_mul(size);
            let slice = all
                .get(start..)
                .map(|rest| rest.iter().take(size).cloned().collect::<Vec<_>>())
                .unwrap_or_default();
            let count = slice.len();
            let result = listed(slice.into_iter());
            let body = format!(
                r#"{{"success":true,"errors":[],"messages":[],"result":{result},"result_info":{{"page":{page},"per_page":{size},"count":{count},"total_count":{total_count},"total_pages":{total_pages}}}}}
200"#
            );
            return Some(answer(true, &body));
        }
        Some(good(&listed(all.into_iter())))
    }

    pub(super) fn mail_preview(&self, path: &str, body: &str) -> Option<Answer> {
        let rest = path.strip_prefix("zones/")?;
        let (zone, tail) = rest.split_once('/')?;
        if tail != "email/sending/subdomains/preview" || !self.mail.zones.contains_key(zone) {
            return None;
        }
        if !self.mail.right {
            return Some(answer(true, NO_RIGHT));
        }
        let MailName { name } = from_str(body).ok()?;
        let bounce = format!("cf-bounce.{name}");
        let dkim_name = format!("cf-bounce._domainkey.{name}");
        let dmarc_name = format!("_dmarc.{name}");
        let mx = format!(
            r#"{{"type":"MX","name":"{bounce}","content":"route1.mx.cloudflare.net","priority":10,"ttl":1}}"#
        );
        let spf = format!(
            r#"{{"type":"TXT","name":"{bounce}","content":"v=spf1 include:_spf.mx.cloudflare.net ~all","ttl":1}}"#
        );
        let dkim = format!(
            r#"{{"type":"TXT","name":"{dkim_name}","content":"v=DKIM1; k=rsa; p=KEY","ttl":1}}"#
        );
        let dmarc = format!(
            r#"{{"type":"TXT","name":"{dmarc_name}","content":"v=DMARC1; p=reject;","ttl":1}}"#
        );
        let errors = match self.mail.conflicts.get(&name) {
            Some(conflict) => conflict.clone(),
            None => {
                let mut missing_items = Vec::new();
                if !self
                    .mail
                    .has_record(zone, "MX", &bounce, "route1.mx.cloudflare.net", Some(10))
                {
                    missing_items.push(format!(r#"{{"code":"mx.missing","missing":{mx}}}"#));
                }
                if !self.mail.has_record(
                    zone,
                    "TXT",
                    &bounce,
                    "v=spf1 include:_spf.mx.cloudflare.net ~all",
                    None,
                ) {
                    missing_items.push(format!(r#"{{"code":"spf.missing","missing":{spf}}}"#));
                }
                if !self
                    .mail
                    .has_record(zone, "TXT", &dkim_name, "v=DKIM1; k=rsa; p=KEY", None)
                {
                    missing_items.push(format!(r#"{{"code":"dkim.missing","missing":{dkim}}}"#));
                }
                if !self.mail.has_dmarc(zone, &name) {
                    missing_items.push(format!(r#"{{"code":"dmarc.missing","missing":{dmarc}}}"#));
                }
                missing_items.join(",")
            }
        };
        Some(good(&format!(
            r#"{{"records":[{mx},{spf},{dkim},{dmarc}],"errors":[{errors}]}}"#
        )))
    }

    pub(super) fn mail_changed(&mut self, method: &str, path: &str, body: &str) -> Option<Answer> {
        let rest = path.strip_prefix("zones/")?;
        let parts: Vec<_> = rest.split('/').collect();
        let zone = *parts.first()?;
        if !self.mail.zones.contains_key(zone) {
            return None;
        }
        let named = match (method, parts.get(1..)) {
            ("POST", Some(["email", "sending", "subdomains"])) => {
                from_str::<MailName>(body).ok()?.name
            }
            _ => String::new(),
        };
        let at = self.changes.len();
        let call = format!("{method} {path} {named}");
        self.changes.push(call.trim_end().to_owned());
        let lost = Answer {
            ok: false,
            out: b"\n000".to_vec(),
            err: "curl: (52) Empty reply from server".to_owned(),
        };
        if matches!(self.stop, Some(Stop::Before(stop)) if stop == at) {
            return Some(lost);
        }
        let said = match (method, parts.get(1..)) {
            ("DELETE", Some(["dns_records", id])) => {
                if !self.mail.dns_allowed() || self.mail.read_only {
                    answer(true, NO_RIGHT)
                } else {
                    let list = self.mail.dns_records.entry(zone.to_owned()).or_default();
                    let before = list.len();
                    list.retain(|rec| rec.id != *id);
                    if list.len() < before {
                        good(&format!(r#"{{"id":"{id}"}}"#))
                    } else {
                        missing(81_044, "Record does not exist.")
                    }
                }
            }
            _ if !self.mail.right || self.mail.read_only => answer(true, NO_RIGHT),
            ("POST", Some(["email", "sending", "subdomains"])) => {
                let MailName { name } = from_str(body).ok()?;
                let key = (zone.to_owned(), name.clone());
                let tag = match self.mail.subdomains.get_mut(&key) {
                    Some(existing) => {
                        existing.enabled = true;
                        existing.tag.clone()
                    }
                    None => {
                        self.mail.next_tag += 1;
                        let tag = format!("sub{}", self.mail.next_tag);
                        self.mail.subdomains.insert(
                            key,
                            MailDomain {
                                tag: tag.clone(),
                                enabled: true,
                                dns_fixed: false,
                            },
                        );
                        tag
                    }
                };
                // Live Cloudflare auto-creates TXT _dmarc.<domain> "v=DMARC1; p=reject;" on POST when absent.
                if !self.mail.has_dmarc(zone, &name) {
                    self.mail.add_dns(
                        zone,
                        "TXT",
                        &format!("_dmarc.{name}"),
                        "\"v=DMARC1; p=reject;\"",
                        None,
                    );
                }
                good(&format!(
                    r#"{{"tag":"{tag}","name":"{name}","enabled":true}}"#
                ))
            }
            ("POST", Some(["email", "sending", "subdomains", id, "dns"])) => {
                let domain = self
                    .mail
                    .subdomains
                    .iter_mut()
                    .find(|((z, _), one)| z == zone && one.tag == *id)
                    .map(|((_, domain), one)| {
                        one.dns_fixed = true;
                        domain.clone()
                    });
                match domain {
                    Some(name) => {
                        let bounce = format!("cf-bounce.{name}");
                        let dkim = format!("cf-bounce._domainkey.{name}");
                        if !self.mail.has_record(
                            zone,
                            "MX",
                            &bounce,
                            "route1.mx.cloudflare.net",
                            Some(10),
                        ) {
                            self.mail.add_dns(
                                zone,
                                "MX",
                                &bounce,
                                "route1.mx.cloudflare.net",
                                Some(10),
                            );
                        }
                        if !self.mail.has_record(
                            zone,
                            "TXT",
                            &bounce,
                            "v=spf1 include:_spf.mx.cloudflare.net ~all",
                            None,
                        ) {
                            self.mail.add_dns(
                                zone,
                                "TXT",
                                &bounce,
                                "v=spf1 include:_spf.mx.cloudflare.net ~all",
                                None,
                            );
                        }
                        if !self
                            .mail
                            .has_record(zone, "TXT", &dkim, "v=DKIM1; k=rsa; p=KEY", None)
                        {
                            self.mail
                                .add_dns(zone, "TXT", &dkim, "v=DKIM1; k=rsa; p=KEY", None);
                        }
                        if !self.mail.has_dmarc(zone, &name) {
                            self.mail.add_dns(
                                zone,
                                "TXT",
                                &format!("_dmarc.{name}"),
                                "\"v=DMARC1; p=reject;\"",
                                None,
                            );
                        }
                        good(r#"{"status":"ready","records":[]}"#)
                    }
                    None => missing(2_033, "sending subdomain not found"),
                }
            }
            ("DELETE", Some(["email", "sending", "subdomains", id])) => {
                let found = self
                    .mail
                    .subdomains
                    .iter()
                    .find(|((z, _), one)| z == zone && one.tag == *id)
                    .map(|(key, _)| key.clone());
                match found {
                    Some(key) => {
                        let domain = key.1.clone();
                        self.mail.subdomains.remove(&key);
                        // Live Cloudflare deletes MX/SPF/DKIM records and leaves _dmarc behind.
                        let bounce = format!("cf-bounce.{domain}");
                        let dkim = format!("cf-bounce._domainkey.{domain}");
                        if let Some(list) = self.mail.dns_records.get_mut(zone) {
                            list.retain(|rec| {
                                !rec.name.eq_ignore_ascii_case(&bounce)
                                    && !rec.name.eq_ignore_ascii_case(&dkim)
                            });
                        }
                        if self.mail.bare_delete {
                            answer(true, "\n204")
                        } else {
                            good("null")
                        }
                    }
                    None => missing(2_033, "sending subdomain not found"),
                }
            }
            _ => return None,
        };
        let after = matches!(self.stop, Some(Stop::After(stop)) if stop == at);
        Some(if after { lost } else { said })
    }
}

fn with_mail_zone(mut machine: Fake) -> Fake {
    machine
        .mail
        .zones
        .insert("z1".to_owned(), "example.org".to_owned());
    machine.mail.right = true;
    machine
}

fn mail_mark(machine: &Fake) -> Option<String> {
    sent(machine).variables.get(MAIL_DOMAIN).cloned()
}

#[test]
fn a_missing_subdomain_is_previewed_made_and_marked_as_ours() -> Check {
    let mut machine = with_mail_zone(Fake::new());
    run(
        &mut machine,
        &format!("{FIRST} --mail-from signin@id.example.org --dry-run"),
    )?;
    for word in [
        "sets up the mail domain id.example.org",
        "MX cf-bounce.id.example.org 10 route1.mx.cloudflare.net",
        "TXT cf-bounce.id.example.org v=spf1 include:_spf.mx.cloudflare.net ~all",
        "TXT cf-bounce._domainkey.id.example.org",
        "TXT _dmarc.id.example.org",
        "This was a dry run: nothing was changed.",
    ] {
        assert!(machine.said.contains(word), "{word}:\n{}", machine.said);
    }
    assert!(machine.mail.subdomains.is_empty());
    assert!(machine.changes.is_empty());

    machine.said.clear();
    run(
        &mut machine,
        &format!("{FIRST} --mail-from signin@id.example.org"),
    )?;
    let entry = machine
        .mail
        .subdomains
        .get(&("z1".to_owned(), "id.example.org".to_owned()))
        .ok_or("subdomain not created")?;
    assert!(entry.enabled && entry.dns_fixed);
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("id.example.org z1 sub1 +dmarc")
    );
    assert_eq!(
        sent(&machine)
            .variables
            .get("IDENT_MAIL_FROM")
            .map(String::as_str),
        Some("signin@id.example.org")
    );
    Ok(())
}

#[test]
fn a_domain_that_is_there_already_is_left_alone_and_never_marked_ours() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    machine.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "preexisting".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert!(
        machine.said.contains("is set up for Email Sending already"),
        "{}",
        machine.said
    );
    assert_eq!(mail_mark(&machine), None);
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));

    machine.said.clear();
    run(&mut machine, "--yes --mail-from none")?;
    assert!(
        machine
            .said
            .contains("was not made by this command, so it stays"),
        "{}",
        machine.said
    );
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );
    Ok(())
}

#[test]
fn a_dns_conflict_stops_before_anything_changes_and_names_the_record() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    machine.mail.conflicts.insert(
        "id.example.org".to_owned(),
        r#"{"code":"mx.foreign","existing":{"type":"MX","name":"cf-bounce.id.example.org","content":"mail.other.example","priority":20}}"#.to_owned(),
    );
    machine.changes.clear();
    let why = run(&mut machine, "--yes --mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    for word in [
        "conflicts with DNS records",
        "MX cf-bounce.id.example.org 20 mail.other.example",
        "mx.foreign",
        "Nothing was changed.",
    ] {
        assert!(why.contains(word), "{word}: {why}");
    }
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    assert!(machine.mail.subdomains.is_empty());
    Ok(())
}

#[test]
fn without_email_sending_permission_deploy_still_works_and_names_the_dashboard() -> Check {
    let mut machine = founded()?;
    machine.dns = Some(true);
    machine
        .mail
        .zones
        .insert("z1".to_owned(), "example.org".to_owned());
    machine.mail.right = false;
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    for word in [
        "Account, Email Sending: Edit",
        "Compute, Email Service, Email Sending",
    ] {
        assert!(machine.said.contains(word), "{word}:\n{}", machine.said);
    }
    assert_eq!(mail_mark(&machine), None);
    assert_eq!(
        sent(&machine)
            .variables
            .get("IDENT_MAIL_FROM")
            .map(String::as_str),
        Some("signin@id.example.org")
    );
    Ok(())
}

#[test]
fn a_read_only_token_refusal_does_not_leave_a_pending_mark_behind() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    machine.mail.read_only = true;
    let why = run(&mut machine, "--yes --mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("Account, Email Sending: Edit"), "{why}");
    assert_eq!(mail_mark(&machine), None);
    assert_eq!(sent(&machine).variables.get("IDENT_MAIL_FROM"), None);
    Ok(())
}

#[test]
fn an_apex_mail_domain_warns_and_yes_alone_is_not_enough() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    machine.changes.clear();
    let why = run(&mut machine, "--yes --mail-from signin@example.org")
        .err()
        .unwrap_or_default();
    assert!(
        machine.said.contains("concerns all mail of example.org"),
        "{}",
        machine.said
    );
    assert!(why.contains("--yes alone does not confirm it"), "{why}");
    assert!(machine.changes.is_empty());
    assert!(machine.mail.subdomains.is_empty());

    machine.said.clear();
    machine.answers = vec!["example.org"];
    run(&mut machine, "--yes --mail-from signin@example.org")?;
    assert!(
        machine
            .said
            .contains("switches Email Sending on for the zone if it is off"),
        "{}",
        machine.said
    );
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("example.org z1 sub1 +dmarc")
    );
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "example.org".to_owned()))
    );

    // Undoing at the apex warns and requires typing the domain.
    machine.changes.clear();
    machine.said.clear();
    let why = run(&mut machine, "--yes --mail-from none")
        .err()
        .unwrap_or_default();
    assert!(
        machine.said.contains("_dmarc.example.org"),
        "{}",
        machine.said
    );
    assert!(why.contains("--yes alone does not confirm it"), "{why}");
    assert!(machine.changes.is_empty());

    machine.said.clear();
    machine.answers = vec!["example.org"];
    run(&mut machine, "--yes --mail-from none")?;
    assert!(machine.mail.subdomains.is_empty());
    assert_eq!(mail_mark(&machine), None);

    // Take-away also names the auto-created _dmarc cleanup before deleting.
    machine.answers = vec!["example.org"];
    run(&mut machine, "--yes --mail-from signin@example.org")?;
    machine.said.clear();
    machine.answers = vec!["id.example.org"];
    typed(&mut machine, "cloudflare take-away --without-backup")?;
    assert!(
        machine
            .said
            .contains("also deletes the auto-created TXT _dmarc.example.org record"),
        "{}",
        machine.said
    );
    assert!(machine.mail.subdomains.is_empty());
    Ok(())
}

#[test]
fn turning_mail_off_stops_sending_then_deletes_the_domain_then_clears_the_mark() -> Check {
    for bare in [false, true] {
        let mut machine = with_mail_zone(founded()?);
        machine.dns = Some(true);
        machine.mail.bare_delete = bare;
        run(&mut machine, "--yes --mail-from signin@id.example.org")?;
        assert_eq!(
            mail_mark(&machine).as_deref(),
            Some("id.example.org z1 sub1 +dmarc")
        );

        machine.changes.clear();
        machine.uploads.clear();
        machine.said.clear();
        run(&mut machine, "--yes --mail-from none")?;
        assert!(
            machine
                .said
                .contains("deletes the mail domain id.example.org"),
            "{}",
            machine.said
        );
        assert!(
            machine.said.contains("Another program may send from it"),
            "{}",
            machine.said
        );
        assert!(machine.mail.subdomains.is_empty());
        assert_eq!(mail_mark(&machine), None);
        assert_eq!(sent(&machine).variables.get("IDENT_MAIL_FROM"), None);

        // Order: Worker stops sending first, then DELETE subdomain, then final Worker clears mark.
        let delete_at = machine
            .changes
            .iter()
            .position(|c| c == "DELETE zones/z1/email/sending/subdomains/sub1")
            .ok_or("no DELETE call")?;
        let first_put = machine
            .changes
            .iter()
            .position(|c| c == "PUT workers/scripts/ident")
            .ok_or("no first PUT")?;
        let last_put = machine
            .changes
            .iter()
            .rposition(|c| c == "PUT workers/scripts/ident")
            .ok_or("no last PUT")?;
        assert!(
            first_put < delete_at && delete_at < last_put,
            "{:?}",
            machine.changes
        );
        let first_meta = &machine.mains()[0];
        assert!(!first_meta.contains("IDENT_MAIL_FROM"));
        assert!(first_meta.contains("MAIL_DOMAIN"));
        let last_meta = machine.mains().last().copied().unwrap_or_default();
        assert!(!last_meta.contains("MAIL_DOMAIN"));
    }
    Ok(())
}

#[test]
fn take_away_lists_and_deletes_our_mail_domain_before_the_worker() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    machine.mail.bare_delete = true;
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );

    machine.changes.clear();
    machine.said.clear();
    machine.answers = vec!["id.example.org"];
    typed(&mut machine, "cloudflare take-away --without-backup")?;
    assert!(
        machine
            .said
            .contains("the mail domain id.example.org and its Email Sending DNS records"),
        "{}",
        machine.said
    );
    assert!(
        machine.said.contains("Another program may send from it")
            || machine.said.contains("another program may send from it"),
        "{}",
        machine.said
    );
    assert!(machine.mail.subdomains.is_empty());
    let mail_del = machine
        .changes
        .iter()
        .position(|c| c == "DELETE zones/z1/email/sending/subdomains/sub1")
        .ok_or("no mail DELETE")?;
    let worker_del = machine
        .changes
        .iter()
        .position(|c| c.starts_with("DELETE workers/scripts/ident"))
        .ok_or("no worker DELETE")?;
    assert!(mail_del < worker_del, "{:?}", machine.changes);
    Ok(())
}

#[test]
fn a_mismatched_id_leaves_the_domain_alone_on_both_undos() -> Check {
    for take_away in [false, true] {
        let mut machine = with_mail_zone(founded()?);
        machine.dns = Some(true);
        run(&mut machine, "--yes --mail-from signin@id.example.org")?;
        // Simulate someone deleting and recreating the sending subdomain with a different id.
        machine.mail.subdomains.insert(
            ("z1".to_owned(), "id.example.org".to_owned()),
            MailDomain {
                tag: "recreated-elsewhere".to_owned(),
                enabled: true,
                dns_fixed: true,
            },
        );
        machine.changes.clear();
        machine.said.clear();
        if take_away {
            machine.answers = vec!["id.example.org"];
            typed(&mut machine, "cloudflare take-away --without-backup")?;
        } else {
            run(&mut machine, "--yes --mail-from none")?;
            assert_eq!(mail_mark(&machine), None);
        }
        assert!(
            machine
                .said
                .contains("id at Cloudflare is not the one this command made"),
            "{}",
            machine.said
        );
        assert!(
            machine
                .mail
                .subdomains
                .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
        );
        assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));
    }
    Ok(())
}

#[test]
fn changing_sender_domain_sets_up_the_new_one_before_removing_the_old_one() -> Check {
    let mut machine = with_mail_zone(founded()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@a.example.org")?;
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("a.example.org z1 sub1 +dmarc")
    );

    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes --mail-from signin@b.example.org")?;
    assert!(
        !machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "a.example.org".to_owned()))
    );
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "b.example.org".to_owned()))
    );
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("b.example.org z1 sub2 +dmarc")
    );

    let create_b = machine
        .changes
        .iter()
        .position(|c| c == "POST zones/z1/email/sending/subdomains b.example.org")
        .ok_or("no create b")?;
    let fix_b = machine
        .changes
        .iter()
        .position(|c| c == "POST zones/z1/email/sending/subdomains/sub2/dns")
        .ok_or("no fix b")?;
    let delete_a = machine
        .changes
        .iter()
        .position(|c| c == "DELETE zones/z1/email/sending/subdomains/sub1")
        .ok_or("no delete a")?;
    assert!(
        create_b < fix_b && fix_b < delete_a,
        "{:?}",
        machine.changes
    );
    Ok(())
}

#[test]
fn stopping_before_or_after_any_mail_call_finishes_on_the_same_command() -> Check {
    let clone_from = |src: &Fake| -> Result<Fake, String> {
        let mut m = with_mail_zone(settled()?);
        m.dns = Some(true);
        m.workers.clone_from(&src.workers);
        m.mail = src.mail.clone();
        m.changes.clear();
        Ok(m)
    };

    // 1. Create a missing subdomain on an existing deployment.
    let base = {
        let mut machine = with_mail_zone(settled()?);
        machine.dns = Some(true);
        machine
    };
    let flags = "--yes --mail-from signin@id.example.org";
    let mut whole = clone_from(&base)?;
    run(&mut whole, flags)?;
    let steps = whole.changes.len();
    for stop in (0..steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = clone_from(&base)?;
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(flags))
            .err()
            .unwrap_or_default();
        assert!(
            why.contains("Run the same command again"),
            "{stop:?}: {why}"
        );
        machine.stop = None;
        run(&mut machine, flags)?;
        assert_eq!(machine.workers, whole.workers, "create {stop:?}");
        assert_eq!(
            machine.mail.subdomains, whole.mail.subdomains,
            "create {stop:?}"
        );
    }

    // 2. Switch from a.example.org (ours) to b.example.org (missing).
    let switched_base = {
        let mut m = with_mail_zone(settled()?);
        m.dns = Some(true);
        run(&mut m, "--yes --mail-from signin@a.example.org")?;
        m
    };
    let switch_flags = "--yes --mail-from signin@b.example.org";
    let mut whole_switch = clone_from(&switched_base)?;
    run(&mut whole_switch, switch_flags)?;
    let switch_steps = whole_switch.changes.len();
    for stop in (0..switch_steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = clone_from(&switched_base)?;
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(switch_flags))
            .err()
            .unwrap_or_default();
        assert!(
            why.contains("Run the same command again"),
            "switch {stop:?}: {why}"
        );
        machine.stop = None;
        run(&mut machine, switch_flags)?;
        assert_eq!(machine.workers, whole_switch.workers, "switch {stop:?}");
        assert_eq!(
            machine.mail.subdomains, whole_switch.mail.subdomains,
            "switch {stop:?}"
        );
    }

    // 3. Turn mail off (`--mail-from none`).
    let off_flags = "--yes --mail-from none";
    let mut whole_off = clone_from(&whole)?;
    run(&mut whole_off, off_flags)?;
    let off_steps = whole_off.changes.len();
    for stop in (0..off_steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = clone_from(&whole)?;
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(off_flags))
            .err()
            .unwrap_or_default();
        assert!(
            why.contains("Run the same command again"),
            "off {stop:?}: {why}"
        );
        machine.stop = None;
        run(&mut machine, off_flags)?;
        assert_eq!(machine.workers, whole_off.workers, "off {stop:?}");
        assert_eq!(
            machine.mail.subdomains, whole_off.mail.subdomains,
            "off {stop:?}"
        );
    }

    // 4. Take away after a stop at any step.
    let mut whole_gone = clone_from(&whole)?;
    whole_gone.answers = vec!["id.example.org"];
    typed(&mut whole_gone, "cloudflare take-away --without-backup")?;
    let away_steps = whole_gone.changes.len();
    for stop in (0..away_steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = clone_from(&whole)?;
        machine.stop = Some(stop);
        machine.answers = vec!["id.example.org"];
        let why = typed(&mut machine, "cloudflare take-away --without-backup")
            .err()
            .unwrap_or_default();
        assert!(!why.is_empty(), "take-away {stop:?}");
        machine.stop = None;
        machine.answers = vec!["id.example.org"];
        typed(
            &mut machine,
            "cloudflare take-away --address id.example.org --without-backup",
        )?;
        assert!(machine.workers.is_empty(), "take-away {stop:?}");
        assert!(machine.mail.subdomains.is_empty(), "take-away {stop:?}");
    }

    // 5. First deploy with mail stopped at any step finishes with a setup link and our mark.
    let first_flags = format!("{FIRST} --mail-from signin@id.example.org");
    let mut whole_first = with_mail_zone(Fake::new());
    run(&mut whole_first, &first_flags)?;
    let first_steps = whole_first.changes.len();
    for stop in (0..first_steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = with_mail_zone(Fake::new());
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(&first_flags))
            .err()
            .unwrap_or_default();
        assert!(
            why.contains("Run the same command again"),
            "first {stop:?}: {why}"
        );
        machine.stop = None;
        machine.said.clear();
        run(&mut machine, &first_flags)?;
        let expected = if matches!(stop, Stop::After(at) if at + 1 == first_steps) {
            "ident cloudflare deploy --new-link"
        } else {
            "https://id.example.org/setup#"
        };
        assert!(
            machine.said.contains(expected),
            "first {stop:?}: {}",
            machine.said
        );
        assert!(
            machine.secret(MAIN, DIGEST).is_some(),
            "first {stop:?}: no setup digest"
        );
        assert_eq!(
            mail_mark(&machine).as_deref(),
            Some("id.example.org z1 sub1 +dmarc"),
            "first {stop:?}"
        );
        assert_eq!(
            machine.mail.subdomains, whole_first.mail.subdomains,
            "first {stop:?}"
        );
    }
    Ok(())
}

#[test]
fn disabled_subdomains_other_conflicts_and_unowned_take_away_are_handled() -> Check {
    // A pre-existing disabled subdomain is left alone, never written to, and never marked ours.
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    machine.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "old-disabled".to_owned(),
            enabled: false,
            dns_fixed: false,
        },
    );
    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    let sub = machine
        .mail
        .subdomains
        .get(&("z1".to_owned(), "id.example.org".to_owned()))
        .ok_or("missing disabled subdomain")?;
    assert!(!sub.enabled && !sub.dns_fixed);
    assert_eq!(mail_mark(&machine), None);
    assert!(
        machine.said.contains("already, but disabled"),
        "{}",
        machine.said
    );
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));

    // Turning mail off leaves that disabled domain untouched.
    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes --mail-from none")?;
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));

    // Switching from our own domain to a disabled domain keeps our old domain and its mark.
    run(&mut machine, "--yes --mail-from signin@owned.example.org")?;
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("owned.example.org z1 sub1 +dmarc")
    );
    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "owned.example.org".to_owned()))
    );
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("owned.example.org z1 sub1 +dmarc")
    );
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));

    // Switching to a domain that is already enabled deletes ours and never claims the other.
    machine.mail.subdomains.insert(
        ("z1".to_owned(), "other.example.org".to_owned()),
        MailDomain {
            tag: "already".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    run(&mut machine, "--yes --mail-from signin@other.example.org")?;
    assert!(
        !machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "owned.example.org".to_owned()))
    );
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "other.example.org".to_owned()))
    );
    assert_eq!(mail_mark(&machine), None);

    // Take-away leaves an unowned mail domain alone and tells where to remove it.
    machine.said.clear();
    machine.answers = vec!["id.example.org"];
    typed(&mut machine, "cloudflare take-away --without-backup")?;
    assert!(
        machine
            .said
            .contains("other.example.org was not made by this command, so it stays"),
        "{}",
        machine.said
    );
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "other.example.org".to_owned()))
    );

    // Multiple conflict codes stop before changing anything and name their records.
    for (json, word) in [
        (
            r#"{"code":"spf.multiple","multiple":[{"type":"TXT","name":"cf-bounce.id.example.org","content":"v=spf1 a ~all"},{"type":"TXT","name":"cf-bounce.id.example.org","content":"v=spf1 mx ~all"}]}"#,
            "spf.multiple",
        ),
        (
            r#"{"code":"dkim.conflict","existing":{"type":"TXT","name":"cf-bounce._domainkey.id.example.org","content":"v=DKIM1; p=OLD"}}"#,
            "dkim.conflict",
        ),
        (
            r#"{"code":"dmarc.multiple","multiple":[{"type":"TXT","name":"_dmarc.id.example.org","content":"v=DMARC1; p=none;"}]}"#,
            "dmarc.multiple",
        ),
        (
            r#"{"code":"sending_subdomain.conflict","conflicting_subdomain":"*.example.org"}"#,
            "*.example.org",
        ),
    ] {
        let mut m = with_mail_zone(settled()?);
        m.dns = Some(true);
        m.mail
            .conflicts
            .insert("id.example.org".to_owned(), json.to_owned());
        m.changes.clear();
        let why = run(&mut m, "--yes --mail-from signin@id.example.org")
            .err()
            .unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert!(m.changes.is_empty(), "{word}: {:?}", m.changes);
    }

    // MAIL_DOMAIN is ignored by Worker config parsing (no IDENT_ prefix).
    assert_eq!(crate::config::variable(MAIL_DOMAIN), Ok(None));
    Ok(())
}

#[test]
fn a_refused_create_on_a_retry_clears_the_pending_mark_and_reports_a_failed_clear() -> Check {
    // 1. Simulate an earlier run that stopped right before POST, leaving a pending mark.
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    machine
        .workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(
            MAIL_DOMAIN.to_owned(),
            "id.example.org z1 +dmarc".to_owned(),
        );

    // 2. Retry with a read-only token: POST is refused, so the pending mark must be removed.
    machine.mail.read_only = true;
    let why = run(&mut machine, "--yes --mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("Account, Email Sending: Edit"), "{why}");
    assert_eq!(mail_mark(&machine), None);

    // 3. Operator onboards in the dashboard; next deploy must NOT claim it, and undo leaves it alone.
    machine.mail.read_only = false;
    machine.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "manual-dashboard".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert_eq!(mail_mark(&machine), None);
    run(&mut machine, "--yes --mail-from none")?;
    assert!(
        machine
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );

    // 4. If removing the pending mark also fails, its error is reported rather than dropped.
    let mut broken = with_mail_zone(settled()?);
    broken.dns = Some(true);
    broken
        .workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(
            MAIL_DOMAIN.to_owned(),
            "id.example.org z1 +dmarc".to_owned(),
        );
    broken.mail.read_only = true;
    broken.broken = (1, "workers/scripts/ident?bindings_inherit=strict", "\n500");
    let why = run(&mut broken, "--yes --mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    assert!(
        why.contains("The pending mark for id.example.org could not be removed either"),
        "{why}"
    );
    Ok(())
}

#[test]
fn switching_to_a_domain_without_zone_or_permission_keeps_the_old_domain_and_its_mark() -> Check {
    for with_denied_zone in [false, true] {
        let mut machine = with_mail_zone(settled()?);
        machine.dns = Some(true);
        run(&mut machine, "--yes --mail-from signin@a.example.org")?;
        assert_eq!(
            mail_mark(&machine).as_deref(),
            Some("a.example.org z1 sub1 +dmarc")
        );

        if with_denied_zone {
            machine
                .mail
                .zones
                .insert("z2".to_owned(), "other.org".to_owned());
            machine.broken = (1, "zones/z2/email/sending/subdomains", NO_RIGHT);
        }
        machine.changes.clear();
        machine.said.clear();
        run(&mut machine, "--yes --mail-from signin@b.other.org")?;
        assert!(
            machine
                .mail
                .subdomains
                .contains_key(&("z1".to_owned(), "a.example.org".to_owned())),
            "denied_zone={with_denied_zone}"
        );
        assert_eq!(
            mail_mark(&machine).as_deref(),
            Some("a.example.org z1 sub1 +dmarc"),
            "denied_zone={with_denied_zone}"
        );
        assert!(
            machine
                .said
                .contains("a.example.org stays with its mark, since the new mail domain is not known to be set up yet"),
            "denied_zone={with_denied_zone}:\n{}",
            machine.said
        );
        assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));
    }
    Ok(())
}

#[test]
fn an_update_that_does_not_change_mail_goes_on_when_cloudflare_mail_checks_fail() -> Check {
    const FAULT: &str = "{\"success\":false,\"errors\":[{\"code\":9999,\"message\":\"entitlement or outage\"}],\"messages\":[],\"result\":null}\n500";
    for (part, owned) in [
        ("zones/z1/email/sending/subdomains", false),
        ("zones/z1/email/sending/subdomains", true),
        ("zones?account.id=a1", false),
    ] {
        let mut machine = with_mail_zone(settled()?);
        machine.dns = Some(true);
        if owned {
            run(&mut machine, "--yes --mail-from signin@id.example.org")?;
        } else {
            machine
                .workers
                .get_mut(MAIN)
                .ok_or("no main")?
                .variables
                .insert(
                    "IDENT_MAIL_FROM".to_owned(),
                    "signin@id.example.org".to_owned(),
                );
        }
        machine.broken = (1, part, FAULT);
        machine.said.clear();
        run(&mut machine, "--yes --name Hearth-2")?;
        assert!(
            machine
                .said
                .contains("Whether the mail domain id.example.org is set up could not be checked"),
            "{part} owned={owned}:\n{}",
            machine.said
        );
        assert_eq!(
            sent(&machine)
                .variables
                .get("IDENT_SERVICE_NAME")
                .map(String::as_str),
            Some("Hearth-2")
        );
        assert_eq!(
            mail_mark(&machine).as_deref(),
            owned.then_some("id.example.org z1 sub1 +dmarc")
        );
    }

    // Changing the sender domain still fails closed on the same Cloudflare fault.
    let mut changing = with_mail_zone(settled()?);
    changing.dns = Some(true);
    changing.broken = (1, "zones/z1/email/sending/subdomains", FAULT);
    changing.changes.clear();
    let why = run(&mut changing, "--yes --mail-from signin@new.example.org")
        .err()
        .unwrap_or_default();
    assert!(
        why.contains("could not be read. Nothing was changed."),
        "{why}"
    );
    assert!(changing.changes.is_empty());
    Ok(())
}

#[test]
fn a_restore_warns_when_the_senders_mail_domain_is_missing_and_deploy_sets_it_up() -> Check {
    const SETTINGS: &str = "h/ident-backup/id.example.org/settings-as-deployed.json";
    let mut old = with_mail_zone(backed_up()?);
    run(&mut old, "--yes --mail-from signin@id.example.org")?;
    typed(&mut old, "cloudflare backup")?;
    let saved = old.files.get(SETTINGS).ok_or("no settings")?.clone();

    // take-away deletes the mail domain while the saved settings still name the sender.
    old.answers = vec!["id.example.org"];
    typed(&mut old, "cloudflare take-away --without-backup")?;
    assert!(old.mail.subdomains.is_empty());

    // Restore into a clean account where the mail domain is missing.
    let mut fresh = with_mail_zone(lost("id.example.org", 1));
    fresh.notes = vec![Some(RestoreStage::Done { untold: 0 })];
    fresh.files.insert(SETTINGS.to_owned(), saved);
    restored(
        &mut fresh,
        &format!("--from backup.age --settings {SETTINGS} --yes"),
    )?;
    for word in [
        "The mail domain id.example.org is not set up in Cloudflare Email Sending",
        "Run `ident cloudflare deploy` to set it up",
    ] {
        assert!(fresh.said.contains(word), "{word}:\n{}", fresh.said);
    }

    // Running `deploy` sets up the missing mail domain.
    fresh.dns = Some(true);
    run(&mut fresh, "--yes")?;
    assert_eq!(
        mail_mark(&fresh).as_deref(),
        Some("id.example.org z1 sub1 +dmarc")
    );
    assert!(
        fresh
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );

    // When the mail domain is already enabled, restore prints no missing-domain warning.
    let mut present = with_mail_zone(lost("id.example.org", 1));
    present.notes = vec![Some(RestoreStage::Done { untold: 0 })];
    present.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "already".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    restored(
        &mut present,
        "--from backup.age --address id.example.org --near enam --mail-from signin@id.example.org --yes",
    )?;
    assert!(
        !present
            .said
            .contains("is not set up in Cloudflare Email Sending"),
        "{}",
        present.said
    );
    Ok(())
}

#[test]
fn an_unchanged_sender_with_conflict_unlisted_apex_or_unreadable_old_mark_lets_the_update_go_on()
-> Check {
    const FAULT: &str = "{\"success\":false,\"errors\":[{\"code\":9999,\"message\":\"outage\"}],\"messages\":[],\"result\":null}\n500";

    // 1. Unchanged sender with a DNS conflict in preview: leaves mail alone and updates.
    let mut conflict = with_mail_zone(settled()?);
    conflict.dns = Some(true);
    conflict
        .workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(
            "IDENT_MAIL_FROM".to_owned(),
            "signin@id.example.org".to_owned(),
        );
    conflict.mail.conflicts.insert(
        "id.example.org".to_owned(),
        r#"{"code":"mx.foreign","existing":{"type":"MX","name":"cf-bounce.id.example.org","content":"mail.other.example","priority":20}}"#.to_owned(),
    );
    conflict.changes.clear();
    conflict.said.clear();
    run(&mut conflict, "--yes --name Hearth-2")?;
    assert!(
        conflict
            .said
            .contains("has conflicting DNS records (MX cf-bounce.id.example.org 20 mail.other.example (mx.foreign)); this update leaves it as it is."),
        "{}",
        conflict.said
    );
    assert!(!conflict.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(
        sent(&conflict)
            .variables
            .get("IDENT_SERVICE_NAME")
            .map(String::as_str),
        Some("Hearth-2")
    );

    // 2. Unchanged apex sender not in subdomains list: unattended --yes still updates and leaves it alone.
    let mut apex = with_mail_zone(settled()?);
    apex.dns = Some(true);
    apex.alone = true;
    apex.workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(
            "IDENT_MAIL_FROM".to_owned(),
            "signin@example.org".to_owned(),
        );
    apex.changes.clear();
    apex.said.clear();
    run(&mut apex, "--yes --name Hearth-2")?;
    for word in [
        "The apex mail domain example.org is not listed under Email Sending subdomains, so this update leaves it as it is.",
        "Give --mail-from with a new sender",
        "Compute, Email Service, Email Sending",
    ] {
        assert!(apex.said.contains(word), "{word}:\n{}", apex.said);
    }
    assert!(apex.mail.subdomains.is_empty());
    assert!(!apex.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(
        sent(&apex)
            .variables
            .get("IDENT_SERVICE_NAME")
            .map(String::as_str),
        Some("Hearth-2")
    );

    // 3. Unchanged sender with an old mark whose zone cannot be read: keeps the mark and updates.
    let mut old_mark = with_mail_zone(settled()?);
    old_mark.dns = Some(true);
    old_mark
        .mail
        .zones
        .insert("z2".to_owned(), "other.org".to_owned());
    old_mark.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "sub1".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    let vars = &mut old_mark.workers.get_mut(MAIN).ok_or("no main")?.variables;
    vars.insert(
        "IDENT_MAIL_FROM".to_owned(),
        "signin@id.example.org".to_owned(),
    );
    vars.insert(
        MAIL_DOMAIN.to_owned(),
        "old.other.org z2 old1;id.example.org z1 sub1".to_owned(),
    );
    old_mark.broken = (1, "zones/z2/email/sending/subdomains", FAULT);
    old_mark.changes.clear();
    old_mark.said.clear();
    run(&mut old_mark, "--yes --name Hearth-2")?;
    assert!(
        old_mark.said.contains(
            "old.other.org stays with its mark: Cloudflare Email Sending could not be read"
        ),
        "{}",
        old_mark.said
    );
    assert_eq!(
        mail_mark(&old_mark).as_deref(),
        Some("id.example.org z1 sub1;old.other.org z2 old1")
    );
    assert!(!old_mark.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(
        sent(&old_mark)
            .variables
            .get("IDENT_SERVICE_NAME")
            .map(String::as_str),
        Some("Hearth-2")
    );
    Ok(())
}

#[test]
fn an_unknown_zone_counts_as_apex_when_undoing_a_mail_domain() -> Check {
    const FAULT: &str = "{\"success\":false,\"errors\":[{\"code\":9999,\"message\":\"outage\"}],\"messages\":[],\"result\":null}\n500";

    // 1. In `deploy --mail-from none`, when zone lookup fails, treat as apex: warn and refuse `--yes` alone.
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    machine.changes.clear();
    machine.said.clear();
    machine.broken = (1, "zones?account.id=a1", FAULT);
    let why = run(&mut machine, "--yes --mail-from none")
        .err()
        .unwrap_or_default();
    assert!(
        machine.said.contains("_dmarc.id.example.org"),
        "{}",
        machine.said
    );
    assert!(why.contains("--yes alone does not confirm it"), "{why}");
    assert!(machine.changes.is_empty());

    // Typing the domain confirms and deletes it.
    machine.said.clear();
    machine.broken = (1, "zones?account.id=a1", FAULT);
    machine.answers = vec!["id.example.org"];
    run(&mut machine, "--yes --mail-from none")?;
    assert!(machine.mail.subdomains.is_empty());

    // 2. In `take-away`, when zone lookup fails, also include the auto-created _dmarc note.
    let mut away = with_mail_zone(settled()?);
    away.dns = Some(true);
    run(&mut away, "--yes --mail-from signin@id.example.org")?;
    away.said.clear();
    away.broken = (1, "zones?account.id=a1", FAULT);
    away.answers = vec!["id.example.org"];
    typed(&mut away, "cloudflare take-away --without-backup")?;
    assert!(
        away.said
            .contains("also deletes the auto-created TXT _dmarc.id.example.org record"),
        "{}",
        away.said
    );
    assert!(away.mail.subdomains.is_empty());
    Ok(())
}

#[test]
fn an_unfinished_mark_never_deletes_and_finishing_previews_and_asks_at_the_apex() -> Check {
    // 1. Stop between the prep upload and POST .../subdomains, leaving an unfinished mark (no id).
    let flags = "--yes --mail-from signin@id.example.org";
    let mut probe = with_mail_zone(settled()?);
    probe.dns = Some(true);
    run(&mut probe, flags)?;
    let post_at = probe
        .changes
        .iter()
        .position(|c| c == "POST zones/z1/email/sending/subdomains id.example.org")
        .ok_or("no POST call")?;

    let stopped = || -> Result<Fake, String> {
        let mut m = with_mail_zone(settled()?);
        m.dns = Some(true);
        m.changes.clear();
        m.stop = Some(Stop::Before(post_at));
        let why = deploy(&mut m, "t", &asked(flags)).err().unwrap_or_default();
        assert!(why.contains("Run the same command again"), "{why}");
        m.stop = None;
        assert_eq!(mail_mark(&m).as_deref(), Some("id.example.org z1 +dmarc"));
        // Someone creates the domain in Cloudflare meanwhile.
        m.mail.subdomains.insert(
            ("z1".to_owned(), "id.example.org".to_owned()),
            MailDomain {
                tag: "manual-tag".to_owned(),
                enabled: true,
                dns_fixed: true,
            },
        );
        m.changes.clear();
        m.said.clear();
        Ok(m)
    };

    // Undo via routine deploy (IDENT_MAIL_FROM still unset), --mail-from none, sender switch, and take-away
    // must all leave the domain alone and say where to remove it.
    for cmd in [
        "--yes",
        "--yes --mail-from none",
        "--yes --mail-from signin@other.example.org",
    ] {
        let mut m = stopped()?;
        run(&mut m, cmd)?;
        assert!(
            m.mail
                .subdomains
                .contains_key(&("z1".to_owned(), "id.example.org".to_owned())),
            "{cmd}"
        );
        assert!(
            !m.changes
                .iter()
                .any(|c| c.starts_with("DELETE zones/z1/email/sending/subdomains")),
            "{cmd}: {:?}",
            m.changes
        );
        for word in [
            "id.example.org stays",
            "Compute, Email Service, Email Sending",
        ] {
            assert!(m.said.contains(word), "{cmd} missing {word}:\n{}", m.said);
        }
    }
    let mut away = stopped()?;
    away.answers = vec!["id.example.org"];
    typed(&mut away, "cloudflare take-away --without-backup")?;
    assert!(
        away.mail
            .subdomains
            .contains_key(&("z1".to_owned(), "id.example.org".to_owned()))
    );
    assert!(
        !away
            .changes
            .iter()
            .any(|c| c.starts_with("DELETE zones/z1/email/sending/subdomains"))
    );
    assert!(
        away.said.contains("id.example.org stays")
            && away.said.contains("Compute, Email Service, Email Sending"),
        "{}",
        away.said
    );

    // 2. Stop after POST .../subdomains (before fix_dns): retrying without --yes shows preview and asks.
    let mut after_post = with_mail_zone(settled()?);
    after_post.dns = Some(true);
    after_post.changes.clear();
    after_post.stop = Some(Stop::After(post_at));
    let why = deploy(&mut after_post, "t", &asked(flags))
        .err()
        .unwrap_or_default();
    assert!(why.contains("Run the same command again"), "{why}");
    after_post.stop = None;
    assert_eq!(
        mail_mark(&after_post).as_deref(),
        Some("id.example.org z1 +dmarc")
    );
    after_post.changes.clear();
    after_post.said.clear();
    after_post.answers = vec!["n"];
    let why = run(&mut after_post, "--mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("Nothing was changed"), "{why}");
    for word in [
        "finishes setting up the mail domain id.example.org",
        "MX cf-bounce.id.example.org 10 route1.mx.cloudflare.net",
    ] {
        assert!(
            after_post.said.contains(word),
            "{word}:\n{}",
            after_post.said
        );
    }
    assert!(after_post.changes.is_empty(), "{:?}", after_post.changes);

    // A DNS conflict on finish stops before changing anything.
    after_post.mail.conflicts.insert(
        "id.example.org".to_owned(),
        r#"{"code":"mx.foreign","existing":{"type":"MX","name":"cf-bounce.id.example.org","content":"mail.other.example","priority":20}}"#.to_owned(),
    );
    let why = run(&mut after_post, "--yes --mail-from signin@id.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("conflicts with DNS records"), "{why}");
    assert!(after_post.changes.is_empty());
    after_post.mail.conflicts.clear();

    // Confirming finishes fix_dns and records the concrete id with +dmarc preserved.
    after_post.answers = vec!["y"];
    run(&mut after_post, "--mail-from signin@id.example.org")?;
    assert_eq!(
        mail_mark(&after_post).as_deref(),
        Some("id.example.org z1 sub1 +dmarc")
    );
    assert!(
        after_post
            .mail
            .subdomains
            .get(&("z1".to_owned(), "id.example.org".to_owned()))
            .is_some_and(|one| one.dns_fixed)
    );

    // 3. Stop after POST at the apex: retrying with --yes alone stops; typing the apex finishes it.
    let mut apex_probe = with_mail_zone(settled()?);
    apex_probe.dns = Some(true);
    apex_probe.answers = vec!["example.org"];
    run(&mut apex_probe, "--yes --mail-from signin@example.org")?;
    let apex_post = apex_probe
        .changes
        .iter()
        .position(|c| c == "POST zones/z1/email/sending/subdomains example.org")
        .ok_or("no apex POST")?;

    let mut apex = with_mail_zone(settled()?);
    apex.dns = Some(true);
    apex.changes.clear();
    apex.answers = vec!["example.org"];
    apex.stop = Some(Stop::After(apex_post));
    let why = deploy(
        &mut apex,
        "t",
        &asked("--yes --mail-from signin@example.org"),
    )
    .err()
    .unwrap_or_default();
    assert!(why.contains("Run the same command again"), "{why}");
    apex.stop = None;
    assert_eq!(mail_mark(&apex).as_deref(), Some("example.org z1 +dmarc"));

    apex.changes.clear();
    apex.said.clear();
    let why = run(&mut apex, "--yes --mail-from signin@example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("--yes alone does not confirm it"), "{why}");
    assert!(
        apex.said.contains("concerns all mail of example.org")
            && apex.said.contains("MX cf-bounce.example.org"),
        "{}",
        apex.said
    );
    assert!(apex.changes.is_empty(), "{:?}", apex.changes);

    apex.answers = vec!["example.org"];
    run(&mut apex, "--yes --mail-from signin@example.org")?;
    assert_eq!(
        mail_mark(&apex).as_deref(),
        Some("example.org z1 sub1 +dmarc")
    );
    Ok(())
}

#[test]
fn undoing_a_non_apex_mail_domain_names_dmarc_handling() -> Check {
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;

    machine.said.clear();
    run(&mut machine, "--yes --mail-from none")?;
    assert!(
        machine
            .said
            .contains("also deletes the auto-created TXT _dmarc.id.example.org record"),
        "{}",
        machine.said
    );

    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    machine.said.clear();
    machine.answers = vec!["id.example.org"];
    typed(&mut machine, "cloudflare take-away --without-backup")?;
    assert!(
        machine
            .said
            .contains("also deletes the auto-created TXT _dmarc.id.example.org record"),
        "{}",
        machine.said
    );
    Ok(())
}

#[test]
fn auto_created_dmarc_is_removed_on_undo_take_away_and_interrupted_delete() -> Check {
    // 1. Deploy creates subdomain and Cloudflare auto-creates _dmarc; --mail-from none removes both.
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert!(machine.mail.has_dmarc("z1", "id.example.org"));
    assert_eq!(
        mail_mark(&machine).as_deref(),
        Some("id.example.org z1 sub1 +dmarc")
    );

    machine.changes.clear();
    run(&mut machine, "--yes --mail-from none")?;
    assert!(machine.mail.subdomains.is_empty());
    assert!(
        machine.mail.dns_records.get("z1").is_none_or(Vec::is_empty),
        "{:?}",
        machine.mail.dns_records
    );
    assert!(
        machine
            .changes
            .iter()
            .any(|c| c.starts_with("DELETE zones/z1/dns_records/")),
        "{:?}",
        machine.changes
    );
    assert_eq!(mail_mark(&machine), None);

    // 2. take-away removes both the subdomain and its auto-created _dmarc.
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    assert!(machine.mail.has_dmarc("z1", "id.example.org"));
    machine.changes.clear();
    machine.answers = vec!["id.example.org"];
    typed(&mut machine, "cloudflare take-away --without-backup")?;
    assert!(machine.mail.subdomains.is_empty());
    assert!(
        machine.mail.dns_records.get("z1").is_none_or(Vec::is_empty),
        "{:?}",
        machine.mail.dns_records
    );

    // 3. Stopping right after DELETE subdomain leaves _dmarc behind; retrying --mail-from none removes it.
    let mut interrupted = with_mail_zone(settled()?);
    interrupted.dns = Some(true);
    run(&mut interrupted, "--yes --mail-from signin@id.example.org")?;
    let mut probe = with_mail_zone(settled()?);
    probe.dns = Some(true);
    probe.workers.clone_from(&interrupted.workers);
    probe.mail = interrupted.mail.clone();
    run(&mut probe, "--yes --mail-from none")?;
    let del_sub = probe
        .changes
        .iter()
        .position(|c| c == "DELETE zones/z1/email/sending/subdomains/sub1")
        .ok_or("no subdomain delete")?;

    interrupted.changes.clear();
    interrupted.stop = Some(Stop::After(del_sub));
    let why = deploy(&mut interrupted, "t", &asked("--yes --mail-from none"))
        .err()
        .unwrap_or_default();
    assert!(why.contains("Run the same command again"), "{why}");
    assert!(interrupted.mail.subdomains.is_empty());
    assert!(interrupted.mail.has_dmarc("z1", "id.example.org"));
    assert_eq!(
        mail_mark(&interrupted).as_deref(),
        Some("id.example.org z1 sub1 +dmarc")
    );

    interrupted.stop = None;
    run(&mut interrupted, "--yes --mail-from none")?;
    assert!(
        interrupted
            .mail
            .dns_records
            .get("z1")
            .is_none_or(Vec::is_empty),
        "{:?}",
        interrupted.mail.dns_records
    );
    assert_eq!(mail_mark(&interrupted), None);
    Ok(())
}

#[test]
fn a_pre_existing_dmarc_record_is_never_deleted_even_if_identical_to_cloudflares_default() -> Check
{
    for content in [
        "v=DMARC1; p=none;",
        "v=DMARC1; p=reject;",
        "\"v=DMARC1; p=reject;\"",
    ] {
        // 1. Pre-existing customer DMARC before deploy: mark has no +dmarc, undo never touches _dmarc.
        let mut machine = with_mail_zone(settled()?);
        machine.dns = Some(true);
        let customer_id = machine
            .mail
            .add_dns("z1", "TXT", "_dmarc.id.example.org", content, None);
        run(&mut machine, "--yes --mail-from signin@id.example.org")?;
        assert_eq!(
            mail_mark(&machine).as_deref(),
            Some("id.example.org z1 sub1"),
            "{content}"
        );

        machine.changes.clear();
        machine.said.clear();
        run(&mut machine, "--yes --mail-from none")?;
        assert!(
            machine
                .said
                .contains("Any pre-existing TXT _dmarc.id.example.org record stays untouched"),
            "{content}:\n{}",
            machine.said
        );
        assert!(
            !machine.changes.iter().any(|c| c.contains("dns_records")),
            "{content}: {:?}",
            machine.changes
        );
        let kept = machine
            .mail
            .dns_records
            .get("z1")
            .cloned()
            .unwrap_or_default();
        assert_eq!(kept.len(), 1, "{content}: {kept:?}");
        let rec = kept.first().ok_or("missing kept dmarc")?;
        assert_eq!(rec.id, customer_id, "{content}");
        assert_eq!(rec.content, content, "{content}");

        // 2. Interrupted create with pre-existing DMARC, finished on retry, then take-away: still untouched.
        let mut probe = with_mail_zone(settled()?);
        probe.dns = Some(true);
        probe
            .mail
            .add_dns("z1", "TXT", "_dmarc.id.example.org", content, None);
        run(&mut probe, "--yes --mail-from signin@id.example.org")?;
        let post_at = probe
            .changes
            .iter()
            .position(|c| c == "POST zones/z1/email/sending/subdomains id.example.org")
            .ok_or("no POST")?;

        let mut split = with_mail_zone(settled()?);
        split.dns = Some(true);
        let split_id = split
            .mail
            .add_dns("z1", "TXT", "_dmarc.id.example.org", content, None);
        split.changes.clear();
        split.stop = Some(Stop::After(post_at));
        let _ = deploy(
            &mut split,
            "t",
            &asked("--yes --mail-from signin@id.example.org"),
        );
        split.stop = None;
        assert_eq!(
            mail_mark(&split).as_deref(),
            Some("id.example.org z1"),
            "{content}"
        );
        run(&mut split, "--yes --mail-from signin@id.example.org")?;
        assert_eq!(
            mail_mark(&split).as_deref(),
            Some("id.example.org z1 sub1"),
            "{content}"
        );
        split.changes.clear();
        split.answers = vec!["id.example.org"];
        typed(&mut split, "cloudflare take-away --without-backup")?;
        assert!(
            !split.changes.iter().any(|c| c.contains("dns_records")),
            "{content}: {:?}",
            split.changes
        );
        let kept = split
            .mail
            .dns_records
            .get("z1")
            .cloned()
            .unwrap_or_default();
        assert_eq!(kept.len(), 1, "{content}: {kept:?}");
        let rec = kept.first().ok_or("missing split dmarc")?;
        assert_eq!(rec.id, split_id, "{content}");
    }

    // 3. A legacy 0.1.2 mark (without +dmarc) also never deletes _dmarc.
    let mut legacy = with_mail_zone(settled()?);
    legacy.dns = Some(true);
    legacy.mail.subdomains.insert(
        ("z1".to_owned(), "id.example.org".to_owned()),
        MailDomain {
            tag: "sub1".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    let legacy_dmarc = legacy.mail.add_dns(
        "z1",
        "TXT",
        "_dmarc.id.example.org",
        "\"v=DMARC1; p=reject;\"",
        None,
    );
    let vars = &mut legacy.workers.get_mut(MAIN).ok_or("no main")?.variables;
    vars.insert(
        "IDENT_MAIL_FROM".to_owned(),
        "signin@id.example.org".to_owned(),
    );
    vars.insert(MAIL_DOMAIN.to_owned(), "id.example.org z1 sub1".to_owned());
    legacy.changes.clear();
    run(&mut legacy, "--yes --mail-from none")?;
    assert!(
        !legacy.changes.iter().any(|c| c.contains("dns_records")),
        "{:?}",
        legacy.changes
    );
    let kept = legacy
        .mail
        .dns_records
        .get("z1")
        .cloned()
        .unwrap_or_default();
    assert_eq!(kept.len(), 1);
    let rec = kept.first().ok_or("missing legacy dmarc")?;
    assert_eq!(rec.id, legacy_dmarc);
    Ok(())
}

#[test]
fn a_modified_or_multiple_auto_created_dmarc_record_is_never_deleted() -> Check {
    // 1. Operator edits the auto-created _dmarc record after deploy.
    let mut edited = with_mail_zone(settled()?);
    edited.dns = Some(true);
    run(&mut edited, "--yes --mail-from signin@id.example.org")?;
    if let Some(list) = edited.mail.dns_records.get_mut("z1") {
        for rec in list.iter_mut() {
            if rec.name == "_dmarc.id.example.org" {
                rec.content = "\"v=DMARC1; p=quarantine; rua=mailto:dmarc@example.org\"".to_owned();
            }
        }
    }
    edited.changes.clear();
    edited.said.clear();
    run(&mut edited, "--yes --mail-from none")?;
    assert!(
        edited.said.contains(
            "Left TXT _dmarc.id.example.org in place: it no longer matches Cloudflare's default"
        ),
        "{}",
        edited.said
    );
    assert!(
        !edited.changes.iter().any(|c| c.contains("dns_records")),
        "{:?}",
        edited.changes
    );
    assert!(edited.mail.has_dmarc("z1", "id.example.org"));

    // 2. A second TXT record exists at _dmarc.<domain>: neither record is deleted.
    let mut multiple = with_mail_zone(settled()?);
    multiple.dns = Some(true);
    run(&mut multiple, "--yes --mail-from signin@id.example.org")?;
    multiple.mail.add_dns(
        "z1",
        "TXT",
        "_dmarc.id.example.org",
        "\"v=DMARC1; p=none;\"",
        None,
    );
    multiple.changes.clear();
    multiple.said.clear();
    run(&mut multiple, "--yes --mail-from none")?;
    assert!(
        multiple
            .said
            .contains("Left TXT _dmarc.id.example.org in place"),
        "{}",
        multiple.said
    );
    assert!(
        !multiple.changes.iter().any(|c| c.contains("dns_records")),
        "{:?}",
        multiple.changes
    );
    let kept = multiple
        .mail
        .dns_records
        .get("z1")
        .cloned()
        .unwrap_or_default();
    assert_eq!(kept.len(), 2, "{kept:?}");
    Ok(())
}

#[test]
fn without_dns_permission_undo_and_take_away_succeed_and_warn_about_leftover_dmarc() -> Check {
    // 1. --mail-from none without Zone, DNS: Edit.
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;
    machine.mail.dns_right = Some(false);
    machine.said.clear();
    run(&mut machine, "--yes --mail-from none")?;
    assert!(machine.mail.subdomains.is_empty());
    assert_eq!(mail_mark(&machine), None);
    assert!(machine.mail.has_dmarc("z1", "id.example.org"));
    for word in [
        "TXT _dmarc.id.example.org",
        "Zone, DNS: Edit",
        "DNS, Records",
    ] {
        assert!(machine.said.contains(word), "{word}:\n{}", machine.said);
    }

    // 2. take-away without Zone, DNS: Edit.
    let mut away = with_mail_zone(settled()?);
    away.dns = Some(true);
    run(&mut away, "--yes --mail-from signin@id.example.org")?;
    away.mail.dns_right = Some(false);
    away.said.clear();
    away.answers = vec!["id.example.org"];
    typed(&mut away, "cloudflare take-away --without-backup")?;
    assert!(away.mail.subdomains.is_empty());
    assert!(away.mail.has_dmarc("z1", "id.example.org"));
    for word in [
        "TXT _dmarc.id.example.org",
        "Zone, DNS: Edit",
        "DNS, Records",
    ] {
        assert!(away.said.contains(word), "{word}:\n{}", away.said);
    }
    Ok(())
}

#[test]
fn dns_check_reports_ok_for_a_ready_mail_domain_and_changes_nothing() -> Check {
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from signin@id.example.org")?;

    machine.alone = true;
    machine.paper.clear();
    machine.requests.clear();
    machine.changes.clear();
    machine.said.clear();
    machine.built = 0;
    let before = (
        machine.workers.clone(),
        machine.mail.subdomains.clone(),
        machine.mail.dns_records.clone(),
    );

    typed(&mut machine, "cloudflare dns-check")?;
    for word in [
        "Mail from      signin@id.example.org",
        "Mail domain    id.example.org",
        "Zone           example.org (z1)",
        "Email Sending  enabled (made by this command)",
        "  OK          MX cf-bounce.id.example.org 10 route1.mx.cloudflare.net",
        "  OK          TXT cf-bounce.id.example.org v=spf1 include:_spf.mx.cloudflare.net ~all",
        "  OK          TXT cf-bounce._domainkey.id.example.org v=DKIM1; k=rsa; p=KEY",
        "  OK          TXT _dmarc.id.example.org v=DMARC1; p=reject;",
        "This only read. Nothing was changed.",
    ] {
        assert!(machine.said.contains(word), "{word}:\n{}", machine.said);
    }
    assert!(!machine.said.contains("MISSING"), "{}", machine.said);
    assert!(!machine.said.contains("MISMATCHED"), "{}", machine.said);
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    assert_eq!(machine.built, 0);
    assert_eq!(
        (
            machine.workers,
            machine.mail.subdomains,
            machine.mail.dns_records
        ),
        before
    );
    Ok(())
}

#[test]
fn dns_check_reports_missing_mismatched_disabled_unboarded_and_refuses_bad_domain() -> Check {
    // 1. Unboarded domain with missing DNS records via --domain (needs no Worker).
    let mut fresh = with_mail_zone(Fake::new());
    fresh.alone = true;
    fresh.changes.clear();
    fresh.said.clear();
    let why = typed(&mut fresh, "cloudflare dns-check --domain mail.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("not ready for sending"), "{why}");
    for word in [
        "Mail domain    mail.example.org",
        "Email Sending  not set up",
        "  MISSING     MX cf-bounce.mail.example.org 10 route1.mx.cloudflare.net",
        "  MISSING     TXT cf-bounce.mail.example.org v=spf1 include:_spf.mx.cloudflare.net ~all",
        "  MISSING     TXT cf-bounce._domainkey.mail.example.org v=DKIM1; k=rsa; p=KEY",
        "  MISSING     TXT _dmarc.mail.example.org v=DMARC1; p=reject;",
        "This only read. Nothing was changed.",
    ] {
        assert!(fresh.said.contains(word), "{word}:\n{}", fresh.said);
    }
    assert!(fresh.changes.is_empty(), "{:?}", fresh.changes);

    // 2. Mixed state: SPF + DMARC OK, DKIM missing, MX mismatched (foreign conflict).
    let mut mixed = with_mail_zone(settled()?);
    mixed.dns = Some(true);
    run(&mut mixed, "--yes --mail-from signin@id.example.org")?;
    mixed.mail.conflicts.insert(
        "id.example.org".to_owned(),
        concat!(
            r#"{"code":"mx.foreign","existing":{"type":"MX","name":"cf-bounce.id.example.org","content":"mail.other.example","priority":20}},"#,
            r#"{"code":"dkim.missing","missing":{"type":"TXT","name":"cf-bounce._domainkey.id.example.org","content":"v=DKIM1; k=rsa; p=KEY","ttl":1}}"#
        )
        .to_owned(),
    );
    mixed.changes.clear();
    mixed.said.clear();
    let why = typed(&mut mixed, "cloudflare dns-check")
        .err()
        .unwrap_or_default();
    assert!(why.contains("not ready for sending"), "{why}");
    for word in [
        "  MISMATCHED  MX cf-bounce.id.example.org 10 route1.mx.cloudflare.net",
        "found: MX cf-bounce.id.example.org 20 mail.other.example (mx.foreign)",
        "  OK          TXT cf-bounce.id.example.org v=spf1 include:_spf.mx.cloudflare.net ~all",
        "  MISSING     TXT cf-bounce._domainkey.id.example.org v=DKIM1; k=rsa; p=KEY",
        "  OK          TXT _dmarc.id.example.org v=DMARC1; p=reject;",
    ] {
        assert!(mixed.said.contains(word), "{word}:\n{}", mixed.said);
    }
    assert!(mixed.changes.is_empty(), "{:?}", mixed.changes);

    // 3. Disabled sending subdomain even when all DNS records are OK.
    mixed.mail.conflicts.clear();
    if let Some(sub) = mixed
        .mail
        .subdomains
        .get_mut(&("z1".to_owned(), "id.example.org".to_owned()))
    {
        sub.enabled = false;
    }
    mixed.said.clear();
    let why = typed(&mut mixed, "cloudflare dns-check")
        .err()
        .unwrap_or_default();
    assert!(why.contains("not ready for sending"), "{why}");
    assert!(
        mixed.said.contains("Email Sending  disabled")
            && mixed.said.contains("Enable id.example.org"),
        "{}",
        mixed.said
    );

    // 4. Deployment without IDENT_MAIL_FROM succeeds with a clear message.
    let mut no_mail = with_mail_zone(settled()?);
    no_mail.said.clear();
    typed(&mut no_mail, "cloudflare dns-check")?;
    assert!(
        no_mail.said.contains("this deployment sends no mail"),
        "{}",
        no_mail.said
    );

    // 5. Missing Email Sending permission fails with a clear message.
    let mut denied = with_mail_zone(Fake::new());
    denied.mail.right = false;
    let why = typed(&mut denied, "cloudflare dns-check --domain id.example.org")
        .err()
        .unwrap_or_default();
    assert!(why.contains("Account, Email Sending: Edit"), "{why}");

    // 6. Invalid --domain values (including single-label hostnames) are refused before making any request.
    for bad in [
        "../other",
        "localhost",
        "mail",
        "signin@id.example.org",
        "id.example.org/path",
        "id.example.org:443",
    ] {
        let mut check = with_mail_zone(Fake::new());
        check.requests.clear();
        let why = typed(&mut check, &format!("cloudflare dns-check --domain {bad}"))
            .err()
            .unwrap_or_default();
        assert!(
            why.contains("--domain needs a domain alone"),
            "{bad}: {why}"
        );
        assert!(check.requests.is_empty(), "{bad}: {:?}", check.requests);
    }

    // 7. Multiple MX records where only one is missing: the other two must report OK, not MISSING.
    const THREE_MX: &str = concat!(
        r#"{"success":true,"errors":[],"messages":[],"result":{"records":["#,
        r#"{"type":"MX","name":"cf-bounce.id.example.org","content":"route1.mx.cloudflare.net","priority":10,"ttl":1},"#,
        r#"{"type":"MX","name":"cf-bounce.id.example.org","content":"route2.mx.cloudflare.net","priority":20,"ttl":1},"#,
        r#"{"type":"MX","name":"cf-bounce.id.example.org","content":"route3.mx.cloudflare.net","priority":30,"ttl":1}"#,
        r#"],"errors":["#,
        r#"{"code":"mx.missing","missing":{"type":"MX","name":"cf-bounce.id.example.org","content":"route3.mx.cloudflare.net","priority":30,"ttl":1}}"#,
        "]}}\n200",
    );
    let mut multi_mx = with_mail_zone(settled()?);
    multi_mx.dns = Some(true);
    run(&mut multi_mx, "--yes --mail-from signin@id.example.org")?;
    multi_mx.broken = (1, "subdomains/preview", THREE_MX);
    multi_mx.changes.clear();
    multi_mx.said.clear();
    let why = typed(&mut multi_mx, "cloudflare dns-check")
        .err()
        .unwrap_or_default();
    assert!(why.contains("not ready for sending"), "{why}");
    for word in [
        "  OK          MX cf-bounce.id.example.org 10 route1.mx.cloudflare.net",
        "  OK          MX cf-bounce.id.example.org 20 route2.mx.cloudflare.net",
        "  MISSING     MX cf-bounce.id.example.org 30 route3.mx.cloudflare.net",
    ] {
        assert!(multi_mx.said.contains(word), "{word}:\n{}", multi_mx.said);
    }
    Ok(())
}

#[test]
fn list_subdomains_reads_every_page_and_stops_when_a_later_page_fails() -> Check {
    const FAULT: &str = "{\"success\":false,\"errors\":[{\"code\":9999,\"message\":\"page outage\"}],\"messages\":[],\"result\":null}\n500";
    let mut machine = with_mail_zone(settled()?);
    machine.dns = Some(true);
    machine.mail.page_size = Some(2);
    for i in 1..=5 {
        machine.mail.subdomains.insert(
            ("z1".to_owned(), format!("m{i}.example.org")),
            MailDomain {
                tag: format!("t{i}"),
                enabled: true,
                dns_fixed: true,
            },
        );
    }

    // Domain on page 3 is found as already set up and never claimed or re-created.
    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes --mail-from signin@m5.example.org")?;
    assert!(
        machine
            .said
            .contains("m5.example.org is set up for Email Sending already"),
        "{}",
        machine.said
    );
    assert_eq!(mail_mark(&machine), None);
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));

    // If page 2 fails when changing sender, stop before changing anything.
    machine.changes.clear();
    machine.broken = (1, "page=2", FAULT);
    let why = run(&mut machine, "--yes --mail-from signin@new.example.org")
        .err()
        .unwrap_or_default();
    assert!(
        why.contains("could not be read. Nothing was changed."),
        "{why}"
    );
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);

    // If page 2 fails when the sender is unchanged, leave the mail domain alone.
    machine.changes.clear();
    machine.said.clear();
    machine.broken = (1, "page=2", FAULT);
    run(&mut machine, "--yes --name Hearth-2")?;
    assert!(
        machine
            .said
            .contains("Whether the mail domain m5.example.org is set up could not be checked"),
        "{}",
        machine.said
    );
    assert!(!machine.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(
        sent(&machine)
            .variables
            .get("IDENT_SERVICE_NAME")
            .map(String::as_str),
        Some("Hearth-2")
    );
    Ok(())
}

#[test]
fn rotate_pepper_leaves_pending_mail_domain_work_for_deploy() -> Check {
    use super::operating::used;

    // 1. Pending setup: sender is set on Worker, domain is missing at Cloudflare.
    let mut create = with_mail_zone(used()?);
    create.dns = Some(true);
    create
        .workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(
            "IDENT_MAIL_FROM".to_owned(),
            "signin@id.example.org".to_owned(),
        );
    create.changes.clear();
    create.said.clear();
    create.answers = vec!["y", "y", "y"];
    typed(&mut create, "cloudflare rotate pepper")?;
    assert!(create.mail.subdomains.is_empty());
    assert!(!create.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(mail_mark(&create), None);
    for word in [
        "id.example.org is waiting to be set up",
        "ident cloudflare deploy",
    ] {
        assert!(create.said.contains(word), "{word}:\n{}", create.said);
    }

    // 2. Pending removal: old owned mark stays while IDENT_MAIL_FROM is unset.
    let mut remove = with_mail_zone(used()?);
    remove.dns = Some(true);
    remove.mail.subdomains.insert(
        ("z1".to_owned(), "old.example.org".to_owned()),
        MailDomain {
            tag: "sub1".to_owned(),
            enabled: true,
            dns_fixed: true,
        },
    );
    remove
        .workers
        .get_mut(MAIN)
        .ok_or("no main")?
        .variables
        .insert(MAIL_DOMAIN.to_owned(), "old.example.org z1 sub1".to_owned());
    remove.changes.clear();
    remove.said.clear();
    remove.answers = vec!["y", "y", "y"];
    typed(&mut remove, "cloudflare rotate pepper")?;
    assert!(
        remove
            .mail
            .subdomains
            .contains_key(&("z1".to_owned(), "old.example.org".to_owned()))
    );
    assert!(!remove.changes.iter().any(|c| c.contains("email/sending")));
    assert_eq!(
        mail_mark(&remove).as_deref(),
        Some("old.example.org z1 sub1")
    );
    for word in [
        "old.example.org is waiting to be removed",
        "ident cloudflare deploy",
    ] {
        assert!(remove.said.contains(word), "{word}:\n{}", remove.said);
    }
    Ok(())
}
