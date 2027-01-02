//! Onboarding and removing a Cloudflare Email Sending domain for `--mail-from`.

use std::collections::BTreeMap;

use ident_webauthn_rp::RpId;
use serde::{Deserialize, Serialize};

use super::super::{AGAIN, MAIN, Variables, step};
use super::api::{Body, Failed, Method};
use super::{Account, json};
use crate::config::Variable;
use crate::machine::Machine;

/// The sending domain that this command made, with its zone and Cloudflare's id once created.
/// Without `IDENT_`, or a Worker of a release before it would refuse it.
pub(in crate::deploy) const MAIL_DOMAIN: &str = "MAIL_DOMAIN";

const DASHBOARD: &str = "Compute, Email Service, Email Sending";
const RIGHT: &str = "Account, Email Sending: Edit";
const DNS_RIGHT: &str = "Zone, DNS: Edit";
const AUTO_DMARC: &str = "v=DMARC1; p=reject;";
const NO_SENDING_SUBDOMAIN: [u64; 1] = [2_033];
const NO_DNS_RECORD: [u64; 1] = [81_044];
const MISSING_CODES: [&str; 4] = ["mx.missing", "spf.missing", "dkim.missing", "dmarc.missing"];
const SUBDOMAINS_PER_PAGE: u32 = 50;
const MAX_SUBDOMAIN_PAGES: u32 = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::deploy) struct Mark {
    pub(in crate::deploy) domain: String,
    pub(in crate::deploy) zone: String,
    /// `None` while the create is under way; `Some(tag)` once Cloudflare gave its id.
    pub(in crate::deploy) id: Option<String>,
    /// True only when `_dmarc.<domain>` was absent before create (`dmarc.missing` in preview),
    /// so Cloudflare auto-created its default DMARC record.
    pub(in crate::deploy) dmarc: bool,
}

impl Mark {
    fn encode(&self) -> String {
        let suffix = if self.dmarc { " +dmarc" } else { "" };
        match &self.id {
            Some(id) => format!("{} {} {id}{suffix}", self.domain, self.zone),
            None => format!("{} {}{suffix}", self.domain, self.zone),
        }
    }

    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split_ascii_whitespace();
        let domain = parts.next()?.to_ascii_lowercase();
        let zone = parts.next()?.to_owned();
        let mut id = None;
        let mut dmarc = false;
        match parts.next() {
            None => {}
            Some("+dmarc") => dmarc = true,
            Some(third) => {
                id = Some(third.to_owned());
                match parts.next() {
                    None => {}
                    Some("+dmarc") => dmarc = true,
                    Some(_) => return None,
                }
            }
        }
        if parts.next().is_some() {
            return None;
        }
        RpId::parse(&domain).ok()?;
        (is_plain_id(&zone) && id.as_deref().is_none_or(is_plain_id)).then_some(Self {
            domain,
            zone,
            id,
            dmarc,
        })
    }
}

fn is_plain_id(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(in crate::deploy) fn parse_marks(all: &Variables) -> Vec<Mark> {
    let Some(raw) = all.get(MAIL_DOMAIN) else {
        return Vec::new();
    };
    raw.split(';').filter_map(Mark::parse).collect()
}

pub(in crate::deploy) fn write_marks(all: &mut Variables, marks: &[Mark]) {
    let mut kept: Vec<Mark> = Vec::new();
    for mark in marks {
        if let Some(held) = kept
            .iter_mut()
            .find(|one| one.domain == mark.domain && one.zone == mark.zone)
        {
            if held.id.is_none() && mark.id.is_some() {
                held.id.clone_from(&mark.id);
            }
            held.dmarc |= mark.dmarc;
        } else {
            kept.push(mark.clone());
        }
    }
    if kept.is_empty() {
        all.remove(MAIL_DOMAIN);
    } else {
        let joined: Vec<_> = kept.iter().map(Mark::encode).collect();
        all.insert(MAIL_DOMAIN.to_owned(), joined.join(";"));
    }
}

pub(in crate::deploy) fn sender_domain(all: &Variables) -> Option<String> {
    let from = all.get(Variable::MailFrom.name())?;
    let (_, domain) = from.split_once('@')?;
    let domain = domain.to_ascii_lowercase();
    RpId::parse(&domain).ok().map(|_| domain)
}

#[derive(Deserialize)]
struct Zone {
    id: String,
    name: String,
}

#[derive(Clone, Deserialize)]
struct Subdomain {
    tag: String,
    name: String,
    enabled: bool,
}

#[derive(Clone, Debug, Deserialize)]
pub(in crate::deploy) struct Record {
    #[serde(rename = "type")]
    kind: Option<String>,
    name: Option<String>,
    content: Option<String>,
    priority: Option<u16>,
}

impl Record {
    fn shown(&self) -> String {
        let kind = self.kind.as_deref().unwrap_or("record");
        let name = self.name.as_deref().unwrap_or("");
        let content = self.content.as_deref().unwrap_or("");
        match self.priority {
            Some(priority) => format!("{kind} {name} {priority} {content}"),
            None => format!("{kind} {name} {content}"),
        }
    }

    fn same_as(&self, other: &Self) -> bool {
        eq_opt_ci(self.kind.as_deref(), other.kind.as_deref())
            && eq_opt_ci(self.name.as_deref(), other.name.as_deref())
            && self.priority == other.priority
            && eq_opt_txt(self.content.as_deref(), other.content.as_deref())
    }

    fn same_slot(&self, other: &Self) -> bool {
        eq_opt_ci(self.kind.as_deref(), other.kind.as_deref())
            && eq_opt_ci(self.name.as_deref(), other.name.as_deref())
    }

    fn role(&self) -> Option<&'static str> {
        let kind = self.kind.as_deref()?;
        let name = self.name.as_deref()?;
        if kind.eq_ignore_ascii_case("MX") {
            return Some("mx");
        }
        if kind.eq_ignore_ascii_case("TXT") {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("_dmarc.") {
                return Some("dmarc");
            }
            if lower.contains("._domainkey.") {
                return Some("dkim");
            }
            if self
                .content
                .as_deref()
                .is_some_and(|content| unquoted_txt(content).starts_with("v=spf1"))
            {
                return Some("spf");
            }
        }
        None
    }
}

fn eq_opt_ci(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        (None, None) => true,
        _ => false,
    }
}

fn eq_opt_txt(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => unquoted_txt(a) == unquoted_txt(b),
        (None, None) => true,
        _ => false,
    }
}

#[derive(Deserialize)]
struct Issue {
    code: String,
    conflicting_subdomain: Option<String>,
    existing: Option<Record>,
    missing: Option<Record>,
    #[serde(default)]
    multiple: Vec<Record>,
}

impl Issue {
    fn is_missing(&self) -> bool {
        MISSING_CODES.contains(&self.code.as_str())
    }

    fn conflict_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some(existing) = &self.existing {
            lines.push(format!("{} ({})", existing.shown(), self.code));
        }
        for one in &self.multiple {
            lines.push(format!("{} ({})", one.shown(), self.code));
        }
        if let Some(subdomain) = &self.conflicting_subdomain {
            lines.push(format!("sending domain {subdomain} ({})", self.code));
        }
        if lines.is_empty() {
            lines.push(self.code.clone());
        }
        lines
    }
}

#[derive(Deserialize)]
struct Preview {
    #[serde(default)]
    records: Vec<Record>,
    #[serde(default)]
    errors: Vec<Issue>,
}

#[derive(Serialize)]
struct Named<'a> {
    name: &'a str,
}

fn suffixes(domain: &str) -> Vec<&str> {
    let mut all = Vec::new();
    let mut rest = domain;
    while rest.contains('.') {
        all.push(rest);
        let Some((_, tail)) = rest.split_once('.') else {
            break;
        };
        rest = tail;
    }
    all
}

fn zone_for(
    machine: &mut impl Machine,
    account: &Account,
    domain: &str,
) -> Result<Option<Zone>, Failed> {
    for candidate in suffixes(domain) {
        let path = format!("zones?account.id={}&name={candidate}", account.id());
        let zones: Vec<Zone> = account.zone_get(machine, &path)?;
        if let Some(zone) = zones
            .into_iter()
            .find(|zone| zone.name.eq_ignore_ascii_case(candidate) && is_plain_id(&zone.id))
        {
            return Ok(Some(zone));
        }
    }
    Ok(None)
}

/// Unknown or unreadable zone counts as the apex so the warning and confirmation stay on.
fn is_apex_removal(machine: &mut impl Machine, account: &Account, mark: &Mark) -> bool {
    zone_for(machine, account, &mark.domain)
        .ok()
        .flatten()
        .is_none_or(|zone| zone.id != mark.zone || mark.domain.eq_ignore_ascii_case(&zone.name))
}

fn list_subdomains(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
) -> Result<Vec<Subdomain>, Failed> {
    let mut all = Vec::new();
    let per_page = usize::try_from(SUBDOMAINS_PER_PAGE).unwrap_or(50);
    for page in 1..=MAX_SUBDOMAIN_PAGES {
        let path = format!(
            "zones/{zone}/email/sending/subdomains?per_page={SUBDOMAINS_PER_PAGE}&page={page}"
        );
        let got = account.zone_page::<Subdomain>(machine, &path)?;
        let count = got.result.len();
        all.extend(got.result);
        match got.result_info {
            Some(info) => {
                if info.page.is_some_and(|seen| seen != page) {
                    return Err(Failed::Unknown(
                        "Cloudflare returned an unexpected page of mail domains.".to_owned(),
                    ));
                }
                if let Some(total_pages) = info.total_pages {
                    if page >= total_pages {
                        return Ok(all);
                    }
                    if count == 0 {
                        return Err(Failed::Unknown(
                            "Cloudflare stopped before giving every mail domain.".to_owned(),
                        ));
                    }
                } else if let Some(total_count) = info.total_count {
                    if u64::try_from(all.len()).unwrap_or(u64::MAX) >= total_count {
                        return Ok(all);
                    }
                    if count == 0 {
                        return Err(Failed::Unknown(
                            "Cloudflare stopped before giving every mail domain.".to_owned(),
                        ));
                    }
                } else if count < per_page {
                    return Ok(all);
                }
            }
            None if count < per_page => return Ok(all),
            None => {}
        }
    }
    Err(Failed::Unknown(
        "Cloudflare listed more pages of mail domains than this command reads.".to_owned(),
    ))
}

fn preview_subdomain(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    domain: &str,
) -> Result<Preview, Failed> {
    let path = format!("zones/{zone}/email/sending/subdomains/preview");
    let body = json(&Named { name: domain })?;
    account.zone_post(machine, &path, &Body::Json(&body))
}

pub(in crate::deploy) fn create_subdomain(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    domain: &str,
) -> Result<String, Failed> {
    let path = format!("zones/{zone}/email/sending/subdomains");
    let body = json(&Named { name: domain })?;
    let made: Subdomain = account.zone_post(machine, &path, &Body::Json(&body))?;
    if !is_plain_id(&made.tag) {
        return Err(Failed::Unknown(
            "Cloudflare returned a sending domain id that this command does not read.".to_owned(),
        ));
    }
    Ok(made.tag)
}

pub(in crate::deploy) fn fix_dns(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    id: &str,
) -> Result<(), Failed> {
    let path = format!("zones/{zone}/email/sending/subdomains/{id}/dns");
    account.zone_send(machine, Method::Post, &path, &Body::None)
}

pub(in crate::deploy) fn delete_subdomain(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    id: &str,
) -> Result<(), Failed> {
    let path = format!("zones/{zone}/email/sending/subdomains/{id}");
    match account.zone_send(machine, Method::Delete, &path, &Body::None) {
        Ok(()) => Ok(()),
        Err(why) if why.missing(&NO_SENDING_SUBDOMAIN) => Ok(()),
        Err(why) => Err(why),
    }
}

#[derive(Deserialize)]
struct DnsEntry {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    name: String,
    content: String,
}

fn unquoted_txt(content: &str) -> &str {
    content
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(content)
}

enum DmarcState {
    /// Exactly one TXT record at `_dmarc.<domain>`, still matching Cloudflare's auto-created default.
    Auto(String),
    Absent,
    /// Modified or accompanied by another TXT record — never deleted.
    Changed,
    Denied,
}

fn inspect_auto_dmarc(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    domain: &str,
) -> Result<DmarcState, Failed> {
    let target = format!("_dmarc.{domain}");
    let path = format!("zones/{zone}/dns_records?type=TXT&name={target}");
    let records: Vec<DnsEntry> = match account.zone_get(machine, &path) {
        Ok(all) => all,
        Err(why) if why.denied() => return Ok(DmarcState::Denied),
        Err(why) => return Err(why),
    };
    let matching: Vec<_> = records
        .into_iter()
        .filter(|rec| {
            rec.kind.eq_ignore_ascii_case("TXT") && rec.name.eq_ignore_ascii_case(&target)
        })
        .collect();
    Ok(match matching.as_slice() {
        [] => DmarcState::Absent,
        [only] if unquoted_txt(&only.content) == AUTO_DMARC && is_plain_id(&only.id) => {
            DmarcState::Auto(only.id.clone())
        }
        _ => DmarcState::Changed,
    })
}

fn delete_dns_record(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    id: &str,
) -> Result<(), Failed> {
    let path = format!("zones/{zone}/dns_records/{id}");
    match account.zone_send(machine, Method::Delete, &path, &Body::None) {
        Ok(()) => Ok(()),
        Err(why) if why.missing(&NO_DNS_RECORD) => Ok(()),
        Err(why) => Err(why),
    }
}

fn cleanup_auto_dmarc(
    machine: &mut impl Machine,
    account: &Account,
    zone: &str,
    domain: &str,
) -> Result<(), String> {
    match inspect_auto_dmarc(machine, account, zone, domain) {
        Ok(DmarcState::Absent) => Ok(()),
        Ok(DmarcState::Changed) => {
            machine.say(&format!(
                "Left TXT _dmarc.{domain} in place: it no longer matches Cloudflare's default \"{AUTO_DMARC}\"."
            ));
            Ok(())
        }
        Ok(DmarcState::Denied) => {
            machine.say(&format!(
                "Note: Cloudflare leaves behind the auto-created TXT _dmarc.{domain} \"{AUTO_DMARC}\" record, and this token lacks {DNS_RIGHT}. Remove it in the dashboard under DNS, Records if nothing needs it."
            ));
            Ok(())
        }
        Err(why) => Err(format!(
            "Checking the auto-created TXT _dmarc.{domain} record: this did not work.\n\n{}\n\n{AGAIN}",
            String::from(why)
        )),
        Ok(DmarcState::Auto(record_id)) => {
            machine.say(&format!(
                "Deleting the auto-created TXT _dmarc.{domain} record ..."
            ));
            match delete_dns_record(machine, account, zone, &record_id) {
                Ok(()) => Ok(()),
                Err(why) if why.denied() => {
                    machine.say(&format!(
                        "Note: Cloudflare left behind the auto-created TXT _dmarc.{domain} \"{AUTO_DMARC}\" record, and this token lacks {DNS_RIGHT}. Remove it in the dashboard under DNS, Records if nothing needs it."
                    ));
                    Ok(())
                }
                Err(why) => Err(format!(
                    "Deleting the auto-created TXT _dmarc.{domain} record: this did not work.\n\n{}\n\n{AGAIN}",
                    String::from(why)
                )),
            }
        }
    }
}

#[derive(Default)]
pub(in crate::deploy) enum Make {
    #[default]
    None,
    AlreadyThere(String),
    Disabled(String),
    Create {
        domain: String,
        zone: String,
        apex: bool,
        records: Vec<Record>,
        /// True when an earlier run already wrote the matching pending mark before stopping.
        pending: bool,
        /// True when `_dmarc.<domain>` was absent before create.
        dmarc: bool,
    },
    /// An earlier run recorded the pending mark and created the domain before stopping.
    Finish {
        domain: String,
        zone: String,
        tag: String,
        apex: bool,
        records: Vec<Record>,
        dmarc: bool,
    },
    NoRight(String),
    NoZone(String),
    /// An unchanged sender was left as it is, with one line for the plan.
    LeftAlone(String),
}

pub(in crate::deploy) struct Removal {
    pub(in crate::deploy) domain: String,
    pub(in crate::deploy) zone: String,
    /// `None` if the sending subdomain is already gone and only its auto-created `_dmarc` remains.
    pub(in crate::deploy) id: Option<String>,
    pub(in crate::deploy) apex: bool,
    pub(in crate::deploy) dmarc: bool,
}

#[derive(Default)]
pub(in crate::deploy) struct MailPlan {
    pub(in crate::deploy) make: Make,
    pub(in crate::deploy) remove: Vec<Removal>,
    pub(in crate::deploy) kept: Vec<String>,
    /// Marks that stay on the Worker after the deploy completes.
    pub(in crate::deploy) keep_marks: Vec<Mark>,
    /// Marks that stay on the Worker until removals finish, then go.
    pub(in crate::deploy) old_marks: Vec<Mark>,
}

enum Listed {
    Ok(Vec<Subdomain>),
    Denied,
    Failed(String),
}

struct Cached {
    zones: BTreeMap<String, Listed>,
}

impl Cached {
    fn new() -> Self {
        Self {
            zones: BTreeMap::new(),
        }
    }

    fn fetch(&mut self, machine: &mut impl Machine, account: &Account, zone: &str) -> &Listed {
        if !self.zones.contains_key(zone) {
            let entry = match list_subdomains(machine, account, zone) {
                Ok(all) => Listed::Ok(all),
                Err(why) if why.denied() => Listed::Denied,
                Err(why) => Listed::Failed(String::from(why)),
            };
            self.zones.insert(zone.to_owned(), entry);
        }
        self.zones.get(zone).unwrap_or(&Listed::Denied)
    }

    fn list(
        &mut self,
        machine: &mut impl Machine,
        account: &Account,
        zone: &str,
    ) -> Result<Option<&[Subdomain]>, String> {
        match self.fetch(machine, account, zone) {
            Listed::Ok(all) => Ok(Some(all.as_slice())),
            Listed::Denied => Ok(None),
            Listed::Failed(why) => Err(format!(
                "The mail domains in Cloudflare Email Sending could not be read. Nothing was changed.\n\n{why}"
            )),
        }
    }
}

impl MailPlan {
    pub(in crate::deploy) fn look(
        machine: &mut impl Machine,
        account: &Account,
        before: Option<&Variables>,
        all: &Variables,
        defer: bool,
    ) -> Result<Self, String> {
        let before_marks = before.map(parse_marks).unwrap_or_default();
        let before_sender = before.and_then(sender_domain);
        let wanted = sender_domain(all);
        let unchanged = defer
            || (before_sender.is_some()
                && wanted == before_sender
                && !before_marks.iter().any(|mark| mark.id.is_none()));
        let mut plan = Self::default();
        let mut cache = Cached::new();

        if let Some(domain) = &wanted {
            let own = before_marks.iter().find(|mark| mark.domain == *domain);
            plan.inspect_wanted(machine, account, domain, own, unchanged, &mut cache)?;
        }

        // Only remove an old owned domain when the new sender is known to work (or mail is turned off).
        let new_ready = !matches!(
            plan.make,
            Make::NoRight(_) | Make::NoZone(_) | Make::LeftAlone(_) | Make::Disabled(_)
        );
        for mark in &before_marks {
            if wanted.as_deref() == Some(mark.domain.as_str()) {
                continue;
            }
            if !new_ready {
                plan.keep_marks.push(mark.clone());
                plan.kept.push(format!(
                    "The mail domain {} stays with its mark, since the new mail domain is not known to be set up yet. A later run with {RIGHT} and access to its zone removes it.",
                    mark.domain
                ));
                continue;
            }
            match cache.fetch(machine, account, &mark.zone) {
                Listed::Denied => {
                    plan.keep_marks.push(mark.clone());
                    plan.kept.push(format!(
                        "The mail domain {} stays: this token lacks {RIGHT}. Remove it in the dashboard under {DASHBOARD}, or run this again with that right.",
                        mark.domain
                    ));
                }
                Listed::Failed(why) if unchanged => {
                    plan.keep_marks.push(mark.clone());
                    plan.kept.push(format!(
                        "The mail domain {} stays with its mark: Cloudflare Email Sending could not be read ({why}).",
                        mark.domain
                    ));
                }
                Listed::Failed(why) => {
                    return Err(format!(
                        "The mail domains in Cloudflare Email Sending could not be read. Nothing was changed.\n\n{why}"
                    ));
                }
                Listed::Ok(list) => {
                    let found = list
                        .iter()
                        .find(|one| one.name.eq_ignore_ascii_case(&mark.domain));
                    if let Some(sub) = found {
                        match &mark.id {
                            Some(id) if id == &sub.tag && is_plain_id(&sub.tag) => {
                                let apex = is_apex_removal(machine, account, mark);
                                plan.remove.push(Removal {
                                    domain: mark.domain.clone(),
                                    zone: mark.zone.clone(),
                                    id: Some(sub.tag.clone()),
                                    apex,
                                    dmarc: mark.dmarc,
                                });
                                plan.old_marks.push(Mark {
                                    domain: mark.domain.clone(),
                                    zone: mark.zone.clone(),
                                    id: Some(sub.tag.clone()),
                                    dmarc: mark.dmarc,
                                });
                            }
                            None => {
                                plan.kept.push(format!(
                                    "The mail domain {} stays, since an earlier setup did not finish recording its id. Remove it in the dashboard under {DASHBOARD}, if nothing uses it.",
                                    mark.domain
                                ));
                            }
                            _ => {
                                plan.kept.push(format!(
                                    "The mail domain {} stays, since its id at Cloudflare is not the one this command made. Remove it in the dashboard under {DASHBOARD}, if nothing uses it.",
                                    mark.domain
                                ));
                            }
                        }
                    } else if mark.id.is_some() && mark.dmarc {
                        match inspect_auto_dmarc(machine, account, &mark.zone, &mark.domain) {
                            Ok(DmarcState::Auto(_)) => {
                                plan.remove.push(Removal {
                                    domain: mark.domain.clone(),
                                    zone: mark.zone.clone(),
                                    id: None,
                                    apex: false,
                                    dmarc: true,
                                });
                                plan.old_marks.push(mark.clone());
                            }
                            Ok(DmarcState::Absent | DmarcState::Changed) => {}
                            Ok(DmarcState::Denied) => {
                                plan.kept.push(format!(
                                    "Cloudflare may have left behind the auto-created TXT _dmarc.{} \"{AUTO_DMARC}\" record, and this token lacks {DNS_RIGHT}. Remove it in the dashboard under DNS, Records if nothing needs it.",
                                    mark.domain
                                ));
                            }
                            Err(why) if unchanged => {
                                plan.keep_marks.push(mark.clone());
                                plan.kept.push(format!(
                                    "The auto-created TXT _dmarc.{} record could not be checked ({}).",
                                    mark.domain,
                                    String::from(why)
                                ));
                            }
                            Err(why) => {
                                return Err(format!(
                                    "The auto-created TXT _dmarc.{} record could not be checked. Nothing was changed.\n\n{}",
                                    mark.domain,
                                    String::from(why)
                                ));
                            }
                        }
                    }
                }
            }
        }

        if let Some(old) = before_sender
            && wanted.as_deref() != Some(old.as_str())
            && !before_marks.iter().any(|mark| mark.domain == old)
        {
            plan.kept.push(format!(
                "The mail domain {old} was not made by this command, so it stays. Remove it in the dashboard under {DASHBOARD}, if nothing uses it."
            ));
        }

        if defer {
            plan.defer(before_marks);
        }

        Ok(plan)
    }

    fn defer(&mut self, before_marks: Vec<Mark>) {
        let mut pending = Vec::new();
        match &self.make {
            Make::Create { domain, .. } | Make::Finish { domain, .. } => {
                pending.push(format!(
                    "The mail domain {domain} is waiting to be set up. Rotating peppers leaves it as it is; run `ident cloudflare deploy` to do it."
                ));
                self.make = Make::None;
            }
            _ => {}
        }
        for one in self.remove.drain(..) {
            pending.push(format!(
                "The mail domain {} is waiting to be removed. Rotating peppers leaves it as it is; run `ident cloudflare deploy` to do it.",
                one.domain
            ));
        }
        self.old_marks.clear();
        self.keep_marks = before_marks;
        pending.append(&mut self.kept);
        self.kept = pending;
    }

    fn inspect_wanted(
        &mut self,
        machine: &mut impl Machine,
        account: &Account,
        domain: &str,
        own: Option<&Mark>,
        unchanged: bool,
        cache: &mut Cached,
    ) -> Result<(), String> {
        let zone = match zone_for(machine, account, domain) {
            Ok(Some(zone)) => zone,
            Ok(None) => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::NoZone(domain.to_owned());
                return Ok(());
            }
            Err(why) if why.denied() => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::NoRight(domain.to_owned());
                return Ok(());
            }
            Err(why) if unchanged => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::LeftAlone(format!(
                    "Whether the mail domain {domain} is set up could not be checked ({}); this update leaves it as it is.",
                    String::from(why)
                ));
                return Ok(());
            }
            Err(why) => {
                return Err(format!(
                    "The Cloudflare zone for the mail domain {domain} could not be read. Nothing was changed.\n\n{}",
                    String::from(why)
                ));
            }
        };
        let list = match cache.fetch(machine, account, &zone.id) {
            Listed::Ok(all) => all.clone(),
            Listed::Denied => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::NoRight(domain.to_owned());
                return Ok(());
            }
            Listed::Failed(why) if unchanged => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::LeftAlone(format!(
                    "Whether the mail domain {domain} is set up could not be checked ({why}); this update leaves it as it is."
                ));
                return Ok(());
            }
            Listed::Failed(why) => {
                return Err(format!(
                    "The mail domains in Cloudflare Email Sending could not be read. Nothing was changed.\n\n{why}"
                ));
            }
        };
        let found = list
            .iter()
            .find(|one| one.name.eq_ignore_ascii_case(domain));
        let mut finish_tag = None;
        if let Some(sub) = found {
            if !sub.enabled {
                self.make = Make::Disabled(domain.to_owned());
                return Ok(());
            }
            match own {
                Some(mark)
                    if mark.zone == zone.id && mark.id.as_deref() == Some(sub.tag.as_str()) =>
                {
                    self.keep_marks.push(mark.clone());
                    self.make = Make::None;
                    return Ok(());
                }
                Some(mark)
                    if mark.zone == zone.id && mark.id.is_none() && is_plain_id(&sub.tag) =>
                {
                    finish_tag = Some(sub.tag.clone());
                }
                _ => {
                    self.make = Make::AlreadyThere(domain.to_owned());
                    return Ok(());
                }
            }
        }

        let apex = domain.eq_ignore_ascii_case(&zone.name);
        if finish_tag.is_none() && unchanged && apex {
            if let Some(mark) = own {
                self.keep_marks.push(mark.clone());
            }
            self.make = Make::LeftAlone(format!(
                "The apex mail domain {domain} is not listed under Email Sending subdomains, so this update leaves it as it is. Give --mail-from with a new sender to set one up, or onboard {domain} in the dashboard under {DASHBOARD}."
            ));
            return Ok(());
        }

        let preview = match preview_subdomain(machine, account, &zone.id, domain) {
            Ok(preview) => preview,
            Err(why) if why.denied() => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::NoRight(domain.to_owned());
                return Ok(());
            }
            Err(why) if unchanged => {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::LeftAlone(format!(
                    "Whether the mail domain {domain} is set up could not be checked ({}); this update leaves it as it is.",
                    String::from(why)
                ));
                return Ok(());
            }
            Err(why) => {
                return Err(format!(
                    "The DNS records for the mail domain {domain} could not be previewed. Nothing was changed.\n\n{}",
                    String::from(why)
                ));
            }
        };
        let conflicts: Vec<_> = preview
            .errors
            .iter()
            .filter(|issue| !issue.is_missing())
            .flat_map(Issue::conflict_lines)
            .collect();
        if !conflicts.is_empty() {
            if unchanged {
                if let Some(mark) = own {
                    self.keep_marks.push(mark.clone());
                }
                self.make = Make::LeftAlone(format!(
                    "The mail domain {domain} has conflicting DNS records ({}); this update leaves it as it is.",
                    conflicts.join("; ")
                ));
                return Ok(());
            }
            return Err(format!(
                "The mail domain {domain} conflicts with DNS records that are there already:\n  {}\nThis command never replaces or merges existing mail records. Fix them yourself or choose another sender domain. Nothing was changed.",
                conflicts.join("\n  ")
            ));
        }
        let dmarc_missing = preview
            .errors
            .iter()
            .any(|issue| issue.code == "dmarc.missing");
        let missing: Vec<_> = preview
            .errors
            .into_iter()
            .filter_map(|issue| issue.missing)
            .collect();
        let records = if missing.is_empty() {
            preview.records
        } else {
            missing
        };
        if let Some(tag) = finish_tag {
            let dmarc = own.is_some_and(|mark| mark.dmarc);
            self.make = Make::Finish {
                domain: domain.to_owned(),
                zone: zone.id,
                tag,
                apex,
                records,
                dmarc,
            };
        } else {
            let dmarc = dmarc_missing;
            let pending = own.is_some_and(|mark| {
                mark.zone == zone.id && mark.id.is_none() && mark.dmarc == dmarc
            });
            self.make = Make::Create {
                domain: domain.to_owned(),
                zone: zone.id,
                apex,
                records,
                pending,
                dmarc,
            };
        }
        Ok(())
    }

    pub(in crate::deploy) fn lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        match &self.make {
            Make::None => {}
            Make::AlreadyThere(domain) => {
                out.push(format!(
                    "The mail domain {domain} is set up for Email Sending already, so this command leaves it as it is and will not remove it later."
                ));
            }
            Make::Disabled(domain) => {
                out.push(format!(
                    "The mail domain {domain} is in Cloudflare Email Sending already, but disabled, so this command leaves it as it is and will not remove it later. Mails will fail until you enable it in the dashboard under {DASHBOARD}."
                ));
            }
            Make::Finish {
                domain,
                apex,
                records,
                ..
            } => {
                if records.is_empty() {
                    out.push(format!(
                        "It finishes setting up the mail domain {domain} in Cloudflare Email Sending."
                    ));
                } else {
                    let list: Vec<_> = records
                        .iter()
                        .map(|rec| format!("  {}", rec.shown()))
                        .collect();
                    out.push(format!(
                        "It finishes setting up the mail domain {domain} in Cloudflare Email Sending with these DNS records:\n{}",
                        list.join("\n")
                    ));
                }
                out.push("This also switches Email Sending on for the zone if it is off; removing the mail domain later does not switch that zone setting off.".to_owned());
                if *apex {
                    out.push(format!(
                        "WARNING: {domain} is the apex of its zone. An SPF or DMARC record there concerns all mail of {domain}. Only go on if nothing else sends mail for {domain}, or these records fit it."
                    ));
                }
            }
            Make::Create {
                domain,
                apex,
                records,
                ..
            } => {
                if records.is_empty() {
                    out.push(format!(
                        "It enables the mail domain {domain} in Cloudflare Email Sending."
                    ));
                } else {
                    let list: Vec<_> = records
                        .iter()
                        .map(|rec| format!("  {}", rec.shown()))
                        .collect();
                    out.push(format!(
                        "It sets up the mail domain {domain} in Cloudflare Email Sending with these DNS records:\n{}",
                        list.join("\n")
                    ));
                }
                out.push("This also switches Email Sending on for the zone if it is off; removing the mail domain later does not switch that zone setting off.".to_owned());
                if *apex {
                    out.push(format!(
                        "WARNING: {domain} is the apex of its zone. An SPF or DMARC record there concerns all mail of {domain}. Only go on if nothing else sends mail for {domain}, or these records fit it."
                    ));
                }
            }
            Make::NoRight(domain) => {
                out.push(format!(
                    "This token cannot check or set up the mail domain {domain}: that needs {RIGHT}. If {domain} is not onboarded yet, onboard it in the dashboard under {DASHBOARD}."
                ));
            }
            Make::NoZone(domain) => {
                out.push(format!(
                    "This token sees no zone for the mail domain {domain}. Onboard it in the dashboard under {DASHBOARD}, or give the token access to its zone."
                ));
            }
            Make::LeftAlone(line) => {
                out.push(line.clone());
            }
        }
        for one in &self.remove {
            if one.id.is_some() {
                let dmarc_note = if one.dmarc {
                    format!(
                        " It also deletes the auto-created TXT _dmarc.{} record if it still holds Cloudflare's default \"{AUTO_DMARC}\" (needs {DNS_RIGHT}; otherwise remove it in the dashboard under DNS, Records).",
                        one.domain
                    )
                } else {
                    format!(
                        " Any pre-existing TXT _dmarc.{} record stays untouched.",
                        one.domain
                    )
                };
                out.push(format!(
                    "It deletes the mail domain {} and its Email Sending DNS records, after the Worker stops sending from it. Another program may send from it by now, which this command cannot see.{dmarc_note}",
                    one.domain
                ));
            } else if one.dmarc {
                out.push(format!(
                    "It deletes the leftover auto-created TXT _dmarc.{} record if it still holds Cloudflare's default \"{AUTO_DMARC}\".",
                    one.domain
                ));
            }
        }
        out.extend(self.kept.iter().cloned());
        out
    }

    /// At the apex of a zone, `--yes` alone is not enough.
    pub(in crate::deploy) fn confirm_apex(&self, machine: &mut impl Machine) -> Result<(), String> {
        let apex_make = match &self.make {
            Make::Create {
                domain, apex: true, ..
            }
            | Make::Finish {
                domain, apex: true, ..
            } => Some(domain.as_str()),
            _ => None,
        };
        if let Some(domain) = apex_make {
            if !machine.attended() {
                return Err(format!(
                    "Setting up the apex mail domain {domain} changes DNS that concerns all mail of {domain}, so it needs confirmation at a terminal. (--yes alone does not confirm it.) Nothing was changed."
                ));
            }
            let question = format!(
                "\n{domain} is the apex of its zone, and an SPF or DMARC record there concerns all mail of {domain}. Type {domain} to go on (Enter alone stops):"
            );
            let answer = machine.ask(&question).unwrap_or_default();
            if !answer.trim().eq_ignore_ascii_case(domain) {
                return Err(format!(
                    "Stopped: setting up the apex mail domain {domain} requires typing {domain}. (--yes alone does not confirm it.) Nothing was changed."
                ));
            }
        }
        for one in self.remove.iter().filter(|one| one.apex) {
            let domain = &one.domain;
            if !machine.attended() {
                return Err(format!(
                    "Removing the apex mail domain {domain} deletes its Email Sending DNS records, which concern all mail of {domain}, so it needs confirmation at a terminal. (--yes alone does not confirm it.) Nothing was changed."
                ));
            }
            let question = format!(
                "\n{domain} is the apex of its zone, and removing it deletes its Email Sending DNS records, which concern all mail of {domain}. Type {domain} to go on (Enter alone stops):"
            );
            let answer = machine.ask(&question).unwrap_or_default();
            if !answer.trim().eq_ignore_ascii_case(domain) {
                return Err(format!(
                    "Stopped: removing the apex mail domain {domain} requires typing {domain}. (--yes alone does not confirm it.) Nothing was changed."
                ));
            }
        }
        Ok(())
    }

    pub(in crate::deploy) fn remove_all(
        &self,
        machine: &mut impl Machine,
        account: &Account,
    ) -> Result<(), String> {
        for one in &self.remove {
            if let Some(id) = &one.id {
                let what = format!("Deleting the mail domain {}", one.domain);
                step(machine, &what, |machine| {
                    delete_subdomain(machine, account, &one.zone, id)
                })?;
            }
            if one.dmarc {
                cleanup_auto_dmarc(machine, account, &one.zone, &one.domain)?;
            }
        }
        Ok(())
    }
}

/// What `take-away` finds of the deployment's mail domain.
#[derive(Default)]
pub(in crate::deploy) struct LeavingMail {
    pub(in crate::deploy) remove: Vec<Removal>,
    pub(in crate::deploy) kept: Vec<String>,
}

impl LeavingMail {
    pub(in crate::deploy) fn look(
        machine: &mut impl Machine,
        account: &Account,
        main: Option<&Variables>,
    ) -> Result<Self, String> {
        let Some(main) = main else {
            return Ok(Self::default());
        };
        let marks = parse_marks(main);
        let sender = sender_domain(main);
        let mut out = Self::default();
        let mut cache = Cached::new();

        for mark in &marks {
            match cache.list(machine, account, &mark.zone)? {
                None => {
                    out.kept.push(format!(
                        "The mail domain {} stays: this token lacks {RIGHT}. Remove it in the dashboard under {DASHBOARD}.",
                        mark.domain
                    ));
                }
                Some(list) => {
                    let found = list
                        .iter()
                        .find(|one| one.name.eq_ignore_ascii_case(&mark.domain));
                    if let Some(sub) = found {
                        match &mark.id {
                            Some(id) if id == &sub.tag && is_plain_id(&sub.tag) => {
                                let apex = is_apex_removal(machine, account, mark);
                                out.remove.push(Removal {
                                    domain: mark.domain.clone(),
                                    zone: mark.zone.clone(),
                                    id: Some(sub.tag.clone()),
                                    apex,
                                    dmarc: mark.dmarc,
                                });
                            }
                            None => {
                                out.kept.push(format!(
                                    "The mail domain {} stays, since an earlier setup did not finish recording its id. Remove it in the dashboard under {DASHBOARD}, if nothing uses it.",
                                    mark.domain
                                ));
                            }
                            _ => {
                                out.kept.push(format!(
                                    "The mail domain {} stays, since its id at Cloudflare is not the one this command made. Remove it in the dashboard under {DASHBOARD}, if nothing uses it.",
                                    mark.domain
                                ));
                            }
                        }
                    } else if mark.id.is_some() && mark.dmarc {
                        match inspect_auto_dmarc(machine, account, &mark.zone, &mark.domain) {
                            Ok(DmarcState::Auto(_)) => {
                                out.remove.push(Removal {
                                    domain: mark.domain.clone(),
                                    zone: mark.zone.clone(),
                                    id: None,
                                    apex: false,
                                    dmarc: true,
                                });
                            }
                            Ok(DmarcState::Absent | DmarcState::Changed) => {}
                            Ok(DmarcState::Denied) => {
                                out.kept.push(format!(
                                    "Cloudflare may have left behind the auto-created TXT _dmarc.{} \"{AUTO_DMARC}\" record, and this token lacks {DNS_RIGHT}. Remove it in the dashboard under DNS, Records if nothing needs it.",
                                    mark.domain
                                ));
                            }
                            Err(why) => {
                                return Err(format!(
                                    "The auto-created TXT _dmarc.{} record could not be checked. Nothing was changed.\n\n{}",
                                    mark.domain,
                                    String::from(why)
                                ));
                            }
                        }
                    }
                }
            }
        }

        if let Some(sender) = sender
            && !marks.iter().any(|mark| mark.domain == sender)
        {
            out.kept.push(format!(
                "The mail domain {sender} was not made by this command, so it stays. Remove it in the dashboard under {DASHBOARD}, if nothing uses it."
            ));
        }

        Ok(out)
    }

    pub(in crate::deploy) fn names(&self) -> Vec<String> {
        self.remove
            .iter()
            .filter_map(|one| {
                if one.id.is_some() {
                    let dmarc_note = if one.dmarc {
                        format!(
                            "; also deletes the auto-created TXT _dmarc.{} record if it still holds Cloudflare's default \"{AUTO_DMARC}\" (needs {DNS_RIGHT})",
                            one.domain
                        )
                    } else {
                        format!("; any pre-existing TXT _dmarc.{} record stays untouched", one.domain)
                    };
                    Some(format!(
                        "the mail domain {} and its Email Sending DNS records (another program may send from it by now, which this command cannot see{dmarc_note})",
                        one.domain
                    ))
                } else if one.dmarc {
                    Some(format!(
                        "the leftover auto-created TXT _dmarc.{} record if it still holds Cloudflare's default \"{AUTO_DMARC}\"",
                        one.domain
                    ))
                } else {
                    None
                }
            })
            .collect()
    }

    pub(in crate::deploy) fn delete(
        &self,
        machine: &mut impl Machine,
        account: &Account,
    ) -> Result<(), String> {
        for one in &self.remove {
            if let Some(id) = &one.id {
                let what = format!("Deleting the mail domain {}", one.domain);
                step(machine, &what, |machine| {
                    delete_subdomain(machine, account, &one.zone, id)
                })?;
            }
            if one.dmarc {
                cleanup_auto_dmarc(machine, account, &one.zone, &one.domain)?;
            }
        }
        Ok(())
    }
}

/// Format a refusal from `create_subdomain` when the token lacked write permission.
pub(in crate::deploy) fn create_failed(domain: &str, why: Failed) -> String {
    if why.denied() {
        format!(
            "Setting up the mail domain {domain} was refused: this token needs {RIGHT}. Give it that right and run this again, or onboard {domain} in the dashboard under {DASHBOARD}.\n\n{}",
            String::from(why)
        )
    } else {
        format!(
            "Setting up the mail domain {domain}: this did not work.\n\n{}\n\n{AGAIN}",
            String::from(why)
        )
    }
}

/// For `restore`: a note when the sender's mail domain is missing in Cloudflare Email Sending.
pub(in crate::deploy) fn restored_note(
    machine: &mut impl Machine,
    account: &Account,
    all: &Variables,
) -> Option<String> {
    let domain = sender_domain(all)?;
    let zone = zone_for(machine, account, &domain).ok()??;
    let list = list_subdomains(machine, account, &zone.id).ok()?;
    match list
        .iter()
        .find(|one| one.name.eq_ignore_ascii_case(&domain))
    {
        Some(one) if one.enabled => None,
        Some(_) => Some(format!(
            "\nThe mail domain {domain} is disabled in Cloudflare Email Sending, so mails will fail until you enable it in the dashboard under {DASHBOARD}."
        )),
        None => Some(format!(
            "\nThe mail domain {domain} is not set up in Cloudflare Email Sending, so mails will fail until it is. Run `ident cloudflare deploy` to set it up, or onboard it in the dashboard under {DASHBOARD}."
        )),
    }
}

const READ_ONLY: &str = "This only read. Nothing was changed.";

pub(in crate::deploy) fn parse_domain_flag(given: &str) -> Result<String, String> {
    let cleaned = given.trim().to_ascii_lowercase();
    if cleaned.is_empty()
        || !cleaned.contains('.')
        || cleaned.contains(['@', '/', ':'])
        || RpId::parse(&cleaned).ok().is_none()
    {
        return Err(format!(
            "--domain needs a domain alone, such as id.example.org. {READ_ONLY}"
        ));
    }
    Ok(cleaned)
}

fn sender_of_text(from: &str) -> Option<(String, String)> {
    let (_, domain) = from.split_once('@')?;
    let domain = domain.to_ascii_lowercase();
    RpId::parse(&domain).ok().map(|_| (from.to_owned(), domain))
}

fn issue_matches_record(issue: &Issue, rec: &Record) -> bool {
    if issue.is_missing() {
        if let Some(missing) = &issue.missing {
            return missing.same_as(rec);
        }
        return rec
            .role()
            .is_some_and(|role| issue.code == format!("{role}.missing"));
    }
    if issue.missing.is_some() || issue.existing.is_some() || !issue.multiple.is_empty() {
        return issue.missing.as_ref().is_some_and(|m| m.same_as(rec))
            || issue.existing.as_ref().is_some_and(|e| e.same_slot(rec))
            || issue.multiple.iter().any(|e| e.same_slot(rec));
    }
    rec.role()
        .is_some_and(|role| issue.code.starts_with(&format!("{role}.")))
}

struct CheckedRecords {
    lines: Vec<String>,
    missing: usize,
    mismatched: usize,
}

fn classify_records(preview: &Preview) -> CheckedRecords {
    let mut used = vec![false; preview.errors.len()];
    let mut lines = Vec::new();
    let mut missing = 0usize;
    let mut mismatched = 0usize;

    for rec in &preview.records {
        let mut matched_missing = false;
        let mut conflicts = Vec::new();
        for (idx, issue) in preview.errors.iter().enumerate() {
            if issue_matches_record(issue, rec) {
                if let Some(slot) = used.get_mut(idx) {
                    *slot = true;
                }
                if issue.is_missing() {
                    matched_missing = true;
                } else {
                    conflicts.extend(issue.conflict_lines());
                }
            }
        }
        if !conflicts.is_empty() {
            mismatched += 1;
            lines.push(format!("  MISMATCHED  {}", rec.shown()));
            for found in conflicts {
                lines.push(format!("              found: {found}"));
            }
        } else if matched_missing {
            missing += 1;
            lines.push(format!("  MISSING     {}", rec.shown()));
        } else {
            lines.push(format!("  OK          {}", rec.shown()));
        }
    }

    for (idx, issue) in preview.errors.iter().enumerate() {
        if used.get(idx).copied().unwrap_or(false) {
            continue;
        }
        if issue.is_missing() {
            missing += 1;
            let shown = issue
                .missing
                .as_ref()
                .map_or_else(|| issue.code.clone(), Record::shown);
            lines.push(format!("  MISSING     {shown}"));
        } else {
            mismatched += 1;
            for found in issue.conflict_lines() {
                lines.push(format!("  MISMATCHED  {found}"));
            }
        }
    }

    CheckedRecords {
        lines,
        missing,
        mismatched,
    }
}

/// Read-only check of the mail domain's Email Sending onboarding status and DNS records.
pub(in crate::deploy) fn dns_check(
    machine: &mut impl Machine,
    account: &Account,
    asked_domain: Option<&str>,
    file_mail_from: Option<&str>,
) -> Result<(), String> {
    let (domain, mail_from, marks) = if let Some(given) = asked_domain {
        (parse_domain_flag(given)?, None, Vec::new())
    } else {
        let main = account.secrets(machine, MAIN, READ_ONLY)?;
        if main.is_some() {
            let all = account.deployed(machine)?;
            let marks = parse_marks(&all);
            if let Some(domain) = sender_domain(&all) {
                let from = all.get(Variable::MailFrom.name()).cloned();
                (domain, from, marks)
            } else if let Some((from, domain)) = file_mail_from.and_then(sender_of_text) {
                (domain, Some(from), marks)
            } else {
                machine.say(&format!(
                    "Account        {account}\nMail from      none: this deployment sends no mail.\nGive --domain DOMAIN to check a mail domain.\n{READ_ONLY}"
                ));
                return Ok(());
            }
        } else if let Some((from, domain)) = file_mail_from.and_then(sender_of_text) {
            (domain, Some(from), Vec::new())
        } else {
            machine.say(&format!(
                "The account {account} has no Worker {MAIN}, so no mail domain is set. Give --domain DOMAIN to check one.\n{READ_ONLY}"
            ));
            return Ok(());
        }
    };

    let zone = match zone_for(machine, account, &domain) {
        Ok(Some(zone)) => zone,
        Ok(None) => {
            return Err(format!(
                "This token sees no zone for the mail domain {domain}. Give the token access to its zone, or check it in the dashboard under {DASHBOARD}. {READ_ONLY}"
            ));
        }
        Err(why) => {
            return Err(format!(
                "The Cloudflare zone for the mail domain {domain} could not be read. {READ_ONLY}\n\n{}",
                String::from(why)
            ));
        }
    };

    let subdomains = match list_subdomains(machine, account, &zone.id) {
        Ok(all) => all,
        Err(why) if why.denied() => {
            return Err(format!(
                "This token cannot check the mail domain {domain}: that needs {RIGHT} (or Account, Email Sending: Read). {READ_ONLY}\n\n{}",
                String::from(why)
            ));
        }
        Err(why) => {
            return Err(format!(
                "The mail domains in Cloudflare Email Sending could not be read. {READ_ONLY}\n\n{}",
                String::from(why)
            ));
        }
    };

    let preview = match preview_subdomain(machine, account, &zone.id, &domain) {
        Ok(preview) => preview,
        Err(why) if why.denied() => {
            return Err(format!(
                "This token cannot preview DNS records for the mail domain {domain}: that needs {RIGHT} (or Account, Email Sending: Read). {READ_ONLY}\n\n{}",
                String::from(why)
            ));
        }
        Err(why) => {
            return Err(format!(
                "The DNS records for the mail domain {domain} could not be checked. {READ_ONLY}\n\n{}",
                String::from(why)
            ));
        }
    };

    let found = subdomains
        .iter()
        .find(|one| one.name.eq_ignore_ascii_case(&domain));
    let (sending_state, sending_ready) = match found {
        Some(sub) if sub.enabled => {
            let owned = marks.iter().any(|m| {
                m.domain == domain && m.zone == zone.id && m.id.as_deref() == Some(sub.tag.as_str())
            });
            let note = if owned {
                "enabled (made by this command)"
            } else {
                "enabled"
            };
            (note, true)
        }
        Some(_) => ("disabled", false),
        None => ("not set up", false),
    };

    let checked = classify_records(&preview);
    let mut lines = vec![format!("Account        {account}")];
    if let Some(from) = &mail_from {
        lines.push(format!("Mail from      {from}"));
    }
    lines.push(format!("Mail domain    {domain}"));
    lines.push(format!("Zone           {} ({})", zone.name, zone.id));
    lines.push(format!("Email Sending  {sending_state}"));
    lines.push(String::new());
    if checked.lines.is_empty() {
        lines.push("DNS records:   none reported by Cloudflare.".to_owned());
    } else {
        lines.push("DNS records:".to_owned());
        lines.extend(checked.lines);
    }

    let ok = sending_ready && checked.missing == 0 && checked.mismatched == 0;
    if !ok {
        lines.push(String::new());
        if checked.mismatched > 0 {
            lines.push(
                "Fix the mismatched DNS records in Cloudflare DNS, or choose another mail domain."
                    .to_owned(),
            );
        } else if found.is_none() {
            lines.push(format!(
                "Run `ident cloudflare deploy` to set up the mail domain, or onboard it in the dashboard under {DASHBOARD}."
            ));
        } else if !sending_ready {
            lines.push(format!(
                "Enable {domain} in the dashboard under {DASHBOARD}."
            ));
        } else {
            lines.push(format!(
                "Run `ident cloudflare deploy` or finish DNS setup in the dashboard under {DASHBOARD}."
            ));
        }
    }
    lines.push(String::new());
    lines.push(READ_ONLY.to_owned());
    machine.say(&lines.join("\n"));

    if ok {
        Ok(())
    } else {
        Err(format!(
            "The mail domain {domain} is not ready for sending. {READ_ONLY}"
        ))
    }
}
