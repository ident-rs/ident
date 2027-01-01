use std::fmt;
use std::net::IpAddr;

use ident_accounts::{Email, ServiceName, SessionBounds};
use ident_host::{
    Address, Asked, Bundle, ClientsError, Deployment, Disagreement, EntryError, EntryRefusal,
    KEK_PREFIX, MAX_LIST_BYTES, MAX_LISTED, OwnOrigin, PEPPERS, RESTORE_KEY, RESTORE_NOTE_KEY,
    RestoreId, SETUP_DIGEST, SecretKind, default_lifetimes,
};
use ident_oidc_provider::{IssuerUrl, Lifetimes};
use ident_webauthn_rp::RpId;

use crate::outbound::RangeUrl;

pub(crate) const PREFIX: &str = "IDENT_";

pub(crate) const PIECE: &str = "IDENT_CLIENTS_";

pub(crate) const MAX_PIECES: u8 = 14;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Variable {
    Issuer,
    RpId,
    ServiceName,
    Peppers,
    Clients,
    ClientsPiece(u8),
    CodeSecs,
    AccessTokenSecs,
    IdTokenSecs,
    TicketSecs,
    RefreshSecs,
    PasskeyAbsoluteSecs,
    PasskeyIdleSecs,
    PairAbsoluteSecs,
    PairIdleSecs,
    MailFrom,
    BreachRangeUrl,
    ExportTo,
    Near,
    Commit,
    Restore,
}

impl Variable {
    pub(crate) const ALL: [Self; 20] = [
        Self::Issuer,
        Self::RpId,
        Self::ServiceName,
        Self::Peppers,
        Self::Clients,
        Self::CodeSecs,
        Self::AccessTokenSecs,
        Self::IdTokenSecs,
        Self::TicketSecs,
        Self::RefreshSecs,
        Self::PasskeyAbsoluteSecs,
        Self::PasskeyIdleSecs,
        Self::PairAbsoluteSecs,
        Self::PairIdleSecs,
        Self::MailFrom,
        Self::BreachRangeUrl,
        Self::ExportTo,
        Self::Near,
        Self::Commit,
        Self::Restore,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Issuer => "IDENT_ISSUER",
            Self::RpId => "IDENT_RP_ID",
            Self::ServiceName => "IDENT_SERVICE_NAME",
            Self::Peppers => PEPPERS,
            Self::Clients | Self::ClientsPiece(_) => "IDENT_CLIENTS",
            Self::CodeSecs => "IDENT_CODE_SECS",
            Self::AccessTokenSecs => "IDENT_ACCESS_TOKEN_SECS",
            Self::IdTokenSecs => "IDENT_ID_TOKEN_SECS",
            Self::TicketSecs => "IDENT_TICKET_SECS",
            Self::RefreshSecs => "IDENT_REFRESH_SECS",
            Self::PasskeyAbsoluteSecs => "IDENT_PASSKEY_ABSOLUTE_SECS",
            Self::PasskeyIdleSecs => "IDENT_PASSKEY_IDLE_SECS",
            Self::PairAbsoluteSecs => "IDENT_PAIR_ABSOLUTE_SECS",
            Self::PairIdleSecs => "IDENT_PAIR_IDLE_SECS",
            Self::MailFrom => "IDENT_MAIL_FROM",
            Self::BreachRangeUrl => "IDENT_BREACH_RANGE_URL",
            Self::ExportTo => "IDENT_EXPORT_TO",
            Self::Near => "IDENT_NEAR",
            Self::Commit => "IDENT_COMMIT",
            Self::Restore => "IDENT_RESTORE",
        }
    }
}

pub(crate) const REGIONS: [(&str, &str); 11] = [
    ("wnam", "Western North America"),
    ("enam", "Eastern North America"),
    ("sam", "South America"),
    ("weur", "Western Europe"),
    ("eeur", "Eastern Europe"),
    ("apac", "Asia-Pacific"),
    ("apac-ne", "Northeast Asia-Pacific"),
    ("apac-se", "Southeast Asia-Pacific"),
    ("oc", "Oceania"),
    ("afr", "Africa"),
    ("me", "Middle East"),
];

pub(crate) fn region(name: &str) -> Option<&'static str> {
    let mut regions = REGIONS.into_iter();
    regions.find_map(|(one, called)| (one == name).then_some(called))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    Unknown(String),
    Missing(Variable),
    Malformed(Variable),
    Lifetimes,
    Sessions,
    Clients(ClientsError),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unknown(name) => write!(f, "{name} is no variable of this Worker"),
            Self::Missing(variable) => write!(f, "{} is missing", variable.name()),
            Self::Malformed(variable) => write!(f, "{} is malformed", variable.name()),
            Self::Lifetimes => f.write_str("a lifetime of a code or a token is out of range"),
            Self::Sessions => f.write_str("a bound of a session is out of range"),
            Self::Clients(ClientsError::TooLarge) => write!(
                f,
                "IDENT_CLIENTS is refused: it holds at most {MAX_LISTED} clients, programs and resource servers together, in {MAX_LIST_BYTES} bytes"
            ),
            Self::Clients(ClientsError::Client(at, EntryRefusal { member, why })) => write!(
                f,
                "IDENT_CLIENTS is refused: {member} of client {} {}",
                at.saturating_add(1),
                reason(*why)
            ),
            Self::Clients(ClientsError::Machine(at, EntryRefusal { member, why })) => write!(
                f,
                "IDENT_CLIENTS is refused: {member} of program {} {}",
                at.saturating_add(1),
                reason(*why)
            ),
            Self::Clients(ClientsError::Resource(at, EntryRefusal { member, why })) => write!(
                f,
                "IDENT_CLIENTS is refused: {member} of resource server {} {}",
                at.saturating_add(1),
                reason(*why)
            ),
            Self::Clients(_) => {
                f.write_str("IDENT_CLIENTS is refused: it is no whole list of clients")
            }
        }
    }
}

const fn reason(why: EntryError) -> &'static str {
    match why {
        EntryError::Account => "has the form of an account's id",
        EntryError::Duplicate => "is another entry's too, or this deployment's address",
        EntryError::Secret => {
            "is missing, is no digest or that of an empty secret, or is given for a client without a secret"
        }
        EntryError::Everybody => {
            "is \"everybody\", and no application is open to everybody any more. Write the names of groups, as in [\"family\"], and put into those groups whom you let in"
        }
        EntryError::Public => "is not for a client without a secret",
        EntryError::Grant => "names a resource server or a scope that is not in the list",
        _ => "is not one that can be taken",
    }
}

pub(crate) fn variable(name: &str) -> Result<Option<Variable>, Refused> {
    let secret = name.starts_with(KEK_PREFIX)
        || [SETUP_DIGEST, RESTORE_KEY, RESTORE_NOTE_KEY].contains(&name);
    if secret || !name.starts_with(PREFIX) {
        return Ok(None);
    }
    if let Some(number) = name.strip_prefix(PIECE) {
        let numbers = 2..=MAX_PIECES;
        return numbers
            .into_iter()
            .find(|one| one.to_string() == number)
            .map(|one| Some(Variable::ClientsPiece(one)))
            .ok_or_else(|| Refused::Unknown(name.to_owned()));
    }
    Variable::ALL
        .into_iter()
        .find(|variable| variable.name() == name)
        .map(Some)
        .ok_or_else(|| Refused::Unknown(name.to_owned()))
}

#[derive(Debug)]
pub(crate) struct Settings {
    pub(crate) address: Address,
    lifetimes: Lifetimes,
    clients: Option<String>,
    pub(crate) at: String,
    pub(crate) service: ServiceName,
    pub(crate) sessions: SessionBounds,
    pub(crate) from: Option<Email>,
    pub(crate) ranges: Option<RangeUrl>,
}

impl Settings {
    pub(crate) const fn sender(&self, mails: bool) -> Result<(), Refused> {
        if mails && self.from.is_none() {
            return Err(Refused::Missing(Variable::MailFrom));
        }
        Ok(())
    }

    pub(crate) fn asked(&self) -> Result<Asked, Refused> {
        Asked::read(self.clients.as_deref(), &self.address).map_err(Refused::Clients)
    }

    pub(crate) fn declared(&self) -> (Option<&str>, &Address) {
        (self.clients.as_deref(), &self.address)
    }

    pub(crate) fn deployment(&self, pages: Bundle, mails: bool) -> Result<Deployment, Refused> {
        let pages = pages.named(&self.service, self.ranges.is_some(), mails);
        let made = Deployment::new(self.address.clone(), self.lifetimes, pages);
        let made = if mails { made } else { made.without_mail() };
        let made = match self.ranges {
            Some(_) => made.with_passwords(),
            None => made,
        };
        match &self.clients {
            None => Ok(made),
            Some(list) => made.with_clients(list).map_err(Refused::Clients),
        }
    }
}

fn secs(text: &str) -> Option<u64> {
    let secs: u64 = text.parse().ok()?;
    (secs.to_string() == text).then_some(secs)
}

pub(crate) fn peppers(text: &str) -> Option<Vec<u32>> {
    let version = |part: &str| {
        let version: u32 = part.parse().ok()?;
        (version.to_string() == part).then_some(version)
    };
    text.split(',').map(version).collect()
}

fn clients(given: &[(Variable, Option<String>)]) -> Result<Option<String>, Refused> {
    let mut pieces = Vec::new();
    for (variable, text) in given {
        let number = match variable {
            Variable::Clients => 1,
            Variable::ClientsPiece(number) => *number,
            _ => continue,
        };
        let text = text.as_deref().ok_or(Refused::Malformed(*variable))?;
        pieces.push((number, text));
    }
    pieces.sort_unstable();
    let mut numbered = pieces.iter().zip(1..);
    if !numbered.all(|((number, text), at)| *number == at && !text.trim().is_empty()) {
        return Err(Refused::Clients(ClientsError::Malformed));
    }
    let list: String = pieces.iter().map(|(_, text)| *text).collect();
    Ok((!list.is_empty()).then_some(list))
}

pub(crate) fn address(given: &[(Variable, Option<String>)]) -> Result<Address, Refused> {
    let malformed = Refused::Malformed;
    let issuer = IssuerUrl::parse(needed(given, Variable::Issuer)?)
        .map_err(|_| malformed(Variable::Issuer))?;
    let own = OwnOrigin::of(&issuer).map_err(|_| malformed(Variable::Issuer))?;
    let rp = RpId::parse(needed(given, Variable::RpId)?).map_err(|_| malformed(Variable::RpId))?;
    Address::new(issuer, own, rp).map_err(|part| match part {
        Disagreement::RpId => malformed(Variable::RpId),
        _ => malformed(Variable::Issuer),
    })
}

pub(crate) fn restore(given: &[(Variable, Option<String>)]) -> Result<Option<RestoreId>, Refused> {
    let refused = Refused::Malformed(Variable::Restore);
    let id = text(given, Variable::Restore)?;
    id.map(|id| RestoreId::parse(id).ok_or(refused)).transpose()
}

fn text(given: &[(Variable, Option<String>)], variable: Variable) -> Result<Option<&str>, Refused> {
    match given.iter().find(|(name, _)| *name == variable) {
        None => Ok(None),
        Some((_, Some(text))) => Ok(Some(text.as_str())),
        Some((_, None)) => Err(Refused::Malformed(variable)),
    }
}

fn needed(given: &[(Variable, Option<String>)], variable: Variable) -> Result<&str, Refused> {
    text(given, variable)?.ok_or(Refused::Missing(variable))
}

pub(crate) fn settings(given: &[(Variable, Option<String>)]) -> Result<Settings, Refused> {
    let text = |variable| text(given, variable);
    let needed = |variable| needed(given, variable);
    let time = |variable| match text(variable)? {
        None => Ok(None),
        Some(text) => secs(text).map(Some).ok_or(Refused::Malformed(variable)),
    };

    let malformed = Refused::Malformed;
    let address = address(given)?;
    let service = ServiceName::parse(needed(Variable::ServiceName)?)
        .map_err(|_| malformed(Variable::ServiceName))?;
    peppers(needed(Variable::Peppers)?)
        .and_then(|versions| SecretKind::Pepper.current(&versions).ok())
        .ok_or(malformed(Variable::Peppers))?;

    let mut lifetimes = default_lifetimes();
    if let Some(secs) = time(Variable::CodeSecs)? {
        lifetimes = lifetimes.code(secs);
    }
    if let Some(secs) = time(Variable::AccessTokenSecs)? {
        lifetimes = lifetimes.access_token(secs);
    }
    if let Some(secs) = time(Variable::IdTokenSecs)? {
        lifetimes = lifetimes.id_token(secs);
    }
    if let Some(secs) = time(Variable::TicketSecs)? {
        lifetimes = lifetimes.ticket(secs);
    }
    if let Some(secs) = time(Variable::RefreshSecs)? {
        lifetimes = lifetimes.refresh(secs);
    }

    let mut sessions = SessionBounds::builder();
    if let Some(secs) = time(Variable::PasskeyAbsoluteSecs)? {
        sessions = sessions.passkey_absolute(secs);
    }
    if let Some(secs) = time(Variable::PasskeyIdleSecs)? {
        sessions = sessions.passkey_idle(secs);
    }
    if let Some(secs) = time(Variable::PairAbsoluteSecs)? {
        sessions = sessions.pair_absolute(secs);
    }
    if let Some(secs) = time(Variable::PairIdleSecs)? {
        sessions = sessions.pair_idle(secs);
    }

    let from = text(Variable::MailFrom)?
        .map(Email::parse)
        .transpose()
        .map_err(|_| malformed(Variable::MailFrom))?;
    let ranges = text(Variable::BreachRangeUrl)?
        .map(|url| RangeUrl::parse(url).ok_or(malformed(Variable::BreachRangeUrl)))
        .transpose()?;
    text(Variable::ExportTo)?;
    text(Variable::Commit)?;
    restore(given)?;
    if text(Variable::Near)?.is_some_and(|name| region(name).is_none()) {
        return Err(malformed(Variable::Near));
    }

    Ok(Settings {
        at: address.own().as_str().to_owned(),
        address,
        lifetimes: lifetimes.build().map_err(|_| Refused::Lifetimes)?,
        clients: clients(given)?,
        service,
        sessions: sessions.build().map_err(|_| Refused::Sessions)?,
        from,
        ranges,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Met {
    Served(IpAddr),
    Misdirected,
    Unaddressed,
}

pub(crate) fn meet(own: &str, at: &str, client: Option<&str>) -> Met {
    if at != own {
        return Met::Misdirected;
    }
    match client.and_then(|text| text.parse().ok()) {
        Some(address) => Met::Served(address),
        None => Met::Unaddressed,
    }
}

#[cfg(test)]
mod tests;
