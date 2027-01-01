mod run;

use core::fmt;
use std::collections::BTreeMap;

use ident_base::{Entropy, Secret, UnixTime, b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use zeroize::{Zeroize as _, Zeroizing};

use crate::custody::derived;
use crate::{AgeIdentity, AgeRecipient, AgeSealer, LatestBackup, sealed};

pub(crate) use run::waiting;
pub use run::{CommandError, SETTLED_SECS, run_command};

pub const OPERATOR_INFO: &[u8] = b"operator/v1/seal";

pub const COMMAND_SECS: u64 = 600;

/// The version of the key that a deploy sets for its one question. No key-encryption key has it.
pub const DEPLOY_KEY: u32 = 0;

const COMMAND: &[u8] = b"operator/v1/command";
const ANSWER: &[u8] = b"operator/v1/answer";

/// The length of every reply under `DEPLOY_KEY`, so that it does not tell which one it is.
const EVEN: usize = 64;

pub const MAX_NAMED: usize = 20;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Order {
    Keys,
    Link {
        username: String,
    },
    Replace {
        kids: Vec<String>,
        leaked: bool,
    },
    Rewrap {
        page: u32,
    },
    Backup,
    /// Whether there is an active administrator. It is all that `DEPLOY_KEY` opens.
    Administrator,
    /// The sign-in names of the administrators who are active.
    Administrators,
}

#[derive(Debug)]
pub struct Command {
    id: [u8; 16],
    order: Order,
    identity: AgeIdentity,
}

#[derive(Serialize, Deserialize)]
struct Asked {
    id: String,
    to: String,
    order: Box<RawValue>,
}

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    /// The link: `/link#<token>`, to put after the deployment's origin.
    Link(LinkText),
    Keys(Vec<KeyInfo>),
    Rewrapped(Rewrapped),
    Backup(LatestBackup),
    NoBackup(String),
    Administrator(bool),
    Administrators(Vec<String>),
    Missing,
    Forbidden,
    /// Too old, or ahead of this time.
    Untimely(u64),
    Unknown,
    /// It may be done in part.
    Failed,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkText(String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyInfo {
    pub kid: String,
    pub alg: String,
    pub id_token: bool,
    pub signs_from: u64,
    pub leaves: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rewrapped {
    pub kek: u32,
    pub older_kek: Option<u32>,
    pub pepper: u32,
    /// The second from which nothing on its way needs the older key-encryption key.
    pub kek_clear_at: u64,
    /// The same for the older peppers.
    pub pepper_clear_at: u64,
    pub keys: Tally,
    pub accounts: Tally,
    pub peppers: BTreeMap<u32, u32>,
    pub people: Vec<(String, Left)>,
    pub next: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub moved: u32,
    pub shut: u32,
    pub lost: u32,
    pub unread: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Left {
    Shut,
    Unread,
    Password,
}

impl LinkText {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<String> for LinkText {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl fmt::Debug for LinkText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LinkText(redacted)")
    }
}

impl Drop for LinkText {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

pub fn operator_key(kek: &Secret<32>) -> Option<Secret<32>> {
    derived(kek, OPERATOR_INFO)
}

fn answer_label(id: &[u8; 16]) -> Vec<u8> {
    [ANSWER, id].concat()
}

impl Command {
    pub fn new(order: Order, e: &mut impl Entropy) -> Self {
        let mut id = [0; 16];
        e.fill(&mut id);
        let identity = AgeIdentity::generate(e);
        Self {
            id,
            order,
            identity,
        }
    }

    /// `key` is the `operator_key` of the version `kek`.
    pub fn seal(
        &self,
        kek: u32,
        key: &Secret<32>,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Option<Vec<u8>> {
        let asked = Asked {
            id: b64url_encode(&self.id),
            to: b64url_encode(&self.identity.recipient().as_bytes()),
            order: serde_json::value::to_raw_value(&self.order).ok()?,
        };
        let plain = serde_json::to_vec(&asked).ok()?;
        let mut nonce = [0; 12];
        e.fill(&mut nonce);
        sealed::seal(key, COMMAND, (kek, now.secs()), nonce, &plain)
    }

    /// Judged by bytes that anybody can write.
    pub fn is_answered_by(&self, message: &[u8]) -> bool {
        message.starts_with(&self.id)
    }

    pub fn answer(&self, message: &[u8], key: &Secret<32>) -> Option<Reply> {
        let (id, file) = message.split_first_chunk()?;
        let inner = self.identity.open(file).filter(|_| *id == self.id)?;
        let plain = sealed::open(key, &answer_label(id), &sealed::parts(&inner)?)?;
        serde_json::from_slice(&plain).ok()
    }
}

#[derive(Debug)]
pub struct Received {
    id: [u8; 16],
    to: AgeRecipient,
    order: Option<Order>,
    made: u64,
}

impl Received {
    pub fn open(message: &[u8], key: &Secret<32>) -> Option<Self> {
        let parts = sealed::parts(message)?;
        let plain = sealed::open(key, COMMAND, &parts)?;
        let asked: Asked = serde_json::from_slice(&plain).ok()?;
        Some(Self {
            id: b64url_decode(&asked.id).ok()?.try_into().ok()?,
            to: AgeRecipient::from_bytes(&b64url_decode(&asked.to).ok()?).ok()?,
            order: serde_json::from_str(asked.order.get()).ok(),
            made: parts.at(),
        })
    }

    /// Nothing for an order of a later version.
    pub const fn order(&self) -> Option<&Order> {
        self.order.as_ref()
    }

    pub fn answered(
        &self,
        reply: &Reply,
        kek: u32,
        key: &Secret<32>,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Option<Vec<u8>> {
        let mut plain = Zeroizing::new(serde_json::to_vec(reply).ok()?);
        if kek == DEPLOY_KEY {
            // JSON may end in spaces
            let length = EVEN.max(plain.len());
            plain.resize(length, b' ');
        }
        let mut nonce = [0; 12];
        e.fill(&mut nonce);
        let label = answer_label(&self.id);
        let inner = sealed::seal(key, &label, (kek, now.secs()), nonce, &plain)?;
        let mut out = self.id.to_vec();
        let mut sealer = AgeSealer::new(&self.to, e, &mut out).ok()?;
        sealer.write(&inner, &mut out).ok()?;
        sealer.finish(&mut out).ok()?;
        Some(out)
    }
}
