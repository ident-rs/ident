use std::cell::{Cell, RefCell};

use hkdf::Hkdf;
use ident_accounts::MailTemplate;
use ident_base::{Digest, Secret};
use ident_host::{
    BACKUP_INFO, DEPLOY_KEY, Mailer, OPERATOR_INFO, Outbox, OutboxError, QUEUE_INFO, QueuedMail,
    SecretKind, SecretSource, SecretsError,
};
use sha2::Sha256;

use super::Mem;

pub(crate) type Mailed = (MailTemplate, String, String, String, Option<String>);

#[derive(Default)]
pub(crate) struct Post {
    pub(crate) keks: RefCell<Vec<u32>>,
    /// The key that a deploy set.
    pub(crate) deploys: Cell<Option<[u8; 32]>>,
    pub(crate) takes: Cell<bool>,
    pub(crate) fails: Cell<Option<usize>>,
    pub(crate) sent: RefCell<Vec<(Vec<u8>, usize)>>,
    pub(crate) notices: RefCell<Vec<Vec<u8>>>,
    pub(crate) told: RefCell<Vec<(String, String, String)>>,
    pub(crate) hears: Cell<Option<u16>>,
    pub(crate) refuses: Cell<bool>,
    pub(crate) mails: Cell<bool>,
    pub(crate) mailed: RefCell<Vec<Mailed>>,
    pub(crate) queued: Cell<u64>,
    pub(crate) end: Cell<Option<u64>>,
}

impl Post {
    pub(crate) fn open(&self, keks: &[u32]) {
        self.hold(keks);
        self.takes.set(true);
        self.mails.set(true);
    }

    pub(crate) fn hold(&self, keks: &[u32]) {
        self.keks.replace(keks.to_vec());
    }

    fn derived(&self, version: u32, info: &[u8]) -> Result<Option<Secret<32>>, SecretsError> {
        if !self.keks.borrow().contains(&version) {
            return Ok(None);
        }
        let byte = u8::try_from(version.saturating_mul(0x11)).map_err(|_| SecretsError::Runtime)?;
        let mut key = [0; 32];
        Hkdf::<Sha256>::new(None, &[byte; 32])
            .expand(info, &mut key)
            .map_err(|_| SecretsError::Runtime)?;
        Ok(Some(Secret::new(key)))
    }

    pub(crate) fn sealed(&self) -> Vec<Vec<u8>> {
        let sent = self.sent.borrow();
        sent.iter().map(|(sealed, _)| sealed.clone()).collect()
    }
}

impl Outbox for Mem {
    async fn send(&self, sealed: Vec<u8>) -> Result<(), OutboxError> {
        let mut sent = self.post.sent.borrow_mut();
        let nth = sent.len();
        sent.push((sealed, self.calls.borrow().len()));
        if self.post.takes.get() && self.post.fails.get() != Some(nth) {
            Ok(())
        } else {
            Err(OutboxError::Unavailable)
        }
    }

    async fn tell(&self, notices: Vec<Vec<u8>>) -> Result<(), OutboxError> {
        if !self.post.takes.get() {
            return Err(OutboxError::Unavailable);
        }
        self.post.notices.borrow_mut().extend(notices);
        Ok(())
    }
}

impl Mailer for Mem {
    async fn send(&self, mail: &QueuedMail) -> Result<(), OutboxError> {
        if self.post.refuses.get() {
            return Err(OutboxError::Refused);
        }
        if !self.post.mails.get() {
            return Err(OutboxError::Unavailable);
        }
        self.post.queued.set(mail.queued().secs());
        self.post
            .end
            .set(mail.end().map(ident_base::UnixTime::secs));
        self.post.mailed.borrow_mut().push((
            mail.template(),
            mail.to().as_str().to_owned(),
            mail.account().to_string(),
            mail.username().as_str().to_owned(),
            mail.link().map(str::to_owned),
        ));
        Ok(())
    }
}

impl SecretSource for Mem {
    fn versions(&self, _: SecretKind) -> Result<Vec<u32>, SecretsError> {
        let held = self.post.keks.borrow().clone();
        if held.is_empty() {
            Err(SecretsError::Missing)
        } else {
            Ok(held)
        }
    }

    async fn seal(&self, _: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Err(SecretsError::Missing)
    }

    async fn queue(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.post.derived(version, QUEUE_INFO)
    }

    async fn backup(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.post.derived(version, BACKUP_INFO)
    }

    async fn operator(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        if version == DEPLOY_KEY {
            return Ok(self.post.deploys.get().map(Secret::new));
        }
        self.post.derived(version, OPERATOR_INFO)
    }

    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError> {
        Err(SecretsError::Missing)
    }
}
