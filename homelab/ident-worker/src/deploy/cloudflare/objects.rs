use serde::Deserialize;

use super::api::{Body, Failed, Method, To, fetch};
use super::{Account, BUCKET, NO_BUCKET, NO_R2};
use crate::machine::Machine;

/// For an object. The same number says of a Worker that it is missing.
const NO_OBJECT: [u64; 1] = [10_007];

#[derive(Deserialize)]
pub(in crate::deploy) struct Object {
    pub(in crate::deploy) key: String,
    pub(in crate::deploy) size: u64,
}

/// Why an object of the bucket cannot be read.
pub(in crate::deploy) enum Unread {
    Missing,
    NoBucket,
    NoR2,
    Failed(Failed),
}

impl From<Failed> for Unread {
    fn from(why: Failed) -> Self {
        if why.is(&NO_OBJECT) {
            Self::Missing
        } else if why.is(&NO_BUCKET) {
            Self::NoBucket
        } else if why.is(&NO_R2) {
            Self::NoR2
        } else {
            Self::Failed(why)
        }
    }
}

impl From<Unread> for String {
    fn from(why: Unread) -> Self {
        match why {
            Unread::Missing => format!("The bucket {BUCKET} does not have it."),
            Unread::NoBucket => format!(
                "This account has no bucket {BUCKET}, which the first `ident cloudflare deploy` makes. If you have several accounts, name the right one with --account."
            ),
            Unread::NoR2 => "This account has no R2, where the backups are. Switch it on in the dashboard under Storage & databases, R2, Overview.".to_owned(),
            Unread::Failed(why) => why
                .and(" Reading needs the right Workers R2 Storage: Read.")
                .into(),
        }
    }
}

fn path(name: &str) -> String {
    format!("r2/buckets/{BUCKET}/objects/{name}")
}

impl Account {
    /// The 1,000 that one page can have are more than the deployment keeps.
    pub(in crate::deploy) fn objects(
        &self,
        machine: &mut impl Machine,
        prefix: &str,
    ) -> Result<Vec<Object>, Unread> {
        let path = format!("r2/buckets/{BUCKET}/objects?per_page=1000&prefix={prefix}");
        Ok(self.get(machine, &path)?)
    }

    fn fetch(&self, machine: &mut impl Machine, name: &str, to: To<'_>) -> Result<Vec<u8>, Unread> {
        let path = format!("accounts/{}/{}", self.id, path(name));
        Ok(fetch(machine, &self.token, &path, to)?)
    }

    /// For a small one: it is held whole.
    pub(in crate::deploy) fn object(
        &self,
        machine: &mut impl Machine,
        name: &str,
    ) -> Result<Vec<u8>, Unread> {
        self.fetch(machine, name, To::Here)
    }

    /// Into a file that is there. After a failure the file holds anything.
    pub(in crate::deploy) fn copy_object(
        &self,
        machine: &mut impl Machine,
        name: &str,
        file: &str,
    ) -> Result<(), Unread> {
        self.fetch(machine, name, To::File(file)).map(drop)
    }

    pub(in crate::deploy) fn put_object(
        &self,
        machine: &mut impl Machine,
        name: &str,
        file: &str,
    ) -> Result<(), Failed> {
        self.send(machine, Method::Put, &path(name), &Body::File(file))
    }

    pub(in crate::deploy) fn delete_object(
        &self,
        machine: &mut impl Machine,
        name: &str,
    ) -> Result<(), Failed> {
        self.delete(machine, &path(name))
    }
}
