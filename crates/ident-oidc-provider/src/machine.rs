use crate::assertion::ClientKeys;
use crate::error::Error;
use crate::names::ClientId;
use crate::resource::{self, ResourceGrant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MachineRegistration {
    pub(crate) id: ClientId,
    pub(crate) keys: ClientKeys,
    pub(crate) grants: Vec<ResourceGrant>,
}

impl MachineRegistration {
    pub fn new(id: ClientId, keys: ClientKeys, grants: Vec<ResourceGrant>) -> Result<Self, Error> {
        let grants = resource::checked(grants)?;
        Ok(Self { id, keys, grants })
    }
}
