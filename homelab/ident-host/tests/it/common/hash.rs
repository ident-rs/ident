use std::cell::{Cell, RefCell};

use ident_accounts::{HashReply, HashRequest};
use ident_base::SecretBytes;
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};
use ident_host::Hasher;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Mode {
    #[default]
    Silent,
    Computes,
    NoPepper,
    Unavailable,
    Garbled,
}

pub(crate) type Asked = (u32, [u32; 3]);

#[derive(Default)]
pub(crate) struct Hashing {
    pub(crate) mode: Cell<Mode>,
    pub(crate) asked: RefCell<Vec<Asked>>,
}

fn computed(request: &HashRequest) -> Option<HashReply> {
    let id = PepperId::new(u8::try_from(request.pepper().get()).ok()?);
    let pepper = Pepper::new(id, vec![0x60; 32]).ok()?;
    let cost = Cost::new(
        Memory::kib(request.memory_kib()),
        Passes::new(request.passes()),
        Lanes::new(request.lanes()),
    );
    let tag = password_tag(request.password(), request.salt(), cost.ok()?, &pepper);
    tag.ok().map(HashReply::Tag)
}

impl Hasher for Hashing {
    async fn hash(&self, frame: SecretBytes) -> Option<SecretBytes> {
        let request = HashRequest::decode(frame).ok()?;
        let cost = [request.memory_kib(), request.passes(), request.lanes()];
        self.asked.borrow_mut().push((request.pepper().get(), cost));
        match self.mode.get() {
            Mode::Silent => None,
            Mode::Computes => computed(&request).map(|reply| reply.encode()),
            Mode::NoPepper => Some(HashReply::PepperMissing.encode()),
            Mode::Unavailable => Some(HashReply::Unavailable.encode()),
            Mode::Garbled => Some(SecretBytes::new(vec![1, 1, 0])),
        }
    }
}
