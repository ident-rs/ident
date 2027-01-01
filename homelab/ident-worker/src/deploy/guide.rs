use std::fmt;

/// A section of homelab/RECOVERY.md. A release has that file beside the command, as a clone has it at its top.
#[derive(Clone, Copy)]
pub(super) enum Guide {
    Keep,
    Backup,
    Restore,
    Older,
    Held,
    Wrong,
}

impl Guide {
    #[cfg(test)]
    pub(super) const ALL: [Self; 6] = [
        Self::Keep,
        Self::Backup,
        Self::Restore,
        Self::Older,
        Self::Held,
        Self::Wrong,
    ];

    pub(super) const fn heading(self) -> &'static str {
        match self {
            Self::Keep => "What to keep",
            Self::Backup => "The backup",
            Self::Restore => "Restore",
            Self::Older => "With the version that wrote the backup",
            Self::Held => "Open the held accounts",
            Self::Wrong => "When it goes wrong",
        }
    }
}

impl fmt::Display for Guide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "homelab/RECOVERY.md, \"{}\"", self.heading())
    }
}
