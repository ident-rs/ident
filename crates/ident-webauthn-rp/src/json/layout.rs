use crate::cose::CoseAlgorithm;
use crate::options::{Attachment, Conveyance, Hint, Requirement, ResidentKey};
use crate::trust::Format;

pub(crate) const fn millis(secs: u32) -> u32 {
    secs.saturating_mul(1_000)
}

pub(crate) const fn listed(entries: usize) -> bool {
    entries != 0
}

pub(crate) const fn requirement(requirement: Requirement) -> &'static str {
    match requirement {
        Requirement::Required => "required",
        Requirement::Preferred => "preferred",
        Requirement::Discouraged => "discouraged",
    }
}

pub(crate) const fn hint(hint: Hint) -> &'static str {
    match hint {
        Hint::SecurityKey => "security-key",
        Hint::ClientDevice => "client-device",
        Hint::Hybrid => "hybrid",
    }
}

pub(crate) const fn resident_key(resident_key: ResidentKey) -> &'static str {
    match resident_key {
        ResidentKey::Required => "required",
        ResidentKey::Preferred => "preferred",
        ResidentKey::Discouraged => "discouraged",
    }
}

pub(crate) const fn must_reside(resident_key: ResidentKey) -> bool {
    matches!(resident_key, ResidentKey::Required)
}

pub(crate) const fn attachment(attachment: Attachment) -> &'static str {
    match attachment {
        Attachment::Platform => "platform",
        Attachment::CrossPlatform => "cross-platform",
    }
}

pub(crate) const fn conveyance(conveyance: Conveyance) -> &'static str {
    match conveyance {
        Conveyance::None => "none",
        Conveyance::Indirect => "indirect",
        Conveyance::Direct => "direct",
        Conveyance::Enterprise => "enterprise",
    }
}

pub(crate) const fn format(format: Format) -> &'static str {
    match format {
        Format::None => "none",
        Format::Packed => "packed",
        Format::Tpm => "tpm",
        Format::AndroidKey => "android-key",
        Format::Apple => "apple",
        Format::FidoU2f => "fido-u2f",
    }
}

pub(crate) const fn algorithm(algorithm: CoseAlgorithm) -> i32 {
    match algorithm {
        CoseAlgorithm::Es256 => -7,
        CoseAlgorithm::EdDsa => -8,
        CoseAlgorithm::Es384 => -35,
        CoseAlgorithm::Rs256 => -257,
        CoseAlgorithm::MlDsa44 => -48,
        CoseAlgorithm::MlDsa65 => -49,
        CoseAlgorithm::MlDsa87 => -50,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_TIMEOUT_SECS;

    #[test]
    fn a_timeout_is_written_in_milliseconds() {
        assert_eq!(millis(0), 0);
        assert_eq!(millis(1), 1_000);
        assert_eq!(millis(60), 60_000);
        assert_eq!(millis(MAX_TIMEOUT_SECS), 600_000);
        assert_eq!(millis(4_294_967), 4_294_967_000);
        assert_eq!(millis(4_294_968), u32::MAX);
        assert_eq!(millis(u32::MAX), u32::MAX);
    }

    #[test]
    fn only_a_list_that_holds_an_entry_is_written() {
        assert!(!listed(0));
        assert!(listed(1));
        assert!(listed(2));
        assert!(listed(usize::MAX));
    }

    #[test]
    fn each_requirement_and_each_hint_has_its_name() {
        assert_eq!(requirement(Requirement::Required), "required");
        assert_eq!(requirement(Requirement::Preferred), "preferred");
        assert_eq!(requirement(Requirement::Discouraged), "discouraged");
        assert_eq!(hint(Hint::SecurityKey), "security-key");
        assert_eq!(hint(Hint::ClientDevice), "client-device");
        assert_eq!(hint(Hint::Hybrid), "hybrid");
    }

    #[test]
    fn a_resident_key_is_a_must_only_when_required() {
        assert_eq!(resident_key(ResidentKey::Required), "required");
        assert_eq!(resident_key(ResidentKey::Preferred), "preferred");
        assert_eq!(resident_key(ResidentKey::Discouraged), "discouraged");
        assert!(must_reside(ResidentKey::Required));
        assert!(!must_reside(ResidentKey::Preferred));
        assert!(!must_reside(ResidentKey::Discouraged));
    }

    #[test]
    fn each_choice_of_a_registration_has_its_name_or_number() {
        assert_eq!(attachment(Attachment::Platform), "platform");
        assert_eq!(attachment(Attachment::CrossPlatform), "cross-platform");
        assert_eq!(conveyance(Conveyance::None), "none");
        assert_eq!(conveyance(Conveyance::Indirect), "indirect");
        assert_eq!(conveyance(Conveyance::Direct), "direct");
        assert_eq!(conveyance(Conveyance::Enterprise), "enterprise");
        assert_eq!(format(Format::None), "none");
        assert_eq!(format(Format::Packed), "packed");
        assert_eq!(format(Format::Tpm), "tpm");
        assert_eq!(format(Format::AndroidKey), "android-key");
        assert_eq!(format(Format::Apple), "apple");
        assert_eq!(format(Format::FidoU2f), "fido-u2f");
        assert_eq!(algorithm(CoseAlgorithm::Es256), -7);
        assert_eq!(algorithm(CoseAlgorithm::EdDsa), -8);
        assert_eq!(algorithm(CoseAlgorithm::Es384), -35);
        assert_eq!(algorithm(CoseAlgorithm::Rs256), -257);
        assert_eq!(algorithm(CoseAlgorithm::MlDsa44), -48);
        assert_eq!(algorithm(CoseAlgorithm::MlDsa65), -49);
        assert_eq!(algorithm(CoseAlgorithm::MlDsa87), -50);
    }
}
