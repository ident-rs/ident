//! What the guides in homelab say of the command, and the command of them.

use super::super::action::Action;
use super::super::guide::Guide;
use super::founded;

const DEPLOY: &str = include_str!("../../../../DEPLOY.md");
const RECOVERY: &str = include_str!("../../../../RECOVERY.md");
const APPLICATIONS: &str = include_str!("../../../../APPLICATIONS.md");
const SETUP: &str = include_str!("../../../../ui/screens/setup.tsx");
const REMINDERS: &str = include_str!("../../../../ui/components/reminders.tsx");

/// What follows `./ident` in a guide, as a shell would hand it over.
fn commands(guide: &str) -> Vec<Vec<String>> {
    let whole = guide.replace("\\\n", " ");
    let after = whole.split("./ident ").skip(1);
    let typed = after.filter_map(|rest| rest.split(['`', '#', '\n']).next());
    typed
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .collect()
}

#[test]
fn every_command_in_the_guides_is_one_that_this_version_takes() {
    for (guide, least) in [(DEPLOY, 10), (RECOVERY, 15), (APPLICATIONS, 4)] {
        let all = commands(guide);
        assert!(all.len() >= least, "{all:?}");
        for one in all {
            let wrong = Action::parse(one.iter().cloned()).err();
            assert_eq!(wrong, None, "{one:?}");
        }
    }
}

#[test]
fn every_command_on_a_page_is_one_that_this_version_takes() {
    for (page, least) in [(SETUP, 1), (REMINDERS, 2)] {
        let codes = page.split("<code>").skip(1);
        let codes: Vec<_> = codes.filter_map(|rest| rest.split('<').next()).collect();
        assert!(codes.len() >= least, "{codes:?}");
        for one in codes {
            let mut typed = one.split_whitespace().map(str::to_owned);
            assert_eq!(typed.next().as_deref(), Some("ident"), "{one}");
            assert_eq!(Action::parse(typed).err(), None, "{one}");
        }
    }
}

#[test]
fn every_section_that_a_text_sends_to_is_there() {
    for one in Guide::ALL {
        let heading = |line: &str| line.trim_start_matches('#') == format!(" {}", one.heading());
        assert_eq!(
            RECOVERY.lines().filter(|line| heading(line)).count(),
            1,
            "{one}"
        );
    }
}

#[test]
fn a_first_deploy_sends_to_what_is_to_be_kept_and_to_the_backup() -> Result<(), String> {
    let machine = founded()?;
    for words in [
        "away from this computer. Why: homelab/RECOVERY.md, \"What to keep\".",
        "Where those are backed up: homelab/RECOVERY.md, \"The backup\".",
    ] {
        assert!(machine.said.contains(words), "{words}: {}", machine.said);
    }
    Ok(())
}
