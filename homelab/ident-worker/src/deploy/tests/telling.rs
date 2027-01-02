//! What the command tells of a deployment, and that asking changes nothing.

use std::io;

use ident_base::UnixTime;
use ident_host::Reply;

use super::super::health::Health;
use super::super::keys_file::Place;
use super::requests::{NO_RIGHT, Request};
use super::stating::typed;
use super::{COPY, DIGEST, Fake, HASHER, MAIN, MARK, backed_up, founded, list, run, sent, settled};
use crate::machine::{Answer, Machine};

type Check = Result<(), String>;

const OLD: &str = "8d3ef72a87fa19c0b5d4e6f1029384756abcdef0";
const NEW: &str = "1f2e3d4c5b6a79880123456789abcdef01234567";

/// One that runs `OLD`, and a command of `NEW`.
fn older() -> Result<Fake, String> {
    let mut machine = settled()?;
    machine.commit = Some(OLD);
    run(&mut machine, "--yes")?;
    machine.commit = Some(NEW);
    Ok(machine)
}

fn says(machine: &Fake, words: &[&str]) {
    for word in words {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
}

fn only_read(machine: &Fake) {
    let all = &machine.requests;
    assert!(all.iter().all(|one| one.starts_with("GET ")), "{all:?}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
}

#[test]
fn an_update_says_which_commit_ran_and_which_runs_once_the_deployment_answers() -> Check {
    let mut machine = older()?;
    // the version before answers first, then the new one starts
    machine.healths = vec!["ready", "not ready", "curl: (28) timed out"];
    run(&mut machine, "--yes")?;
    says(
        &machine,
        &[
            &format!("Commit        {NEW}; now {OLD} runs\n"),
            &format!(
                "is updated. It answers and is ready. Commit {NEW} runs now, and {OLD} ran before."
            ),
        ],
    );
    run(&mut machine, "--yes")?;
    says(
        &machine,
        &[
            &format!("Commit        {NEW}, which runs now too\n"),
            &format!("is ready. Commit {NEW} runs.\n"),
        ],
    );
    machine.redeployed = Some("c3");
    run(&mut machine, "--yes")?;
    says(
        &machine,
        &["Commit c3 runs: another run has deployed it since."],
    );
    let mut machine = older()?;
    machine.redeployed = Some(OLD);
    run(&mut machine, "--yes")?;
    says(
        &machine,
        &[&format!(
            "Cloudflare still names commit {OLD}, which ran before."
        )],
    );
    Ok(())
}

#[test]
fn an_update_after_which_nothing_answers_fails_and_says_the_way_back() -> Check {
    let clone = format!("    git checkout {OLD}\n    ident cloudflare deploy\n");
    let release = format!(
        "Unpack the release whose file COMMIT says {OLD}, and in its folder worker:\n    ./ident cloudflare deploy\n"
    );
    for (shipped, way) in [(None, &clone), (Some(NEW), &release)] {
        for (health, word) in [
            ("not ready", "it says that it is not ready"),
            ("<html>ready</html>", "something else answers there"),
            ("curl: (7) no route", "curl: (7) no route"),
        ] {
            for flags in ["--yes", "--new-link --yes"] {
                let mut machine = older()?;
                machine.shipped = shipped;
                machine.healths = vec!["ready"];
                machine.health = Some(health);
                let begun = machine.now;
                let why = run(&mut machine, flags).err().unwrap_or_default();
                for word in [word, way, "https://id.example.org/ in a browser"] {
                    assert!(why.contains(word), "{word}: {why}");
                }
                assert!(!why.contains("before the update either"), "{why}");
                assert!((90..=100).contains(&(machine.now - begun)));
                assert!(!machine.said.contains("Done: "), "{}", machine.said);
                assert_eq!(machine.link_opens(), flags.contains("link"));
            }
        }
    }
    Ok(())
}

#[test]
fn the_way_back_names_only_what_can_be_gone_back_to() -> Check {
    for (was, word) in [
        (None, "did not name the commit that ran before"),
        (Some(NEW), "This run brought no new commit"),
        (Some(NEW), "git checkout THAT_COMMIT\n"),
        (Some("a87fa19-changed"), "git checkout a87fa19\n"),
        (Some("a87fa19-changed"), "changes that are in no commit"),
    ] {
        let mut machine = settled()?;
        machine.commit = was;
        run(&mut machine, "--yes")?;
        machine.commit = Some(NEW);
        machine.health = Some("");
        let why = run(&mut machine, "--yes").err().unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert!(why.contains("before the update either"), "{why}");
    }
    Ok(())
}

#[test]
fn a_new_deployment_without_signing_keys_is_not_told_to_go_back() -> Check {
    let mut machine = older()?;
    machine.health = Some("not ready");
    run(&mut machine, "--yes")?;
    says(&machine, &["not ready, as it did before the update"]);
    Ok(())
}

#[test]
fn a_first_deploy_that_stopped_half_way_ends_well_before_the_deployment_is_ready() -> Check {
    for health in ["not ready", "curl: (6) no address"] {
        let mut machine = older()?;
        let main = machine.workers.get_mut(MAIN).ok_or("no Worker")?;
        main.secrets.remove(DIGEST);
        main.secrets.remove(MARK);
        machine.healths = vec!["curl: (6) no address"];
        machine.health = Some(health);
        run(&mut machine, "--yes")?;
        assert!(machine.link_opens(), "{}", machine.said);
        assert!(!machine.said.contains("Asking"), "{}", machine.said);
    }
    Ok(())
}

#[test]
fn an_update_of_a_deployment_that_was_set_up_by_its_link_soon_says_nothing_of_links() -> Check {
    let mut machine = founded()?;
    machine.running.administered = Some(Reply::Administrator(true));
    run(&mut machine, "--yes")?;
    says(&machine, &["It has an administrator"]);
    assert!(sent(&machine).secrets.contains_key(MARK));
    run(&mut machine, "--yes")?;
    assert_eq!(machine.running.questions, 1);
    for word in ["setup link", "--new-link", "administrator"] {
        assert!(!machine.said.contains(word), "{word}: {}", machine.said);
    }
    Ok(())
}

#[test]
fn a_dry_run_with_a_token_compares_with_what_is_deployed_and_changes_nothing() -> Check {
    let mut machine = older()?;
    machine.requests.clear();
    let before = (machine.workers.clone(), machine.files.clone());
    run(
        &mut machine,
        "--name Den --mail-from id@example.org --refresh-secs 7200 --dry-run",
    )?;
    only_read(&machine);
    assert_eq!((machine.workers.clone(), machine.files.clone()), before);
    says(
        &machine,
        &[
            "Account       Ada (a1)\n",
            "Region        enam, Eastern North America\n",
            &format!("Commit        {NEW}; now {OLD} runs\n"),
            "This updates the Worker ident",
            "It changes --name from Hearth to Den.\n",
            "It changes --mail-from from none to id@example.org.\n",
            "It changes --refresh-secs from none to 7200.\n",
            "This was a dry run: nothing was changed.",
        ],
    );
    assert!(!machine.said.contains("Go on?"), "{}", machine.said);
    run(&mut machine, "--dry-run")?;
    says(&machine, &["It changes no setting.\n"]);

    let mut machine = Fake::new();
    run(&mut machine, "--address id.example.org --dry-run")?;
    only_read(&machine);
    says(
        &machine,
        &["a first deploy asks", "This makes the Worker ident"],
    );
    Ok(())
}

#[test]
fn the_plan_names_what_the_applications_file_takes_over_and_what_leaves_it() -> Check {
    const NEW: &str = "NEW IN THE APPLICATIONS FILE: ";
    const GONE: &str = "GONE FROM THE APPLICATIONS FILE: ";
    let mut machine = settled()?;
    let program = r#""resources": [{"resource": "https://api.example.org", "access_token_signed_response_alg": "ES256", "scope": "read"}], "clients": ["#;
    let three = list(2).replacen("\"clients\": [", program, 1);
    let other = list(2);
    let changed = other.replace("\"friends\"", "\"guests\"");
    for (path, text) in [("3.json", three), ("2.json", other), ("g.json", changed)] {
        machine.files.insert(path.to_owned(), text);
    }
    for (flags, new, gone) in [
        (
            "--clients 3.json --dry-run",
            Some("app-0, app-1, https://api.example.org. If"),
            None,
        ),
        (
            "--clients 3.json --yes",
            Some("app-0, app-1, https://api.example.org. If"),
            None,
        ),
        ("--yes", None, None),
        (
            "--clients 2.json --yes",
            None,
            Some("https://api.example.org. Nobody"),
        ),
        ("--clients g.json --yes", None, None),
    ] {
        run(&mut machine, flags)?;
        for (head, names) in [(NEW, new), (GONE, gone)] {
            let named = machine.said.split_once(head).map(|(_, rest)| rest);
            assert_eq!(named.is_some(), names.is_some(), "{flags}");
            let names = names.unwrap_or_default();
            assert!(named.unwrap_or_default().starts_with(names), "{flags}");
        }
        assert_eq!(
            machine.said.contains("applications that are in it already"),
            flags.contains("g.json"),
            "{flags}"
        );
    }
    Ok(())
}

#[test]
fn status_tells_how_the_deployment_is_and_reads_alone() -> Check {
    let mut machine = backed_up()?;
    machine.commit = Some(OLD);
    machine.now = 1_798_357_260 + 5 * 3_600;
    if let Some(main) = machine.workers.get_mut(MAIN) {
        let name = "IDENT_COMMIT".to_owned();
        main.variables.insert(name, NEW.to_owned());
    }
    machine.files.insert("list.json".to_owned(), list(3));
    // no terminal and no paper: a monitor can run it
    machine.alone = true;
    machine.paper.clear();
    machine.requests.clear();
    machine.changes.clear();
    machine.built = 0;
    let before = (machine.workers.clone(), machine.files.clone());
    typed(&mut machine, "cloudflare status")?;
    says(
        &machine,
        &[
            "Address       https://id.example.org\n",
            "Health        ready\n",
            &format!("Runs          commit {NEW}\n"),
            &format!("This command  commit {OLD}\n"),
            "Last backup   2026-12-27 07:41 UTC, 5 hours old, not in the folder",
            "Name          Hearth\n",
            "Lifetimes     the default\n",
            "Applications  0 entries",
            "This only read. Nothing was changed.",
        ],
    );
    machine
        .files
        .insert(COPY.to_owned(), "sealed rows".to_owned());
    machine.health = Some("curl: (6) no address");
    machine.now += 24 * 3_600;
    machine.said.clear();
    typed(&mut machine, "cloudflare status")?;
    says(
        &machine,
        &[
            "NO GOOD ANSWER to this computer: curl: (6) no address. Open",
            "29 hours old, OVERDUE since one is made each night, in your folder",
        ],
    );
    only_read(&machine);
    machine.files.remove(COPY);
    assert_eq!((machine.workers.clone(), machine.files.clone()), before);
    assert_eq!(machine.built, 0);
    Ok(())
}

#[test]
fn status_tells_what_it_can_where_a_part_is_missing() -> Check {
    let mut machine = backed_up()?;
    machine.broken = (usize::MAX, "/objects/", NO_RIGHT);
    typed(&mut machine, "cloudflare status")?;
    says(
        &machine,
        &[
            "Health        ready",
            "needs the right Workers R2 Storage: Read",
        ],
    );
    machine.broken = (0, "", "");
    machine.workers.remove(HASHER);
    if let Some(main) = machine.workers.get_mut(MAIN) {
        let id = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
        main.variables.insert("IDENT_RESTORE".to_owned(), id);
    }
    typed(&mut machine, "cloudflare status")?;
    says(
        &machine,
        &[
            "THE WORKER ident-hasher IS GONE",
            "A RESTORE INTO IT IS NOT OVER",
        ],
    );
    machine.workers.clear();
    typed(&mut machine, "cloudflare status")?;
    says(&machine, &["has no Worker ident, so no deployment"]);
    Ok(())
}

#[test]
fn status_names_the_rotation_that_is_to_be_finished() -> Check {
    for (worker, name, word) in [
        (MAIN, "IDENT_KEK_2", "rotate kek"),
        (HASHER, "IDENT_PEPPER_2", "rotate pepper"),
    ] {
        let mut machine = backed_up()?;
        typed(&mut machine, "cloudflare status")?;
        assert!(!machine.said.contains("rotate"), "{}", machine.said);
        if let Some(worker) = machine.workers.get_mut(worker) {
            worker.secrets.insert(name.to_owned(), String::new());
        }
        typed(&mut machine, "cloudflare status")?;
        says(&machine, &[&format!("Run `ident cloudflare {word}` again")]);
        assert_eq!(machine.said.matches("rotate").count(), 1);
    }
    Ok(())
}

#[test]
fn a_secret_comes_with_the_digest_that_the_applications_file_takes() -> Check {
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut machine = Fake::new();
        typed(&mut machine, "secret")?;
        let own = machine
            .said
            .lines()
            .filter_map(|line| line.strip_prefix("    "));
        let [secret, digest] = own.collect::<Vec<_>>()[..] else {
            return Err(machine.said);
        };
        assert_eq!(secret.len(), 43);
        let digest = digest.strip_prefix("\"client_secret_sha256\": \"");
        let digest = digest.and_then(|text| text.strip_suffix('"'));
        let digest = digest.and_then(|text| ident_base::b64url_decode(text).ok());
        let digest = digest.ok_or("no digest")?;
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(hex, super::hashed(secret));
        assert!(machine.requests.is_empty());
        seen.push(secret.to_owned());
    }
    assert_ne!(seen.first(), seen.last());
    for (line, word) in [
        ("secret more", "no flag more"),
        ("cloudflare secret", "no action \"secret\""),
    ] {
        let why = typed(&mut Fake::new(), line).err().unwrap_or_default();
        assert!(why.contains(word), "{why}");
    }
    Ok(())
}

#[test]
fn help_and_the_version_are_told_without_an_account_and_run_nothing() -> Check {
    let all = "usage: ident cloudflare ACTION";
    let leave = "usage: ident cloudflare take-away [flags]";
    for (line, word) in [
        ("help", all),
        ("--help", all),
        ("cloudflare --help", all),
        ("cloudflare help", all),
        ("cloudflare take-away --without-backup --help", leave),
        ("cloudflare take-away -h", leave),
        ("take-away --help", leave),
        ("help take-away", leave),
        ("secret --help", "usage: ident secret\nMakes a secret"),
        (
            "cloudflare deploy --yes --help",
            "usage: ident cloudflare deploy",
        ),
        (
            "cloudflare rotate kek --help",
            "usage: ident cloudflare rotate",
        ),
        (
            "cloudflare restore --help",
            "usage: ident cloudflare restore",
        ),
        ("cloudflare status --help", "usage: ident cloudflare status"),
        (
            "cloudflare dns-check --help",
            "usage: ident cloudflare dns-check",
        ),
    ] {
        let mut machine = founded()?;
        machine.said.clear();
        machine.requests.clear();
        machine.changes.clear();
        machine.token = None;
        typed(&mut machine, line)?;
        assert!(machine.said.starts_with("usage: "), "{line}");
        says(&machine, &[word]);
        assert!(machine.requests.is_empty(), "{line}");
    }
    let mut machine = Fake::new();
    typed(&mut machine, "--version")?;
    says(&machine, &["ident ", ", not from a release\n"]);
    machine.shipped = Some(OLD);
    typed(&mut machine, "--version")?;
    says(&machine, &[&format!(", commit {OLD}\n")]);
    Ok(())
}

#[derive(Default)]
struct Recording(String);

impl Machine for Recording {
    fn say(&mut self, _: &str) {}
    fn ask(&mut self, _: &str) -> Option<String> {
        None
    }
    fn read(&mut self, _: &str) -> io::Result<String> {
        Err(io::Error::other("unused"))
    }
    fn bytes(&mut self, _: &str) -> io::Result<Vec<u8>> {
        Err(io::Error::other("unused"))
    }
    fn write(&mut self, _: &str, _: &str) -> io::Result<()> {
        Err(io::Error::other("unused"))
    }
    fn attended(&mut self) -> bool {
        false
    }
    fn backups(&mut self) -> Option<String> {
        None
    }
    fn there(&mut self, _: &str) -> io::Result<bool> {
        Ok(false)
    }
    fn names(&mut self, _: &str) -> io::Result<Vec<String>> {
        Err(io::Error::other("unused"))
    }
    fn create(&mut self, _: &str, _: &[(&str, &[u8])]) -> io::Result<()> {
        Err(io::Error::other("unused"))
    }
    fn temporary(&mut self) -> io::Result<String> {
        Err(io::Error::other("unused"))
    }
    fn rename(&mut self, _: &str, _: &str) -> io::Result<()> {
        Err(io::Error::other("unused"))
    }
    fn remove(&mut self, _: &str) {}
    fn reserve(&mut self, _: &str) -> io::Result<()> {
        Err(io::Error::other("unused"))
    }
    fn digest(&mut self, _: &str) -> io::Result<(u64, String)> {
        Err(io::Error::other("unused"))
    }
    fn publish(&mut self, _: &str, _: &str) -> io::Result<()> {
        Err(io::Error::other("unused"))
    }
    fn discard(&mut self, _: &str) {}
    fn resolves(&mut self, _: &str) -> io::Result<bool> {
        Ok(false)
    }
    fn token(&mut self) -> Option<String> {
        None
    }
    fn curl(&mut self, config: &str) -> io::Result<Answer> {
        self.0.push_str(config);
        Ok(Answer {
            ok: false,
            out: Vec::new(),
            err: String::new(),
        })
    }
    fn build(&mut self) -> io::Result<bool> {
        Ok(false)
    }
    fn shipped(&mut self) -> io::Result<Option<String>> {
        Ok(None)
    }
    fn commit(&mut self) -> Option<String> {
        None
    }
    fn now(&mut self) -> UnixTime {
        UnixTime::new(0)
    }
    fn wait(&mut self, _: u64) {}
}

#[test]
fn an_address_stays_one_value_of_what_curl_is_given() -> Check {
    let mut machine = Recording::default();
    let given = "id.example.org\"\noutput = \"/f";
    let _ = Health::of(&mut machine, given);
    let one = r#"url = "https://id.example.org\"\noutput = \"/f/health""#;
    assert!(machine.0.contains(one), "{}", machine.0);
    assert!(machine.0.contains("\ngloboff\n"), "{}", machine.0);
    let parsed = Request::read(&machine.0)?;
    assert_eq!(parsed.option("url"), format!("https://{given}/health"));
    assert_eq!(parsed.option("output"), "");
    Ok(())
}

#[test]
fn an_issuer_that_is_not_a_domain_is_refused() -> Check {
    for bad in ["../other", "a/b", "a..b", "id.example.org\"\noutput = \"/f"] {
        let mut machine = settled()?;
        assert!(
            matches!(Place::of(&mut machine, bad), Err(ref why) if why.contains("not a domain")),
            "{bad}"
        );
        let issuer = format!("https://{bad}");
        for command in [
            "cloudflare status",
            "cloudflare link",
            "cloudflare take-away --without-backup",
            "cloudflare backup --night 2026-12-27",
        ] {
            let mut machine = backed_up()?;
            machine.objects.remove("latest.json");
            if let Some(main) = machine.workers.get_mut(MAIN) {
                main.variables
                    .insert("IDENT_ISSUER".to_owned(), issuer.clone());
            }
            let files = machine.files.clone();
            machine.arguments.clear();
            let Err(why) = typed(&mut machine, command) else {
                return Err(format!("{command} took {bad}"));
            };
            assert!(why.contains("has no address"), "{command} {bad}: {why}");
            assert_eq!(machine.files, files, "{command} {bad}");
            assert!(!machine.arguments.contains(bad), "{command} {bad}");
        }
    }
    Ok(())
}
