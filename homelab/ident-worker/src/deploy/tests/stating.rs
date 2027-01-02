use super::requests::TOKEN;
use super::{BUILT_JSON, FIRST, Fake, MAIN, founded, refused, run, sent};
use crate::deploy::action::Action;

type Check = Result<(), String>;

/// As it is typed after `ident`.
pub(super) fn typed(machine: &mut Fake, line: &str) -> Check {
    let args = line.split_whitespace().map(str::to_owned);
    Action::parse(args)?.run(machine, "t")
}

fn variable(machine: &Fake, name: &str) -> Option<String> {
    sent(machine).variables.remove(name)
}

fn with(text: &str) -> Fake {
    let mut machine = Fake::new();
    machine
        .files
        .insert("s/ident.json".to_owned(), text.to_owned());
    machine
}

const WHOLE: &str = r#"{
  "address": "id.example.org", "name": "Hearth", "mail_from": "id@example.org", "passwords": "on",
  "clients": "apps.json", "refresh_secs": 86400, "passkey_absolute_secs": 172800, "passkey_idle_secs": 7200,
  "pair_absolute_secs": 172801, "pair_idle_secs": "none",
  "cloudflare": { "account": "a1", "near": "enam" }
}"#;

#[test]
fn a_command_without_its_platform_stops_and_says_the_form_it_has_now() {
    for (line, form) in [
        ("", "deploy"),
        ("deploy --address id.example.org --yes", "deploy"),
        ("--address deploy id.example.org", "deploy"),
        ("backup --now", "backup"),
        ("rotate kek", "rotate"),
        ("aws deploy --address id.example.org", "deploy"),
        ("Cloudflare take-away", "take-away"),
    ] {
        let mut machine = Fake::new();
        let why = typed(&mut machine, line).err().unwrap_or_default();
        for word in [
            &format!("ident cloudflare {form}\n"),
            "The platforms are: cloudflare\n",
            "Nothing was changed.",
        ] {
            assert!(why.contains(word), "{line}: {why}");
        }
        assert!(machine.requests.is_empty() && machine.said.is_empty());
        assert_eq!(machine.built, 0, "{line}");
        assert_eq!(why.contains("no platform \"aws\""), line.starts_with("aws"));
    }
}

#[test]
fn every_action_is_there_under_its_platform() {
    for line in [
        "deploy --dry-run",
        "status",
        "dns-check",
        "dns-check --domain id.example.org",
        "backup --now",
        "backup --list",
        "backup --night 2026-12-27",
        "link",
        "rotate kek",
        "rotate pepper",
        "replace-key --leaked",
        "restore --from backup.age",
        "take-away --without-backup",
    ] {
        for more in ["", " --account a1 --settings s/ident.json"] {
            let line = format!("cloudflare {line}{more}");
            let args = line.split_whitespace().map(str::to_owned);
            assert_eq!(Action::parse(args).err(), None, "{line}");
        }
    }
    for (line, wrong, form) in [
        ("cloudflare", "no action is named", "take-away    deletes"),
        (
            "cloudflare undeploy",
            "no action \"undeploy\"",
            "take-away    deletes",
        ),
        (
            "cloudflare take-away --yes",
            "no flag --yes",
            "usage: ident cloudflare take-away",
        ),
    ] {
        let args = line.split_whitespace().map(str::to_owned);
        let why = Action::parse(args).err().unwrap_or_default();
        assert!(why.contains(wrong) && why.contains(form), "{why}");
    }
}

#[test]
fn a_settings_file_states_what_the_flags_would() -> Check {
    let mut machine = with(WHOLE);
    let list = r#"{"clients":[]}"#.to_owned();
    machine.files.insert("s/apps.json".to_owned(), list);
    typed(
        &mut machine,
        "cloudflare deploy --settings s/ident.json --yes",
    )?;
    for (name, text) in [
        ("IDENT_ISSUER", Some("https://id.example.org")),
        ("IDENT_SERVICE_NAME", Some("Hearth")),
        ("IDENT_MAIL_FROM", Some("id@example.org")),
        (
            "IDENT_BREACH_RANGE_URL",
            Some("https://api.pwnedpasswords.com/range/"),
        ),
        ("IDENT_CLIENTS", Some(r#"{"clients":[]}"#)),
        ("IDENT_REFRESH_SECS", Some("86400")),
        ("IDENT_PASSKEY_ABSOLUTE_SECS", Some("172800")),
        ("IDENT_PASSKEY_IDLE_SECS", Some("7200")),
        ("IDENT_PAIR_ABSOLUTE_SECS", Some("172801")),
        ("IDENT_PAIR_IDLE_SECS", None),
        ("IDENT_NEAR", Some("enam")),
    ] {
        assert_eq!(variable(&machine, name).as_deref(), text, "{name}");
    }
    let listed = machine.requests.iter().any(|one| one.contains("accounts?"));
    assert!(!listed, "the file names the account");
    Ok(())
}

#[test]
fn a_flag_wins_over_the_file_and_the_file_over_the_deployment() -> Check {
    let mut machine = founded()?;
    let text = r#"{"name":"Lodge","refresh_secs":7200,"cloudflare":{"near":"weur"}}"#;
    machine
        .files
        .insert("ident.json".to_owned(), text.to_owned());
    run(&mut machine, "--mail-from id@example.org --yes")?;
    let held = |machine: &Fake| {
        ["SERVICE_NAME", "REFRESH_SECS", "NEAR", "MAIL_FROM"]
            .map(|name| variable(machine, &format!("IDENT_{name}")).unwrap_or_default())
    };
    for (flags, want) in [
        ("", ["Hearth", "", "enam", "id@example.org"]),
        (
            "--settings ident.json --name Den --refresh-secs 3600 --near apac",
            ["Den", "3600", "apac", "id@example.org"],
        ),
        (
            "--settings ident.json",
            ["Lodge", "7200", "weur", "id@example.org"],
        ),
    ] {
        run(&mut machine, &format!("{flags} --yes"))?;
        assert_eq!(held(&machine), want, "{flags}");
    }
    Ok(())
}

#[test]
fn a_settings_file_that_is_not_understood_changes_nothing_and_its_values_are_not_shown() {
    const HIDDEN: &str = "a-secret-of-somebody";
    for (text, word) in [
        (r#"{"api_token":"HIDDEN","cloudflare":{}}"#, "\"api_token\""),
        (
            r#"{"api_token":["HIDDEN"],"cloudflare":{}}"#,
            "\"api_token\"",
        ),
        (r#"{"cloudflare":{"token":"HIDDEN"}}"#, "\"token\""),
        (r#"{"cloudflare":{"name":"HIDDEN"}}"#, "\"name\""),
        (
            r#"{"cloudflare":{"account":"HIDDEN"}}"#,
            "not the id of an account",
        ),
        (
            r#"{"refresh_secs":"HIDDEN","cloudflare":{}}"#,
            "whole seconds",
        ),
        (
            r#"{"refresh_secs":"86400","cloudflare":{}}"#,
            "whole seconds",
        ),
        (r#"{"account":"HIDDEN","cloudflare":{}}"#, "\"account\""),
        (
            r#"{"replace_address":"HIDDEN","cloudflare":{}}"#,
            "\"replace_address\"",
        ),
        (r#"{"settings":"HIDDEN","cloudflare":{}}"#, "\"settings\""),
        (r#"{"mail-from":"HIDDEN","cloudflare":{}}"#, "mail_from"),
        (
            r#"{"aws":{"account":"HIDDEN"}}"#,
            "the block \"aws\", and this command is for cloudflare",
        ),
        (
            r#"{"cloudflare":{},"aws":{"account":"HIDDEN"}}"#,
            "the block \"aws\"",
        ),
        (
            r#"{"cloudflare":{},"cloudflare":{"near":"HIDDEN"}}"#,
            "once",
        ),
        (r#"{"cloudflare":"HIDDEN"}"#, "as a block"),
        (r#"{"name":"HIDDEN"}"#, "no block \"cloudflare\""),
        (
            r#"{"name":"Den","name":"HIDDEN","cloudflare":{}}"#,
            "name twice",
        ),
        (
            r#"{"clients":{"clients":["HIDDEN"]},"cloudflare":{}}"#,
            "a text in quotes for the member clients",
        ),
        (
            r#"{"passwords":true,"cloudflare":{}}"#,
            "a text in quotes for the member passwords",
        ),
        (
            r#"{"refresh_secs":["HIDDEN"],"cloudflare":{}}"#,
            "whole seconds",
        ),
        (r#"{"refresh_secs":-1,"cloudflare":{}}"#, "whole seconds"),
        (r#""HIDDEN""#, "no JSON object"),
        (r#"["HIDDEN"]"#, "no JSON object"),
        (r#"{"name":"HIDDEN" "cloudflare":{}}"#, "no JSON: "),
    ] {
        let mut machine = with(&text.replace("HIDDEN", HIDDEN));
        let why = refused(&mut machine, &format!("{FIRST} --settings s/ident.json"));
        assert!(why.contains(word), "{text}: {why}");
        assert!(!why.contains(HIDDEN), "{text}: {why}");
        assert!(machine.requests.is_empty(), "{text}");
    }
    let why = refused(&mut Fake::new(), &format!("{FIRST} --settings none.json"));
    assert!(why.contains("none.json cannot be read"), "{why}");
}

#[test]
fn the_operators_commands_take_the_account_of_the_file() -> Check {
    for (flags, account) in [("", "b2"), (" --account a1", "a1")] {
        for command in [
            "backup",
            "backup --now",
            "link",
            "rotate kek",
            "replace-key",
            "status",
            "dns-check",
        ] {
            let mut machine = with(r#"{"name":"Den","cloudflare":{"account":"b2","near":"weur"}}"#);
            let line = format!("cloudflare {command} --settings s/ident.json{flags}");
            machine.broken = (usize::MAX, "", "{}\n403");
            let _ = typed(&mut machine, &line);
            let first = machine.requests.first().cloned().unwrap_or_default();
            assert!(
                first.starts_with(&format!("GET accounts/{account}/")),
                "{line}: {first}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_rotation_names_the_deploy_that_takes_the_flag() -> Check {
    let mut machine = founded()?;
    machine.domains.clear();
    machine.dns = Some(true);
    let why = refused_in_a_rotation(&mut machine);
    let form = "run `ident cloudflare deploy --replace-address` and then this again";
    assert!(why.contains(form), "{why}");
    machine.dns = Some(false);
    machine.record = true;
    let why = refused_in_a_rotation(&mut machine);
    assert!(
        why.contains(form) && why.contains("already has records"),
        "{why}"
    );
    let why = run(&mut machine, "--yes").err().unwrap_or_default();
    assert!(
        why.contains("run this again with --replace-address"),
        "{why}"
    );
    Ok(())
}

fn refused_in_a_rotation(machine: &mut Fake) -> String {
    machine.answers = vec!["y", "y", "y"];
    let why = typed(machine, "cloudflare rotate pepper").err();
    let why = why.unwrap_or_default();
    assert!(!why.contains("this again with --"), "{why}");
    assert!(!machine.said.contains(TOKEN) && machine.files.contains_key(BUILT_JSON));
    assert!(machine.workers.contains_key(MAIN));
    why
}
