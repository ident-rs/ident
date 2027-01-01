use std::ffi::OsString;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::ToSocketAddrs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

use ident_base::UnixTime;
use sha2::{Digest as _, Sha256};

use crate::deploy::action::Action;
use crate::deploy::released;

pub(crate) struct Answer {
    pub(crate) ok: bool,
    pub(crate) out: Vec<u8>,
    pub(crate) err: String,
}

pub(crate) trait Machine {
    fn say(&mut self, text: &str);
    fn ask(&mut self, question: &str) -> Option<String>;
    fn read(&mut self, path: &str) -> io::Result<String>;
    fn bytes(&mut self, path: &str) -> io::Result<Vec<u8>>;
    fn write(&mut self, path: &str, text: &str) -> io::Result<()>;
    fn attended(&mut self) -> bool;
    fn backups(&mut self) -> Option<String>;
    fn there(&mut self, path: &str) -> io::Result<bool>;
    fn names(&mut self, path: &str) -> io::Result<Vec<String>>;
    /// A new folder with these files, for its owner alone.
    fn create(&mut self, path: &str, files: &[(&str, &[u8])]) -> io::Result<()>;
    fn temporary(&mut self) -> io::Result<String>;
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()>;
    fn remove(&mut self, path: &str);
    fn reserve(&mut self, path: &str) -> io::Result<()>;
    fn digest(&mut self, path: &str) -> io::Result<(u64, String)>;
    fn publish(&mut self, from: &str, to: &str) -> io::Result<()>;
    fn discard(&mut self, path: &str);
    fn resolves(&mut self, host: &str) -> io::Result<bool>;
    /// Cloudflare's token, when the environment has one.
    fn token(&mut self) -> Option<String>;
    fn curl(&mut self, config: &str) -> io::Result<Answer>;
    fn build(&mut self) -> io::Result<bool>;
    /// What the file COMMIT beside this command holds: a release has one and a clone none.
    fn shipped(&mut self) -> io::Result<Option<String>>;
    fn commit(&mut self) -> Option<String>;
    fn now(&mut self) -> UnixTime;
    fn wait(&mut self, secs: u64);
}

pub(crate) struct Own;

const TOKEN: &str = "CLOUDFLARE_API_TOKEN";

/// A program that does not get the token.
pub(crate) fn child(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_remove(TOKEN);
    command
}

/// What the C library says of a name without an address, the last on macOS.
const NO_ADDRESS: [&str; 3] = [
    "Name or service not known",
    "No address associated with hostname",
    "nodename nor servname provided, or not known",
];

fn has_no_address(why: &str) -> bool {
    NO_ADDRESS.iter().any(|said| why.ends_with(said))
}

fn told(command: &mut Command, input: &str) -> io::Result<Answer> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let done = child.wait_with_output()?;
    Ok(Answer {
        ok: done.status.success(),
        out: done.stdout,
        err: String::from_utf8_lossy(&done.stderr).into_owned(),
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "the operator's command is a shell: it is where files are read and written"
)]
impl Machine for Own {
    fn say(&mut self, text: &str) {
        let _ = writeln!(io::stdout(), "{}", as_started(text, &started()));
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        let mut out = io::stdout();
        let question = as_started(question, &started());
        let _ = write!(out, "{question} ").and_then(|()| out.flush());
        let mut line = String::new();
        let read = io::stdin().lock().read_line(&mut line).ok()?;
        (read > 0).then(|| line.trim().to_owned())
    }

    fn read(&mut self, path: &str) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn bytes(&mut self, path: &str) -> io::Result<Vec<u8>> {
        fs::read(path)
    }

    fn write(&mut self, path: &str, text: &str) -> io::Result<()> {
        if let Some(above) = Path::new(path).parent() {
            fs::create_dir_all(above)?;
        }
        fs::write(path, text)
    }

    fn attended(&mut self) -> bool {
        io::stdin().is_terminal() && io::stdout().is_terminal()
    }

    fn backups(&mut self) -> Option<String> {
        let home = env::home_dir().filter(|home| home.is_absolute())?;
        Some(home.join("ident-backup").to_str()?.to_owned())
    }

    fn there(&mut self, path: &str) -> io::Result<bool> {
        fs::exists(path)
    }

    fn names(&mut self, path: &str) -> io::Result<Vec<String>> {
        let entries = fs::read_dir(path)?;
        entries
            .filter_map(|entry| {
                entry
                    .map(|one| one.file_name().into_string().ok())
                    .transpose()
            })
            .collect()
    }

    fn create(&mut self, path: &str, files: &[(&str, &[u8])]) -> io::Result<()> {
        let mut folder = fs::DirBuilder::new();
        folder.mode(0o700);
        if let Some(above) = Path::new(path).parent() {
            folder.recursive(true).create(above)?;
        }
        folder.recursive(false).create(path)?;
        for (name, bytes) in files {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(Path::new(path).join(name))?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        fs::File::open(path)?.sync_all()
    }

    fn temporary(&mut self) -> io::Result<String> {
        // not `env::temp_dir`, which on macOS needs a symbol more than .ci/macos lists
        let folder = env::var_os("TMPDIR").filter(|folder| !folder.is_empty());
        let folder = folder.map_or_else(|| Ok("/tmp".to_owned()), OsString::into_string);
        folder.map_err(|_| io::Error::other("TMPDIR is not UTF-8"))
    }

    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(from, to)?;
        match Path::new(to).parent() {
            Some(above) => fs::File::open(above)?.sync_all(),
            None => Ok(()),
        }
    }

    fn remove(&mut self, path: &str) {
        let _ = fs::remove_dir_all(path);
    }

    fn reserve(&mut self, path: &str) -> io::Result<()> {
        let mut file = fs::OpenOptions::new();
        file.write(true).create_new(true).mode(0o600);
        file.open(path).map(drop)
    }

    fn digest(&mut self, path: &str) -> io::Result<(u64, String)> {
        let mut file = fs::File::open(path)?;
        let (mut sum, mut length, mut chunk) = (Sha256::new(), 0, vec![0; 65_536]);
        loop {
            let read = file.read(&mut chunk)?;
            if read == 0 {
                let sum = sum.finalize();
                return Ok((
                    length,
                    sum.iter().map(|byte| format!("{byte:02x}")).collect(),
                ));
            }
            sum.update(chunk.split_at(read).0);
            length += u64::try_from(read).map_err(io::Error::other)?;
        }
    }

    fn publish(&mut self, from: &str, to: &str) -> io::Result<()> {
        fs::File::open(from)?.sync_all()?;
        fs::hard_link(from, to)?;
        match Path::new(to).parent() {
            Some(above) => fs::File::open(above)?.sync_all(),
            None => Ok(()),
        }
    }

    fn discard(&mut self, path: &str) {
        let _ = fs::remove_file(path);
    }

    fn resolves(&mut self, host: &str) -> io::Result<bool> {
        match (host, 443).to_socket_addrs() {
            Ok(mut found) => Ok(found.next().is_some()),
            Err(e) if has_no_address(&e.to_string()) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn token(&mut self) -> Option<String> {
        env::var(TOKEN).ok().filter(|text| !text.is_empty())
    }

    fn curl(&mut self, config: &str) -> io::Result<Answer> {
        // `-q`, or a configuration in the home folder could log what is sent
        told(child("curl").args(["-q", "--config", "-"]), config)
    }

    fn build(&mut self) -> io::Result<bool> {
        Ok(child("just").arg("worker").status()?.success())
    }

    fn shipped(&mut self) -> io::Result<Option<String>> {
        match fs::read_to_string(env::current_exe()?.with_file_name("COMMIT")) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn commit(&mut self) -> Option<String> {
        let git = |args: &[&str]| {
            let answer = told(child("git").args(args), "").ok()?;
            let out = String::from_utf8_lossy(&answer.out);
            answer.ok.then(|| out.trim().to_owned())
        };
        let commit = git(&["rev-parse", "HEAD"])?;
        let changed = git(&["status", "--porcelain", "--untracked-files=no"])?;
        let mark = if changed.is_empty() { "" } else { "-changed" };
        Some(format!("{commit}{mark}"))
    }

    fn now(&mut self) -> UnixTime {
        let since = SystemTime::now().duration_since(UNIX_EPOCH);
        UnixTime::new(since.map(|time| time.as_secs()).unwrap_or_default())
    }

    fn wait(&mut self, secs: u64) {
        thread::sleep(Duration::from_secs(secs));
    }
}

/// How this command was started, as somebody can type it again.
fn started() -> String {
    // a recipe of `just` can say its own name, and Bazel starts a file deep in its folders
    if let Some(named) = env::var("STARTED_AS").ok().filter(|name| !name.is_empty()) {
        return named;
    }
    if env::var_os("BUILD_WORKSPACE_DIRECTORY").is_some() {
        return "bazel run --run_in_cwd //homelab/ident-worker:ident --".to_owned();
    }
    let plain = |c: char| c.is_alphanumeric() || "/._-+".contains(c);
    match env::args_os().next().map(OsString::into_string) {
        Some(Ok(path)) if path.chars().all(plain) && !path.is_empty() => path,
        Some(Ok(path)) if !path.is_empty() => format!("'{}'", path.replace('\'', r"'\''")),
        _ => "ident".to_owned(),
    }
}

/// Every text names the command as `ident cloudflare` or `ident secret`. One with a path before it is another file.
fn as_started(text: &str, started: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("ident ") {
        let (before, named) = rest.split_at(at);
        let (name, after) = named.split_at("ident".len());
        out.push_str(before);
        let first = after.starts_with(" cloudflare") || after.starts_with(" secret");
        out.push_str(if first && !out.ends_with('/') {
            started
        } else {
            name
        });
        rest = after;
    }
    out.push_str(rest);
    out
}

/// The folder that the release was unpacked in: the Workers are found under it as in `target`.
fn unpacked() -> Result<String, String> {
    let own = env::current_exe().map_err(|e| format!("{e}. Nothing was changed."))?;
    let folder = own.parent().filter(|folder| folder.ends_with("worker"));
    let above = folder.and_then(Path::parent).and_then(Path::to_str);
    above.map(str::to_owned).ok_or_else(|| {
        "Keep the name worker for the folder of the release, and its path in UTF-8. Nothing was changed.".to_owned()
    })
}

fn target() -> Result<String, String> {
    match released(&mut Own)? {
        Some(_) => unpacked(),
        None => Ok(env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_owned())),
    }
}

pub fn command(args: impl IntoIterator<Item = String>) -> ExitCode {
    let action = match Action::parse(args.into_iter()) {
        Ok(action) => action,
        Err(wrong) => {
            let wrong = as_started(&wrong, &started());
            let _ = writeln!(io::stderr(), "ident: {wrong}");
            return ExitCode::from(2);
        }
    };
    let target = if action.sends() {
        target()
    } else {
        Ok(String::new())
    };
    let done = target.and_then(|target| action.run(&mut Own, &target));
    if let Err(stopped) = done {
        let stopped = as_started(&stopped, &started());
        let _ = writeln!(io::stderr(), "\nident: {stopped}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::{env, fs, io, process};

    use super::{Machine as _, Own, as_started, has_no_address};

    #[test]
    fn the_words_for_a_name_without_an_address_are_known_those_of_macos_too() {
        for (said, none) in [
            ("Name or service not known", true),
            ("nodename nor servname provided, or not known", true),
            ("Temporary failure in name resolution", false),
        ] {
            let why = format!("failed to lookup address information: {said}");
            assert_eq!(has_no_address(&why), none, "{said}");
        }
    }

    #[test]
    fn a_text_names_the_command_as_it_was_started_and_another_release_by_its_own_path() {
        let text = "Run `ident cloudflare deploy`.\nident secret\n./ident cloudflare deploy; ident is a server";
        for (started, want) in [
            ("ident", text),
            (
                "just ident",
                "Run `just ident cloudflare deploy`.\njust ident secret\n./ident cloudflare deploy; ident is a server",
            ),
            (
                "./ident",
                "Run `./ident cloudflare deploy`.\n./ident secret\n./ident cloudflare deploy; ident is a server",
            ),
        ] {
            assert_eq!(as_started(text, started), want);
        }
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "the test looks at the files")]
    fn what_is_written_is_its_owners_alone_and_is_never_written_over() -> io::Result<()> {
        let folder = env::temp_dir().join(format!("ident-machine-{}", process::id()));
        let at = |name: &str| format!("{}/{name}", folder.display());
        let [keys, other, copy] = ["id.example.org", "other", "copy"].map(at);
        let file = format!("{keys}/keys-1.age");
        Own.create(&keys, &[("keys-1.age", b"first")])?;
        Own.create(&other, &[("keys-1.age", b"second")])?;
        Own.reserve(&copy)?;
        let mode = |path: &str| fs::metadata(path).map(|held| held.permissions().mode() & 0o777);
        let modes = [mode(&keys)?, mode(&file)?, mode(&copy)?];
        let again = [
            Own.create(&keys, &[("keys-1.age", b"second")]),
            Own.rename(&other, &keys),
            Own.reserve(&file),
            Own.publish(&copy, &file),
        ];
        let held = fs::read_to_string(&file)?;
        fs::remove_dir_all(&folder)?;
        assert_eq!(modes, [0o700, 0o600, 0o600]);
        for tried in again {
            assert!(matches!(
                tried.map_err(|e| e.kind()),
                Err(io::ErrorKind::AlreadyExists | io::ErrorKind::DirectoryNotEmpty)
            ));
        }
        assert_eq!(held, "first");
        Ok(())
    }
}
