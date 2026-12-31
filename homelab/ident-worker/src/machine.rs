use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::ToSocketAddrs;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

use ident_base::UnixTime;
use sha2::{Digest as _, Sha256};

use crate::deploy::operate::{self, Operation};
use crate::deploy::{Asked, USAGE, deploy, released, restore};

pub(crate) struct Answer {
    pub(crate) ok: bool,
    pub(crate) out: String,
    pub(crate) err: String,
}

pub(crate) struct Raw {
    pub(crate) ok: bool,
    pub(crate) out: Vec<u8>,
    pub(crate) err: String,
}

pub(crate) trait Machine {
    fn say(&mut self, text: &str);
    fn ask(&mut self, question: &str) -> Option<String>;
    fn read(&mut self, path: &str) -> io::Result<String>;
    fn write(&mut self, path: &str, text: &str) -> io::Result<()>;
    fn attended(&mut self) -> bool;
    fn backups(&mut self) -> Option<String>;
    fn there(&mut self, path: &str) -> io::Result<bool>;
    fn names(&mut self, path: &str) -> io::Result<Vec<String>>;
    fn create(&mut self, path: &str, files: &[(&str, &str)]) -> io::Result<()>;
    fn rename(&mut self, from: &str, to: &str) -> io::Result<()>;
    fn remove(&mut self, path: &str);
    fn reserve(&mut self, path: &str) -> io::Result<()>;
    fn digest(&mut self, path: &str) -> io::Result<(u64, String)>;
    fn publish(&mut self, from: &str, to: &str) -> io::Result<()>;
    fn discard(&mut self, path: &str);
    fn age(&mut self, program: &str, args: &[&str], input: &str) -> io::Result<Answer>;
    /// `None` where age ends with an error, whatever it gave out before.
    fn unseal(&mut self, path: &str, line: &str) -> io::Result<Option<Vec<u8>>>;
    fn resolves(&mut self, host: &str) -> io::Result<bool>;
    fn curl(&mut self, config: &str) -> io::Result<Answer>;
    fn build(&mut self) -> io::Result<bool>;
    /// What the file COMMIT beside this command holds: a release has one and a clone none.
    fn shipped(&mut self) -> io::Result<Option<String>>;
    fn commit(&mut self) -> Option<String>;
    fn wrangler(&mut self, account: Option<&str>, args: &[&str], input: &str)
    -> io::Result<Answer>;
    fn object(&mut self, account: &str, args: &[&str], input: &[u8]) -> io::Result<Raw>;
    fn now(&mut self) -> UnixTime;
    fn wait(&mut self, secs: u64);
}

struct Own;

/// What the C library says of a name without an address.
const NO_ADDRESS: [&str; 2] = [
    "Name or service not known",
    "No address associated with hostname",
];

fn piped(command: &mut Command, input: &[u8]) -> io::Result<Raw> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    let done = child.wait_with_output()?;
    Ok(Raw {
        ok: done.status.success(),
        out: done.stdout,
        err: String::from_utf8_lossy(&done.stderr).into_owned(),
    })
}

fn told(command: &mut Command, input: &str) -> io::Result<Answer> {
    let Raw { ok, out, err } = piped(command, input.as_bytes())?;
    let out = String::from_utf8_lossy(&out).into_owned();
    Ok(Answer { ok, out, err })
}

fn wrangling(account: Option<&str>, args: &[&str]) -> Command {
    let mut command = Command::new("wrangler");
    // or Wrangler writes the bodies of its requests, secrets among them, to a log on disk
    command
        .env("WRANGLER_WRITE_LOGS", "false")
        .env("WRANGLER_LOG_SANITIZE", "true");
    if let Some(id) = account {
        command.env("CLOUDFLARE_ACCOUNT_ID", id);
    }
    command.args(args);
    command
}

#[expect(
    clippy::disallowed_methods,
    reason = "the operator's command is a shell: it is where files are read and written"
)]
impl Machine for Own {
    fn say(&mut self, text: &str) {
        let _ = writeln!(io::stdout(), "{text}");
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        let mut out = io::stdout();
        let _ = write!(out, "{question} ").and_then(|()| out.flush());
        let mut line = String::new();
        let read = io::stdin().lock().read_line(&mut line).ok()?;
        (read > 0).then(|| line.trim().to_owned())
    }

    fn read(&mut self, path: &str) -> io::Result<String> {
        fs::read_to_string(path)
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

    fn create(&mut self, path: &str, files: &[(&str, &str)]) -> io::Result<()> {
        let mut folder = fs::DirBuilder::new();
        folder.mode(0o700);
        if let Some(above) = Path::new(path).parent() {
            folder.recursive(true).create(above)?;
        }
        folder.recursive(false).create(path)?;
        for (name, text) in files {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(Path::new(path).join(name))?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
        }
        fs::File::open(path)?.sync_all()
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

    fn age(&mut self, program: &str, args: &[&str], input: &str) -> io::Result<Answer> {
        told(Command::new(program).args(args), input)
    }

    fn unseal(&mut self, path: &str, line: &str) -> io::Result<Option<Vec<u8>>> {
        let mut age = Command::new("age");
        let answer = piped(
            age.args(["-d", "-i", "-", path]),
            format!("{line}\n").as_bytes(),
        )?;
        Ok(answer.ok.then_some(answer.out))
    }

    fn resolves(&mut self, host: &str) -> io::Result<bool> {
        match (host, 443).to_socket_addrs() {
            Ok(mut found) => Ok(found.next().is_some()),
            Err(e) if NO_ADDRESS.iter().any(|said| e.to_string().ends_with(said)) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn curl(&mut self, config: &str) -> io::Result<Answer> {
        // `-q`, or a configuration in the home folder could log what is sent
        told(Command::new("curl").args(["-q", "--config", "-"]), config)
    }

    fn build(&mut self) -> io::Result<bool> {
        Ok(Command::new("just").arg("worker").status()?.success())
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
            let answer = told(Command::new("git").args(args), "").ok()?;
            answer.ok.then(|| answer.out.trim().to_owned())
        };
        let commit = git(&["rev-parse", "HEAD"])?;
        let changed = git(&["status", "--porcelain", "--untracked-files=no"])?;
        let mark = if changed.is_empty() { "" } else { "-changed" };
        Some(format!("{commit}{mark}"))
    }

    fn wrangler(
        &mut self,
        account: Option<&str>,
        args: &[&str],
        input: &str,
    ) -> io::Result<Answer> {
        told(&mut wrangling(account, args), input)
    }

    fn object(&mut self, account: &str, args: &[&str], input: &[u8]) -> io::Result<Raw> {
        piped(&mut wrangling(Some(account), args), input)
    }

    fn now(&mut self) -> UnixTime {
        let since = SystemTime::now().duration_since(UNIX_EPOCH);
        UnixTime::new(since.map(|time| time.as_secs()).unwrap_or_default())
    }

    fn wait(&mut self, secs: u64) {
        thread::sleep(Duration::from_secs(secs));
    }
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

pub fn command(args: impl IntoIterator<Item = String>) -> ExitCode {
    let mut args = args.into_iter();
    let target = released(&mut Own).and_then(|release| match release {
        Some(_) => unpacked(),
        None => Ok(env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "target".to_owned())),
    });
    let target = match target {
        Ok(target) => target,
        Err(stopped) => {
            let _ = writeln!(io::stderr(), "ident: {stopped}");
            return ExitCode::FAILURE;
        }
    };
    let done = match args.next().as_deref() {
        Some("deploy") => Asked::parse(args)
            .map(|asked| deploy(&mut Own, &target, &asked))
            .map_err(|wrong| format!("{wrong}\n{USAGE}")),
        Some(name @ ("backup" | "link" | "replace-key" | "rotate")) => Operation::parse(name, args)
            .map(|asked| operate::operate(&mut Own, &target, &asked))
            .map_err(|wrong| format!("{wrong}\n{}", operate::USAGE)),
        Some("restore") => restore::parse(args)
            .map(|(asked, from)| restore::restore(&mut Own, &target, &asked, &from))
            .map_err(|wrong| format!("{wrong}\n{}", restore::USAGE)),
        _ => Err(format!(
            "the commands are deploy, backup, restore, link, replace-key and rotate\n{USAGE}\n{}\n{}",
            restore::USAGE,
            operate::USAGE
        )),
    };
    match done {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(stopped)) => {
            let _ = writeln!(io::stderr(), "\nident: {stopped}");
            ExitCode::FAILURE
        }
        Err(wrong) => {
            let _ = writeln!(io::stderr(), "ident: {wrong}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::{env, fs, io, process};

    use super::{Machine as _, Own};

    #[test]
    #[expect(clippy::disallowed_methods, reason = "the test looks at the files")]
    fn what_is_written_is_its_owners_alone_and_is_never_written_over() -> io::Result<()> {
        let folder = env::temp_dir().join(format!("ident-machine-{}", process::id()));
        let at = |name: &str| format!("{}/{name}", folder.display());
        let [keys, other, copy] = ["id.example.org", "other", "copy"].map(at);
        let file = format!("{keys}/keys-1.age");
        Own.create(&keys, &[("keys-1.age", "first")])?;
        Own.create(&other, &[("keys-1.age", "second")])?;
        Own.reserve(&copy)?;
        let mode = |path: &str| fs::metadata(path).map(|held| held.permissions().mode() & 0o777);
        let modes = [mode(&keys)?, mode(&file)?, mode(&copy)?];
        let again = [
            Own.create(&keys, &[("keys-1.age", "second")]),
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
