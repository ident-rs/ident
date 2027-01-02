//! Local `apps.json` and optional directory group→VLAN map inspection, validation, and atomic writes.
//!
//! Validation delegates to `ident-host`'s real `apps.json` parser (`validate_clients` / `misread`)
//! and additionally refuses empty `"groups": []` and `"groups": "everybody"` on any client entry.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;

use ident_host::{MAX_LIST_BYTES, misread, validate_clients};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::{Error, ErrorKind};

const MAX_DIR_CONFIG_BYTES: usize = 65_536;

/// Summary of a validated `apps.json` file (no secrets exposed).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppsInspection {
    pub valid: bool,
    pub client_count: usize,
    pub machine_count: usize,
    pub resource_count: usize,
    pub clients: Vec<ClientSummary>,
    pub machines: Vec<MachineSummary>,
    pub resources: Vec<ResourceSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory_group_vlans: Option<BTreeMap<String, u16>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ClientSummary {
    pub client_id: String,
    pub groups: Option<Vec<String>>,
    pub groups_policy: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MachineSummary {
    pub client_id: String,
    pub resources: Vec<GrantedScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantedScope {
    pub resource: String,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ResourceSummary {
    pub resource: String,
    pub scope: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AppChangePlan {
    pub valid: bool,
    pub changed: bool,
    pub wrote: bool,
    pub diff: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
}

#[derive(Deserialize)]
struct RawAppsFile {
    #[serde(default)]
    clients: Vec<RawClientEntry>,
    #[serde(default)]
    machines: Vec<RawMachineEntry>,
    #[serde(default)]
    resources: Vec<RawResourceEntry>,
}

#[derive(Deserialize)]
struct RawClientEntry {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    groups: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct RawMachineEntry {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    resources: Vec<GrantedScope>,
}

#[derive(Deserialize)]
struct RawResourceEntry {
    resource: String,
    scope: String,
}

#[derive(Deserialize)]
struct WrappedVlans {
    group_vlans: BTreeMap<String, u64>,
}

/// Validates proposed `apps.json` content using `ident-host`'s real parser plus MCP policy rules.
pub fn validate_apps_json(
    text: &str,
    issuer: &str,
    refuse_empty_groups: bool,
) -> Result<AppsInspection, Vec<String>> {
    let mut errors = Vec::new();
    if let Err(err) = validate_clients(text, issuer) {
        let detail = misread(text).unwrap_or_else(|| format!("{err:?}"));
        errors.push(format!("apps.json rejected by ident-host: {detail}"));
    }

    let parsed: RawAppsFile = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            if errors.is_empty() {
                errors.push(format!("invalid JSON: {e}"));
            }
            return Err(errors);
        }
    };

    let mut clients = Vec::new();
    for (idx, item) in parsed.clients.iter().enumerate() {
        let client_id = item
            .client_id
            .clone()
            .unwrap_or_else(|| "<unknown>".to_owned());
        match item.groups.as_deref() {
            None => {
                if refuse_empty_groups {
                    errors.push(format!(
                        "client[{idx}] ({client_id}): missing \"groups\" list is refused"
                    ));
                }
                clients.push(ClientSummary {
                    client_id,
                    groups: Some(Vec::new()),
                    groups_policy: "missing".to_owned(),
                });
            }
            Some(raw) => {
                let trimmed = raw.get().trim();
                if let Ok(word) = serde_json::from_str::<String>(trimmed) {
                    if word == "everybody" {
                        errors.push(format!(
                            "client[{idx}] ({client_id}): \"groups\": \"everybody\" is refused"
                        ));
                        clients.push(ClientSummary {
                            client_id,
                            groups: None,
                            groups_policy: "everybody".to_owned(),
                        });
                    } else {
                        errors.push(format!(
                            "client[{idx}] ({client_id}): invalid \"groups\" value"
                        ));
                        clients.push(ClientSummary {
                            client_id,
                            groups: None,
                            groups_policy: "invalid".to_owned(),
                        });
                    }
                } else if let Ok(names) = serde_json::from_str::<Vec<String>>(trimmed) {
                    if names.is_empty() {
                        if refuse_empty_groups {
                            errors.push(format!(
                                "client[{idx}] ({client_id}): empty \"groups\" list is refused"
                            ));
                        }
                        clients.push(ClientSummary {
                            client_id,
                            groups: Some(Vec::new()),
                            groups_policy: "empty".to_owned(),
                        });
                    } else {
                        clients.push(ClientSummary {
                            client_id,
                            groups: Some(names),
                            groups_policy: "groups".to_owned(),
                        });
                    }
                } else {
                    errors.push(format!(
                        "client[{idx}] ({client_id}): invalid \"groups\" value"
                    ));
                    clients.push(ClientSummary {
                        client_id,
                        groups: None,
                        groups_policy: "invalid".to_owned(),
                    });
                }
            }
        }
    }

    let machines: Vec<MachineSummary> = parsed
        .machines
        .into_iter()
        .map(|m| MachineSummary {
            client_id: m.client_id.unwrap_or_else(|| "<unknown>".to_owned()),
            resources: m.resources,
        })
        .collect();

    let resources: Vec<ResourceSummary> = parsed
        .resources
        .into_iter()
        .map(|r| ResourceSummary {
            resource: r.resource,
            scope: r.scope,
        })
        .collect();

    if !errors.is_empty() {
        return Err(errors);
    }

    Ok(AppsInspection {
        valid: true,
        client_count: clients.len(),
        machine_count: machines.len(),
        resource_count: resources.len(),
        clients,
        machines,
        resources,
        directory_group_vlans: None,
        errors: Vec::new(),
    })
}

/// Reads and inspects the configured local `apps.json` and optional directory VLAN map.
pub fn inspect_configured(
    apps_path: &Path,
    directory_config_path: Option<&Path>,
    issuer: &str,
) -> Result<AppsInspection, Error> {
    let text = read_bounded(apps_path, MAX_LIST_BYTES)?;
    let mut report = match validate_apps_json(&text, issuer, false) {
        Ok(ok) => ok,
        Err(errors) => AppsInspection {
            valid: false,
            client_count: 0,
            machine_count: 0,
            resource_count: 0,
            clients: Vec::new(),
            machines: Vec::new(),
            resources: Vec::new(),
            directory_group_vlans: None,
            errors,
        },
    };

    if let Some(dir_path) = directory_config_path {
        let dir_text = read_bounded(dir_path, MAX_DIR_CONFIG_BYTES)?;
        match parse_group_vlans(&dir_text) {
            Ok(vlans) => report.directory_group_vlans = Some(vlans),
            Err(err) => {
                report.valid = false;
                report.errors.push(format!("directory config: {err}"));
            }
        }
    }
    Ok(report)
}

fn parse_group_vlans(text: &str) -> Result<BTreeMap<String, u16>, String> {
    let map = if let Ok(wrapped) = serde_json::from_str::<WrappedVlans>(text) {
        wrapped.group_vlans
    } else {
        serde_json::from_str::<BTreeMap<String, u64>>(text)
            .map_err(|e| format!("invalid group VLAN map JSON: {e}"))?
    };
    let mut out = BTreeMap::new();
    for (group, raw) in map {
        let vlan = u16::try_from(raw)
            .ok()
            .filter(|v| (1..=4094).contains(v))
            .ok_or_else(|| format!("group '{group}' VLAN {raw} out of range 1..=4094"))?;
        out.insert(group, vlan);
    }
    Ok(out)
}

/// Computes a deterministic line-based diff between `before` and `after`.
pub fn line_diff(before: &str, after: &str) -> String {
    if before == after {
        return String::new();
    }
    let old_lines: Vec<&str> = before.lines().collect();
    let new_lines: Vec<&str> = after.lines().collect();
    let mut out = String::from("--- apps.json (current)\n+++ apps.json (proposed)\n");
    let max = old_lines.len().max(new_lines.len());
    for i in 0..max {
        match (old_lines.get(i), new_lines.get(i)) {
            (Some(a), Some(b)) if a == b => {
                out.push(' ');
                out.push_str(a);
                out.push('\n');
            }
            (Some(a), Some(b)) => {
                out.push('-');
                out.push_str(a);
                out.push('\n');
                out.push('+');
                out.push_str(b);
                out.push('\n');
            }
            (Some(a), None) => {
                out.push('-');
                out.push_str(a);
                out.push('\n');
            }
            (None, Some(b)) => {
                out.push('+');
                out.push_str(b);
                out.push('\n');
            }
            (None, None) => break,
        }
    }
    out
}

/// Validates a proposed `apps.json`, computes diff against configured `apps_path`, and writes
/// atomically (`0600` temp + `sync_all` + `rename`) ONLY when `write == true`.
pub fn plan_or_write_app_change(
    apps_path: &Path,
    issuer: &str,
    proposed: &str,
    write: bool,
) -> Result<AppChangePlan, Error> {
    if proposed.len() > MAX_LIST_BYTES {
        return Err(Error::new(
            ErrorKind::TooLarge,
            "proposed apps.json exceeds MAX_LIST_BYTES",
        ));
    }
    if let Err(errors) = validate_apps_json(proposed, issuer, true) {
        return Ok(AppChangePlan {
            valid: false,
            changed: false,
            wrote: false,
            diff: String::new(),
            errors,
        });
    }

    let current = match read_bounded(apps_path, MAX_LIST_BYTES) {
        Ok(s) => s,
        Err(err) if err.kind() == ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err),
    };
    let changed = current != proposed;
    let diff = line_diff(&current, proposed);

    let mut wrote = false;
    if write && changed {
        atomic_write_0600(apps_path, proposed.as_bytes())?;
        wrote = true;
    }

    Ok(AppChangePlan {
        valid: true,
        changed,
        wrote,
        diff,
        errors: Vec::new(),
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "shell reads configured local JSON file within size limit"
)]
fn read_bounded(path: &Path, max_bytes: usize) -> Result<String, Error> {
    let bytes = fs::read(path).map_err(|e| {
        let kind = if e.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Io
        };
        Error::new(kind, format!("cannot read file: {e}"))
    })?;
    if bytes.len() > max_bytes {
        return Err(Error::new(ErrorKind::TooLarge, "file exceeds size limit"));
    }
    String::from_utf8(bytes)
        .map_err(|_| Error::new(ErrorKind::Malformed, "file is not valid UTF-8"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "native MCP shell generates random suffix for atomic temp file name"
)]
fn random_hex_suffix() -> Result<String, Error> {
    let mut raw = [0u8; 8];
    getrandom::fill(&mut raw)
        .map_err(|_| Error::new(ErrorKind::Io, "failed to generate temp file suffix"))?;
    let mut out = String::with_capacity(16);
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

#[expect(
    clippy::disallowed_methods,
    reason = "shell persists validated apps.json atomically via unique 0600 temp file + sync_all + rename"
)]
pub fn atomic_write_0600(path: &Path, contents: &[u8]) -> Result<(), Error> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.as_os_str().is_empty() && parent != Path::new(".") {
        fs::create_dir_all(parent)
            .map_err(|e| Error::new(ErrorKind::Io, format!("cannot create parent dir: {e}")))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::new(ErrorKind::Validation, "invalid destination file name"))?;
    let suffix = random_hex_suffix()?;
    let tmp = parent.join(format!(".{file_name}.tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file: File = opts
        .open(&tmp)
        .map_err(|e| Error::new(ErrorKind::Io, format!("cannot create temp file: {e}")))?;
    let write_res = (|| -> Result<(), Error> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    Error::new(ErrorKind::Io, format!("cannot set temp file mode: {e}"))
                })?;
        }
        file.write_all(contents)
            .map_err(|e| Error::new(ErrorKind::Io, format!("cannot write temp file: {e}")))?;
        file.sync_all()
            .map_err(|e| Error::new(ErrorKind::Io, format!("cannot sync temp file: {e}")))?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            ErrorKind::Io,
            format!("cannot rename temp file: {e}"),
        ));
    }
    Ok(())
}
