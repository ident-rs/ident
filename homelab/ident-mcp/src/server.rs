//! Newline-delimited JSON-RPC 2.0 stdio MCP server exposing 5 scoped `ident` tools.
//!
//! All protocol output goes strictly to `stdout`; diagnostics go strictly to `stderr`.
//! Tool callers can never specify arbitrary filesystem paths.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::apps::{inspect_configured, plan_or_write_app_change};
use crate::client::{
    Roster, acquire_write_token, create_group, fetch_roster, remove_group, set_memberships,
    validate_group_name, validate_username,
};
use crate::config::Config;
use crate::{Error, ErrorKind};

pub const MAX_RPC_LINE_BYTES: usize = 262_144;
const PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Deserialize)]
struct RpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Box<RawValue>>,
    method: String,
    #[serde(default)]
    params: Option<Box<RawValue>>,
}

#[derive(Deserialize)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Box<RawValue>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanAppChangeArgs {
    apps_json: String,
    #[serde(default)]
    write: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GroupChangesArgs {
    #[serde(default)]
    create_groups: Vec<String>,
    #[serde(default)]
    remove_groups: Vec<String>,
    #[serde(default)]
    memberships: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    confirm: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MembershipDiff {
    pub username: String,
    pub from: Vec<String>,
    pub to: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GroupChangePlan {
    pub create_groups: Vec<String>,
    pub remove_groups: Vec<String>,
    pub membership_changes: Vec<MembershipDiff>,
    pub changed: bool,
    pub applied: bool,
}

#[derive(Serialize)]
struct RpcOk<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: &'a RawValue,
    result: T,
}

#[derive(Serialize)]
struct RpcErr<'a> {
    jsonrpc: &'static str,
    id: &'a RawValue,
    error: RpcErrBody<'a>,
}

#[derive(Serialize)]
struct RpcErrBody<'a> {
    code: i64,
    message: &'a str,
}

#[derive(Serialize)]
struct InitializeResult<'a> {
    #[serde(rename = "protocolVersion")]
    protocol_version: &'static str,
    capabilities: Capabilities,
    #[serde(rename = "serverInfo")]
    server_info: ServerInfo<'a>,
}

#[derive(Serialize)]
struct Capabilities {
    tools: EmptyObj,
}

#[derive(Serialize)]
struct EmptyObj {}

#[derive(Serialize)]
struct ServerInfo<'a> {
    name: &'static str,
    version: &'a str,
}

#[derive(Serialize)]
struct ToolDef {
    name: &'static str,
    description: &'static str,
    #[serde(rename = "inputSchema")]
    input_schema: &'static str,
}

#[derive(Serialize)]
struct ToolDefWire {
    name: &'static str,
    description: &'static str,
    #[serde(rename = "inputSchema")]
    input_schema: Box<RawValue>,
}

#[derive(Serialize)]
struct ToolsListWire {
    tools: Vec<ToolDefWire>,
}

#[derive(Serialize)]
struct TextContent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct ToolCallOk<'a> {
    content: [TextContent<'a>; 1],
    #[serde(rename = "structuredContent")]
    structured_content: &'a RawValue,
    #[serde(rename = "isError")]
    is_error: bool,
}

#[derive(Serialize)]
struct ToolCallErr<'a> {
    content: [TextContent<'a>; 1],
    #[serde(rename = "isError")]
    is_error: bool,
}

const TOOLS: &[ToolDef] = &[
    ToolDef {
        name: "ident_list_roster",
        description: "Reads the live user roster from <issuer>/api/v1/directory/roster using a directory:read machine token.",
        input_schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolDef {
        name: "ident_inspect_apps",
        description: "Reads and validates the configured local apps.json (and optional directory group-to-VLAN map) using ident-host's parser.",
        input_schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#,
    },
    ToolDef {
        name: "ident_plan_app_change",
        description: "Validates a proposed apps.json update through ident-host's parser (refusing invalid entries, empty groups, and \"groups\": \"everybody\"), returns an exact line diff, and writes atomically (0600) to the configured apps_path only when write: true.",
        input_schema: r#"{"type":"object","properties":{"apps_json":{"type":"string","description":"Proposed apps.json document text"},"write":{"type":"boolean","description":"Write atomically to configured apps_path (default false)"}},"required":["apps_json"],"additionalProperties":false}"#,
    },
    ToolDef {
        name: "ident_plan_group_changes",
        description: "Computes a dry-run diff of group creations, removals, and membership changes against the live roster without mutating anything.",
        input_schema: r#"{"type":"object","properties":{"create_groups":{"type":"array","items":{"type":"string"}},"remove_groups":{"type":"array","items":{"type":"string"}},"memberships":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}}},"additionalProperties":false}"#,
    },
    ToolDef {
        name: "ident_apply_group_changes",
        description: "Opt-in only: applies validated group and membership changes against <issuer>/api/v1/directory/{groups,memberships}. Requires confirm: true, allow_groups_write: true in server config, and a groups:write machine token.",
        input_schema: r#"{"type":"object","properties":{"create_groups":{"type":"array","items":{"type":"string"}},"remove_groups":{"type":"array","items":{"type":"string"}},"memberships":{"type":"object","additionalProperties":{"type":"array","items":{"type":"string"}}},"confirm":{"type":"boolean","description":"Must be true to apply mutations"}},"required":["confirm"],"additionalProperties":false}"#,
    },
];

/// Computes an exact dry-run plan against a live roster snapshot.
pub fn compute_group_plan(
    roster: &Roster,
    create_groups: &[String],
    remove_groups: &[String],
    memberships: &BTreeMap<String, Vec<String>>,
) -> Result<GroupChangePlan, Error> {
    let mut existing_groups: BTreeSet<String> = BTreeSet::new();
    let mut user_map: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for u in &roster.users {
        for g in &u.groups {
            existing_groups.insert(g.clone());
        }
        let mut sorted = u.groups.clone();
        sorted.sort();
        sorted.dedup();
        user_map.insert(u.username.as_str(), sorted);
    }

    let mut to_create = Vec::new();
    for g in create_groups {
        validate_group_name(g)?;
        if !existing_groups.contains(g) && !to_create.contains(g) {
            to_create.push(g.clone());
        }
    }
    to_create.sort();

    let mut to_remove = Vec::new();
    for g in remove_groups {
        validate_group_name(g)?;
        if !to_remove.contains(g) {
            to_remove.push(g.clone());
        }
    }
    to_remove.sort();

    let mut membership_changes = Vec::new();
    for (username, desired_raw) in memberships {
        validate_username(username)?;
        let Some(current) = user_map.get(username.as_str()) else {
            return Err(Error::new(
                ErrorKind::Validation,
                format!("unknown user in roster: {username}"),
            ));
        };
        for g in desired_raw {
            validate_group_name(g)?;
        }
        let mut desired = desired_raw.clone();
        desired.sort();
        desired.dedup();
        if &desired != current {
            membership_changes.push(MembershipDiff {
                username: username.clone(),
                from: current.clone(),
                to: desired,
            });
        }
    }

    let changed = !to_create.is_empty() || !to_remove.is_empty() || !membership_changes.is_empty();
    Ok(GroupChangePlan {
        create_groups: to_create,
        remove_groups: to_remove,
        membership_changes,
        changed,
        applied: false,
    })
}

/// Stateful MCP server wrapper holding the immutable [`Config`].
pub struct McpServer {
    config: Config,
}

impl McpServer {
    pub const fn new(config: Config) -> Self {
        Self { config }
    }

    /// Handles a single JSON-RPC 2.0 request line, returning `Some(response_json)` for requests
    /// or `None` for notifications.
    pub fn handle_line(&self, line: &str) -> Option<String> {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return None;
        }
        if trimmed.len() > MAX_RPC_LINE_BYTES {
            return Some(rpc_error_null(-32600, "request line too large"));
        }
        let req: RpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(_) => return Some(rpc_error_null(-32700, "parse error")),
        };
        if req.jsonrpc != "2.0" {
            return Some(match req.id.as_deref() {
                Some(id) => rpc_error(id, -32600, "unsupported jsonrpc version"),
                None => rpc_error_null(-32600, "unsupported jsonrpc version"),
            });
        }
        // Notifications have no id and produce no reply.
        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => rpc_ok(
                &id,
                InitializeResult {
                    protocol_version: PROTOCOL_VERSION,
                    capabilities: Capabilities { tools: EmptyObj {} },
                    server_info: ServerInfo {
                        name: "ident-mcp",
                        version: env!("CARGO_PKG_VERSION"),
                    },
                },
            ),
            "ping" => rpc_ok(&id, EmptyObj {}),
            "tools/list" => {
                let tools: Vec<ToolDefWire> = TOOLS
                    .iter()
                    .filter_map(|t| {
                        Some(ToolDefWire {
                            name: t.name,
                            description: t.description,
                            input_schema: RawValue::from_string(t.input_schema.to_owned()).ok()?,
                        })
                    })
                    .collect();
                rpc_ok(&id, ToolsListWire { tools })
            }
            "tools/call" => self.handle_tool_call(&id, req.params.as_deref()),
            _ => rpc_error(&id, -32601, "method not found"),
        };
        Some(response)
    }

    fn handle_tool_call(&self, id: &RawValue, params: Option<&RawValue>) -> String {
        let Some(raw_params) = params else {
            return rpc_error(id, -32602, "missing params");
        };
        let Ok(call) = serde_json::from_str::<ToolCallParams>(raw_params.get()) else {
            return rpc_error(id, -32602, "invalid tool call params");
        };
        let args_str = call.arguments.as_deref().map_or("{}", RawValue::get);

        let result = match call.name.as_str() {
            "ident_list_roster" => self.tool_list_roster(),
            "ident_inspect_apps" => self.tool_inspect_apps(),
            "ident_plan_app_change" => self.tool_plan_app_change(args_str),
            "ident_plan_group_changes" => self.tool_plan_group_changes(args_str),
            "ident_apply_group_changes" => self.tool_apply_group_changes(args_str),
            _ => return rpc_error(id, -32602, "unknown tool"),
        };

        match result {
            Ok(payload_json) => match RawValue::from_string(payload_json.clone()) {
                Ok(raw) => rpc_ok(
                    id,
                    ToolCallOk {
                        content: [TextContent {
                            kind: "text",
                            text: &payload_json,
                        }],
                        structured_content: &raw,
                        is_error: false,
                    },
                ),
                Err(_) => rpc_error(id, -32603, "internal serialization error"),
            },
            Err(err) => rpc_ok(
                id,
                ToolCallErr {
                    content: [TextContent {
                        kind: "text",
                        text: err.detail(),
                    }],
                    is_error: true,
                },
            ),
        }
    }

    fn tool_list_roster(&self) -> Result<String, Error> {
        let roster = fetch_roster(&self.config)?;
        serde_json::to_string(&roster)
            .map_err(|_| Error::new(ErrorKind::Malformed, "failed to serialize roster"))
    }

    fn tool_inspect_apps(&self) -> Result<String, Error> {
        let inspection = inspect_configured(
            &self.config.apps_path,
            self.config.directory_config_path.as_deref(),
            &self.config.issuer,
        )?;
        serde_json::to_string(&inspection)
            .map_err(|_| Error::new(ErrorKind::Malformed, "failed to serialize inspection"))
    }

    fn tool_plan_app_change(&self, args_json: &str) -> Result<String, Error> {
        let parsed: PlanAppChangeArgs = serde_json::from_str(args_json)
            .map_err(|e| Error::new(ErrorKind::Validation, format!("invalid arguments: {e}")))?;
        let plan = plan_or_write_app_change(
            &self.config.apps_path,
            &self.config.issuer,
            &parsed.apps_json,
            parsed.write,
        )?;
        serde_json::to_string(&plan)
            .map_err(|_| Error::new(ErrorKind::Malformed, "failed to serialize plan"))
    }

    fn tool_plan_group_changes(&self, args_json: &str) -> Result<String, Error> {
        let parsed: GroupChangesArgs = serde_json::from_str(args_json)
            .map_err(|e| Error::new(ErrorKind::Validation, format!("invalid arguments: {e}")))?;
        let roster = fetch_roster(&self.config)?;
        let plan = compute_group_plan(
            &roster,
            &parsed.create_groups,
            &parsed.remove_groups,
            &parsed.memberships,
        )?;
        serde_json::to_string(&plan)
            .map_err(|_| Error::new(ErrorKind::Malformed, "failed to serialize group plan"))
    }

    fn tool_apply_group_changes(&self, args_json: &str) -> Result<String, Error> {
        let parsed: GroupChangesArgs = serde_json::from_str(args_json)
            .map_err(|e| Error::new(ErrorKind::Validation, format!("invalid arguments: {e}")))?;
        if !parsed.confirm {
            return Err(Error::new(
                ErrorKind::Validation,
                "ident_apply_group_changes requires confirm: true",
            ));
        }
        // Fail closed before touching the network if groups:write is not enabled locally.
        if !self.config.allow_groups_write {
            return Err(Error::new(
                ErrorKind::Forbidden,
                "groups:write is disabled in ident-mcp configuration",
            ));
        }
        let roster = fetch_roster(&self.config)?;
        let mut plan = compute_group_plan(
            &roster,
            &parsed.create_groups,
            &parsed.remove_groups,
            &parsed.memberships,
        )?;
        let token = acquire_write_token(&self.config)?;
        for name in &plan.create_groups {
            create_group(&self.config, token.as_str(), name)?;
        }
        for change in &plan.membership_changes {
            set_memberships(&self.config, token.as_str(), &change.username, &change.to)?;
        }
        for name in &plan.remove_groups {
            remove_group(&self.config, token.as_str(), name)?;
        }
        plan.applied = true;
        serde_json::to_string(&plan)
            .map_err(|_| Error::new(ErrorKind::Malformed, "failed to serialize applied plan"))
    }
}

fn rpc_ok<T: Serialize>(id: &RawValue, result: T) -> String {
    serde_json::to_string(&RpcOk {
        jsonrpc: "2.0",
        id,
        result,
    })
    .unwrap_or_else(|_| rpc_error_null(-32603, "serialization failed"))
}

fn rpc_error(id: &RawValue, code: i64, message: &str) -> String {
    serde_json::to_string(&RpcErr {
        jsonrpc: "2.0",
        id,
        error: RpcErrBody { code, message },
    })
    .unwrap_or_else(|_| {
        r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#
            .to_owned()
    })
}

fn rpc_error_null(code: i64, message: &str) -> String {
    match RawValue::from_string("null".to_owned()) {
        Ok(id) => rpc_error(&id, code, message),
        Err(_) => {
            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"serialization failed"}}"#
                .to_owned()
        }
    }
}

/// Runs the bounded newline-delimited JSON-RPC 2.0 loop over `reader` and `writer`.
pub fn run_stdio<R: BufRead, W: Write>(
    server: &McpServer,
    mut reader: R,
    mut writer: W,
) -> Result<(), Error> {
    let mut buf = Vec::new();
    loop {
        buf.clear();
        let read = read_bounded_line(&mut reader, &mut buf, MAX_RPC_LINE_BYTES.saturating_add(1))?;
        if read == 0 {
            break;
        }
        let trimmed_len = buf
            .strip_suffix(b"\n")
            .unwrap_or(&buf)
            .strip_suffix(b"\r")
            .unwrap_or(buf.strip_suffix(b"\n").unwrap_or(&buf))
            .len();
        if read > buf.len() || trimmed_len > MAX_RPC_LINE_BYTES {
            let err = rpc_error_null(-32600, "request line too large");
            writeln!(writer, "{err}")
                .map_err(|e| Error::new(ErrorKind::Io, format!("stdout write failed: {e}")))?;
            writer
                .flush()
                .map_err(|e| Error::new(ErrorKind::Io, format!("stdout flush failed: {e}")))?;
            continue;
        }
        let line = match core::str::from_utf8(&buf) {
            Ok(s) => s,
            Err(_) => {
                let err = rpc_error_null(-32700, "invalid UTF-8");
                writeln!(writer, "{err}")
                    .map_err(|e| Error::new(ErrorKind::Io, format!("stdout write failed: {e}")))?;
                writer
                    .flush()
                    .map_err(|e| Error::new(ErrorKind::Io, format!("stdout flush failed: {e}")))?;
                continue;
            }
        };
        if let Some(reply) = server.handle_line(line) {
            writeln!(writer, "{reply}")
                .map_err(|e| Error::new(ErrorKind::Io, format!("stdout write failed: {e}")))?;
            writer
                .flush()
                .map_err(|e| Error::new(ErrorKind::Io, format!("stdout flush failed: {e}")))?;
        }
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> Result<usize, Error> {
    let mut total = 0usize;
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|e| Error::new(ErrorKind::Io, format!("stdin read failed: {e}")))?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(pos) = avail.iter().position(|b| *b == b'\n') {
            let take = pos.saturating_add(1);
            if out.len() < max_bytes {
                let keep = take.min(max_bytes.saturating_sub(out.len()));
                if let Some(slice) = avail.get(..keep) {
                    out.extend_from_slice(slice);
                }
            }
            reader.consume(take);
            return Ok(total.saturating_add(take));
        }
        let len = avail.len();
        if out.len() < max_bytes {
            let keep = len.min(max_bytes.saturating_sub(out.len()));
            if let Some(slice) = avail.get(..keep) {
                out.extend_from_slice(slice);
            }
        }
        reader.consume(len);
        total = total.saturating_add(len);
    }
}
