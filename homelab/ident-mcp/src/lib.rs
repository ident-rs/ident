//! Scoped stdio JSON-RPC 2.0 MCP server for `ident`.
//!
//! Default mode is strictly read/validate/plan. Group and membership mutations
//! require both explicit server configuration (`allow_groups_write = true`), a
//! machine token explicitly issued the `groups:write` scope, and `confirm = true`
//! on the tool call.

pub mod apps;
pub mod client;
pub mod config;
pub mod server;

use std::fmt;

pub use config::Config;
pub use server::{McpServer, run_stdio};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Config,
    Io,
    NotFound,
    Tls,
    Auth,
    Forbidden,
    Http,
    Validation,
    Malformed,
    TooLarge,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    detail: String,
}

impl Error {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for Error {}
