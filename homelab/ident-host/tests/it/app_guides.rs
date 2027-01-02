use crate::common;

use common::{Check, address, ok, pages, provider};
use ident_host::{Deployment, misread};
use serde::Deserialize;

const GUIDES: &str = include_str!("../../../APP-GUIDES.md");
const EXPECTED_CLIENTS: [&str; 7] = [
    "grafana",
    "immich",
    "nextcloud",
    "open-webui",
    "forgejo",
    "home-assistant",
    "oauth2-proxy",
];

const PLACEHOLDER_DIGEST: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI";
const HELLO_DIGEST: &str = "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ";

#[derive(Deserialize)]
struct Snippet {
    clients: Vec<SnippetClient>,
}

#[derive(Deserialize)]
struct SnippetClient {
    client_id: String,
    #[serde(default)]
    client_secret_sha256: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
}

fn json_blocks(markdown: &str) -> Result<Vec<String>, String> {
    let mut blocks = Vec::new();
    let mut inside = false;
    let mut current = String::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !inside && trimmed == "```json" {
            inside = true;
            current.clear();
        } else if inside && trimmed == "```" {
            inside = false;
            blocks.push(std::mem::take(&mut current));
        } else if inside {
            current.push_str(line);
            current.push('\n');
        }
    }
    if inside {
        return Err("unclosed ```json block in homelab/APP-GUIDES.md".to_owned());
    }
    Ok(blocks)
}

#[test]
fn every_apps_json_snippet_in_app_guides_parses_through_the_real_parser() -> Check {
    let blocks = json_blocks(GUIDES)?;
    assert_eq!(
        blocks.len(),
        EXPECTED_CLIENTS.len(),
        "expected one apps.json block per documented application"
    );
    let mut seen = Vec::new();
    for (idx, block) in blocks.iter().enumerate() {
        let why = misread(block);
        assert_eq!(why, None, "snippet {idx} misread: {why:?}\n{block}");
        let deployment = Deployment::new(
            address("https://id.example.org")?,
            provider()?.lifetimes(),
            pages::none()?,
        );
        ok(deployment.with_clients(block)).map_err(|e| {
            format!("snippet {idx} rejected by Deployment::with_clients: {e}\n{block}")
        })?;
        let doc: Snippet =
            serde_json::from_str(block).map_err(|e| format!("snippet {idx} invalid json: {e}"))?;
        for client in doc.clients {
            if let Some(digest) = &client.client_secret_sha256 {
                assert_ne!(
                    digest, HELLO_DIGEST,
                    "snippet {idx} ({}) must not use SHA-256(\"hello\")",
                    client.client_id
                );
                assert_eq!(
                    digest, PLACEHOLDER_DIGEST,
                    "snippet {idx} ({}) should use the non-preimage placeholder digest",
                    client.client_id
                );
            }
            assert!(
                !client.groups.is_empty(),
                "snippet {idx} ({}) has empty groups array",
                client.client_id
            );
            seen.push(client.client_id);
        }
    }
    for expected in EXPECTED_CLIENTS {
        assert!(
            seen.iter().any(|id| id == expected),
            "APP-GUIDES.md missing apps.json recipe for {expected}; saw {seen:?}"
        );
    }
    Ok(())
}
