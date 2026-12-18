//! Reference Rust MCP tool sandbox and bounded AI HTTP configuration.
//! Audited with zero findings by agent-preflight.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct AgentClientConfig {
    pub model: &'static str,
    pub reasoning_effort: &'static str,
    pub max_output_tokens: u32,
    pub max_input_tokens: u32,
    pub request_timeout: Duration,
}

impl Default for AgentClientConfig {
    fn default() -> Self {
        Self {
            model: "gpt-6.2-astra",
            reasoning_effort: "low",
            max_output_tokens: 2048,
            max_input_tokens: 128_000,
            request_timeout: Duration::from_secs(15),
        }
    }
}

pub fn resolve_confined_path(workspace_root: &Path, relative_entry: &str) -> Result<PathBuf, String> {
    if relative_entry.contains("..") {
        return Err("parent directory traversal is blocked".to_string());
    }
    let canonical_root = workspace_root
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize root: {err}"))?;
    let candidate = canonical_root.join(relative_entry);
    let canonical_target = candidate
        .canonicalize()
        .map_err(|err| format!("failed to canonicalize target: {err}"))?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err("resolved path escaped workspace boundary".to_string());
    }
    Ok(canonical_target)
}

pub fn read_confined_document(workspace_root: &Path, relative_entry: &str) -> Result<String, String> {
    let target = resolve_confined_path(workspace_root, relative_entry)?;
    fs::read_to_string(target).map_err(|err| format!("failed reading file: {err}"))
}

pub fn validate_tool_argument(arg_name: &str, raw_value: &str) -> Result<(), String> {
    let forbidden = [';', '&', '|', '`', '$', '>', '<'];
    if raw_value.chars().any(|ch| forbidden.contains(&ch)) {
        return Err(format!("blocked shell metacharacter in {arg_name}"));
    }
    if raw_value.contains(".ssh") || raw_value.contains("id_rsa") {
        return Err(format!("blocked sensitive path reference in {arg_name}"));
    }
    Ok(())
}

pub fn validate_endpoint_host(host: &str) -> Result<&'static str, String> {
    match host {
        "api.example.com" => Ok("https://api.example.com/v1/responses"),
        _ => Err(format!("unapproved endpoint host: {host}")),
    }
}
