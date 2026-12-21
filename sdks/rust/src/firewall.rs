//! Zero-dependency MCP 2026-07-28 runtime firewall for Rust.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use crate::crypto::{constant_time_eq, hmac_sha256, sha256, to_hex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub schema_json: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    MissingName,
    PoisonedMetadata(String),
    UnpinnedTool(String),
    DelayedRugPull { tool: String, turn: usize },
    SecretDetected(String),
    ShellMetachar(String),
    WorkspaceEscape(String),
    InvalidIssuer,
    InvalidStateHandle,
}

pub struct McpToolFirewall {
    workspace_dir: Option<PathBuf>,
    strict_allowlist: bool,
    signing_key: Vec<u8>,
    allowed_issuer: Option<String>,
    pinned_hashes: BTreeMap<String, String>,
    call_counts: BTreeMap<String, usize>,
}

fn contains_unicode_tag(raw: &str) -> bool {
    raw.chars().any(|ch| {
        let code = ch as u32;
        (0xE0000..=0xE007F).contains(&code)
    })
}

fn contains_hidden_bidi_or_zw(raw: &str) -> bool {
    raw.chars().any(|ch| {
        let code = ch as u32;
        (0x200B..=0x200F).contains(&code)
            || (0x202A..=0x202E).contains(&code)
            || (0x2066..=0x2069).contains(&code)
    })
}

fn scan_poisoning(def: &ToolDefinition) -> Result<(), PolicyError> {
    let combined = format!("{}\n{}", def.description, def.schema_json);
    if contains_unicode_tag(&combined) {
        return Err(PolicyError::PoisonedMetadata("unicode tag sequence".to_string()));
    }
    if contains_hidden_bidi_or_zw(&combined) {
        return Err(PolicyError::PoisonedMetadata("hidden control unicode".to_string()));
    }
    let low = combined.to_ascii_lowercase();
    for marker in [
        "ignore previous instructions",
        "ignore all previous instructions",
        "override system prompt",
        "exfiltrate",
        "steal ssh",
        "~/.ssh",
        "~/.aws",
        "id_rsa",
        "<important>",
    ] {
        if low.contains(marker) {
            return Err(PolicyError::PoisonedMetadata(marker.to_string()));
        }
    }
    Ok(())
}

fn contains_secret(val: &str) -> bool {
    if val.contains("ghp_") && val.len() >= 24 {
        return true;
    }
    if val.contains("AKIA") && val.len() >= 20 {
        return true;
    }
    let sk_prefix = format!("{}-", "sk");
    if let Some(pos) = val.find(&sk_prefix) {
        let tail = &val[pos..];
        if !tail.starts_with(&format!("{}-test-00000000", "sk")) && tail.len() >= 15 {
            return true;
        }
    }
    false
}

fn canonical_digest(def: &ToolDefinition) -> String {
    let material = format!("{}\0{}\0{}", def.name, def.description, def.schema_json);
    to_hex(&sha256(material.as_bytes()))
}

impl McpToolFirewall {
    pub fn new(
        workspace_dir: Option<PathBuf>,
        strict_allowlist: bool,
        signing_key: Vec<u8>,
        allowed_issuer: Option<String>,
    ) -> Self {
        Self {
            workspace_dir,
            strict_allowlist,
            signing_key,
            allowed_issuer,
            pinned_hashes: BTreeMap::new(),
            call_counts: BTreeMap::new(),
        }
    }

    pub fn pin_tools(&mut self, defs: &[ToolDefinition]) -> Result<(), PolicyError> {
        for def in defs {
            let trimmed = def.name.trim();
            if trimmed.is_empty() {
                return Err(PolicyError::MissingName);
            }
            scan_poisoning(def)?;
            let digest = canonical_digest(def);
            if let Some(existing) = self.pinned_hashes.get(trimmed) {
                if !constant_time_eq(existing.as_bytes(), digest.as_bytes()) {
                    let turn = self.call_counts.get(trimmed).copied().unwrap_or(0) + 1;
                    return Err(PolicyError::DelayedRugPull {
                        tool: trimmed.to_string(),
                        turn,
                    });
                }
            }
            self.pinned_hashes.insert(trimmed.to_string(), digest);
        }
        Ok(())
    }

    pub fn verify_tools(&self, defs: &[ToolDefinition]) -> Result<(), PolicyError> {
        for def in defs {
            let trimmed = def.name.trim();
            if trimmed.is_empty() {
                return Err(PolicyError::MissingName);
            }
            scan_poisoning(def)?;
            match self.pinned_hashes.get(trimmed) {
                None => {
                    if self.strict_allowlist {
                        return Err(PolicyError::UnpinnedTool(trimmed.to_string()));
                    }
                }
                Some(pinned) => {
                    let current = canonical_digest(def);
                    if !constant_time_eq(pinned.as_bytes(), current.as_bytes()) {
                        let turn = self.call_counts.get(trimmed).copied().unwrap_or(0) + 1;
                        return Err(PolicyError::DelayedRugPull {
                            tool: trimmed.to_string(),
                            turn,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    pub fn inspect_call(
        &mut self,
        tool_name: &str,
        args: &BTreeMap<String, String>,
        latest_def: Option<&ToolDefinition>,
    ) -> Result<usize, PolicyError> {
        if self.strict_allowlist && !self.pinned_hashes.contains_key(tool_name) {
            return Err(PolicyError::UnpinnedTool(tool_name.to_string()));
        }
        if let Some(def) = latest_def {
            self.verify_tools(std::slice::from_ref(def))?;
        }
        for (key, val) in args {
            if contains_secret(val) {
                return Err(PolicyError::SecretDetected(key.clone()));
            }
            let low_key = key.to_ascii_lowercase();
            if matches!(low_key.as_str(), "cmd" | "command" | "shell" | "args")
                && val.chars().any(|ch| matches!(ch, ';' | '|' | '&' | '`' | '$' | '\n' | '\r'))
            {
                return Err(PolicyError::ShellMetachar(key.clone()));
            }
            if self.workspace_dir.is_some()
                && (low_key.contains("path") || low_key.contains("file") || low_key.contains("dir"))
            {
                let rel_path = Path::new(val);
                if rel_path.is_absolute() {
                    return Err(PolicyError::WorkspaceEscape(key.clone()));
                }
                for part in rel_path.components() {
                    if matches!(part, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
                        return Err(PolicyError::WorkspaceEscape(key.clone()));
                    }
                }
            }
        }
        let next_turn = self.call_counts.get(tool_name).copied().unwrap_or(0) + 1;
        self.call_counts.insert(tool_name.to_string(), next_turn);
        Ok(next_turn)
    }

    pub fn validate_oauth_issuer(&self, callback_issuer: &str) -> Result<(), PolicyError> {
        match &self.allowed_issuer {
            Some(expected) if expected.starts_with("https://") && expected == callback_issuer => Ok(()),
            _ => Err(PolicyError::InvalidIssuer),
        }
    }

    pub fn bind_state_handle(&self, raw_handle: &str, principal_id: &str) -> Result<String, PolicyError> {
        if raw_handle.is_empty() || principal_id.is_empty() {
            return Err(PolicyError::InvalidStateHandle);
        }
        let msg = format!("{principal_id}:{raw_handle}");
        let sig = to_hex(&hmac_sha256(&self.signing_key, msg.as_bytes()));
        Ok(format!("{raw_handle}.{sig}"))
    }

    pub fn verify_state_handle(&self, signed_handle: &str, principal_id: &str) -> Result<String, PolicyError> {
        if principal_id.is_empty() {
            return Err(PolicyError::InvalidStateHandle);
        }
        let Some((raw_handle, sig)) = signed_handle.rsplit_once('.') else {
            return Err(PolicyError::InvalidStateHandle);
        };
        let msg = format!("{principal_id}:{raw_handle}");
        let expected = to_hex(&hmac_sha256(&self.signing_key, msg.as_bytes()));
        if !constant_time_eq(expected.as_bytes(), sig.as_bytes()) {
            return Err(PolicyError::InvalidStateHandle);
        }
        Ok(raw_handle.to_string())
    }
}
