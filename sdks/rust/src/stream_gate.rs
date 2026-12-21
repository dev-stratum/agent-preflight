//! Fail-closed streaming tool-call gate for Rust (zero dependencies).

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallDraft {
    pub call_id: String,
    pub name: String,
    pub raw_json_args: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamError {
    BufferExceeded,
    MissingTerminal,
    MissingToolName(String),
    InvalidJsonObject(String),
}

pub struct StreamToolCallGate {
    max_bytes: usize,
    buffered_bytes: usize,
    seen_terminal: bool,
    slots: BTreeMap<String, (String, String)>,
}

fn is_balanced_json_object(raw: &str) -> bool {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return false;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_str {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    !in_str && depth == 0
}

impl StreamToolCallGate {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes: if max_bytes == 0 { 1_048_576 } else { max_bytes },
            buffered_bytes: 0,
            seen_terminal: false,
            slots: BTreeMap::new(),
        }
    }

    pub fn register_tool(&mut self, call_id: &str, tool_name: &str) {
        let entry = self
            .slots
            .entry(call_id.to_string())
            .or_insert_with(|| (String::new(), String::new()));
        entry.0 = tool_name.to_string();
    }

    pub fn push_args_delta(&mut self, call_id: &str, delta: &str) -> Result<(), StreamError> {
        self.buffered_bytes = self.buffered_bytes.saturating_add(delta.len());
        if self.buffered_bytes > self.max_bytes {
            return Err(StreamError::BufferExceeded);
        }
        let entry = self
            .slots
            .entry(call_id.to_string())
            .or_insert_with(|| (String::new(), String::new()));
        entry.1.push_str(delta);
        Ok(())
    }

    pub fn mark_terminal(&mut self) {
        self.seen_terminal = true;
    }

    pub fn finalize(&self) -> Result<Vec<ToolCallDraft>, StreamError> {
        if !self.seen_terminal {
            return Err(StreamError::MissingTerminal);
        }
        let mut out = Vec::with_capacity(self.slots.len());
        for (call_id, (tool_name, raw_args)) in &self.slots {
            if tool_name.trim().is_empty() {
                return Err(StreamError::MissingToolName(call_id.clone()));
            }
            let normalized = if raw_args.trim().is_empty() { "{}" } else { raw_args.as_str() };
            if !is_balanced_json_object(normalized) {
                return Err(StreamError::InvalidJsonObject(tool_name.clone()));
            }
            out.push(ToolCallDraft {
                call_id: call_id.clone(),
                name: tool_name.clone(),
                raw_json_args: normalized.to_string(),
            });
        }
        Ok(out)
    }
}
