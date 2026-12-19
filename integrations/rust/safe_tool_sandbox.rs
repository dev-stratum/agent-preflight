use std::collections::BTreeSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxError {
    EmptyArgument,
    ToolNotAllowed(String),
    PathEscapesRoot,
    ShellMetacharRejected,
    UnboundedBudget,
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyArgument => write!(f, "argument must not be empty"),
            Self::ToolNotAllowed(name) => write!(f, "tool not allowlisted: {name}"),
            Self::PathEscapesRoot => write!(f, "target escapes configured workspace root"),
            Self::ShellMetacharRejected => write!(f, "shell metacharacters are not allowed"),
            Self::UnboundedBudget => write!(f, "iteration budget must stay within 1..=32"),
        }
    }
}

pub struct ToolSandbox {
    workspace_root: PathBuf,
    allowed_tools: BTreeSet<String>,
    max_turns: u32,
}

impl ToolSandbox {
    pub fn new(root: PathBuf, tools: &[&str], max_turns: u32) -> Result<Self, SandboxError> {
        if max_turns == 0 || max_turns > 32 {
            return Err(SandboxError::UnboundedBudget);
        }
        let allowed_tools = tools.iter().map(|item| (*item).to_string()).collect();
        Ok(Self {
            workspace_root: root,
            allowed_tools,
            max_turns,
        })
    }

    pub fn max_turns(&self) -> u32 {
        self.max_turns
    }

    pub fn authorize_tool(&self, tool_name: &str) -> Result<(), SandboxError> {
        if !self.allowed_tools.contains(tool_name) {
            return Err(SandboxError::ToolNotAllowed(tool_name.to_string()));
        }
        Ok(())
    }

    pub fn resolve_contained_path(&self, rel_entry: &Path) -> Result<PathBuf, SandboxError> {
        if rel_entry.is_absolute() {
            return Err(SandboxError::PathEscapesRoot);
        }
        let mut clean = PathBuf::new();
        for part in rel_entry.components() {
            match part {
                Component::Normal(seg) => clean.push(seg),
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SandboxError::PathEscapesRoot);
                }
            }
        }
        Ok(self.workspace_root.join(clean))
    }

    pub fn validate_plain_arg(&self, candidate: &str) -> Result<String, SandboxError> {
        if candidate.is_empty() {
            return Err(SandboxError::EmptyArgument);
        }
        const BLOCKED: &[char] = &[';', '|', '&', '`', '$', '\n', '\r'];
        if candidate.chars().any(|ch| BLOCKED.contains(&ch)) {
            return Err(SandboxError::ShellMetacharRejected);
        }
        Ok(candidate.to_string())
    }
}
