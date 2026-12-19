use std::process::Command;

pub fn execute_untrusted(cmd: &str) {
    let _ = Command::new(cmd).status().unwrap();
}
