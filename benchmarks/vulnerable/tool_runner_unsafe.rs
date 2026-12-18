fn run_unsafe<'a>(cmd: &'a str, file_path: &'a str, url: &'a str) {
    let model = "gpt-5.3-codex";
    let parsed = parse_cfg().unwrap();
    Command::new("sh").arg("-c").arg(cmd);
    let _ = std::fs::read_to_string(file_path);
    reqwest::get(url);
    todo!("implement validator");
}
