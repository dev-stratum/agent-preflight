pub fn parse_count(raw: &str) -> Result<u32, std::num::ParseIntError> {
    raw.trim().parse::<u32>()
}

#[cfg(test)]
mod tests {
    use super::parse_count;

    #[test]
    fn parses_valid_number() {
        assert_eq!(parse_count("42").unwrap(), 42);
    }
}
