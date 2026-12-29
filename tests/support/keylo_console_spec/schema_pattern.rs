use serde_json::Value;

pub(super) fn matches_pattern(pattern: &str, value: &Value) -> bool {
    value.as_str().is_some_and(|text| match pattern {
        "^[A-Za-z0-9_-]{16,64}$" => {
            (16..=64).contains(&text.len())
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        }
        "^[1-9][0-9]*$" => {
            text.as_bytes()
                .first()
                .is_some_and(|byte| (b'1'..=b'9').contains(byte))
                && text.bytes().all(|byte| byte.is_ascii_digit())
        }
        "^[0-9]{6}$" => text.len() == 6 && text.bytes().all(|byte| byte.is_ascii_digit()),
        "^[a-z][a-z0-9_]{0,47}$" => {
            (1..=48).contains(&text.len())
                && text.as_bytes()[0].is_ascii_lowercase()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }
        "^\"[0-9a-f]{64}\"$" => {
            text.len() == 66
                && text.starts_with('"')
                && text.ends_with('"')
                && text.as_bytes()[1..65]
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        }
        _ => panic!("unsupported schema pattern {pattern}"),
    })
}
