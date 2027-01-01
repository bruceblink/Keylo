use serde_json::Value;

pub(super) fn matches_pattern(pattern: &str, value: &Value) -> bool {
    value.as_str().is_some_and(|text| match pattern {
        "^[A-Za-z0-9._-]+$" => {
            !text.is_empty()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
        }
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
        "^[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}-[0-9a-f]{8}$" => {
            let groups: Vec<_> = text.split('-').collect();
            groups.len() == 4
                && groups.iter().all(|group| {
                    group.len() == 8
                        && group
                            .bytes()
                            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                })
        }
        "^[A-Za-z0-9_-]{43}$" => {
            text.len() == 43
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        }
        "^[a-z][a-z0-9_]{0,47}$" => {
            (1..=48).contains(&text.len())
                && text.as_bytes()[0].is_ascii_lowercase()
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
        }
        "^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$" => {
            let text = text.trim();
            (1..=64).contains(&text.len())
                && text.as_bytes()[0].is_ascii_alphanumeric()
                && text.as_bytes()[text.len() - 1].is_ascii_alphanumeric()
                && text
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !text.bytes().any(|b| b.is_ascii_uppercase())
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
