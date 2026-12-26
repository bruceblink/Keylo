use serde_json::Value;

pub(super) fn matches_time_constraints(schema: &Value, value: &Value) -> bool {
    if schema["x-utc-rfc3339"] == true && !value.as_str().is_some_and(is_utc_timestamp) {
        return false;
    }
    if schema["x-end-after-start"] == true {
        if let (Some(start), Some(end)) = (value["starts_at"].as_str(), value["ends_at"].as_str()) {
            let (Ok(start), Ok(end)) = (
                chrono::DateTime::parse_from_rfc3339(start),
                chrono::DateTime::parse_from_rfc3339(end),
            ) else {
                return false;
            };
            return end > start;
        }
    }
    true
}

fn is_utc_timestamp(text: &str) -> bool {
    let Some(base) = text
        .strip_suffix('Z')
        .or_else(|| text.strip_suffix("+00:00"))
    else {
        return false;
    };
    if base.as_bytes().get(10) != Some(&b'T') {
        return false;
    }
    if let Some((_, fraction)) = base.split_once('.') {
        if !(1..=6).contains(&fraction.len()) || !fraction.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
    }
    chrono::DateTime::parse_from_rfc3339(text)
        .is_ok_and(|date| date.offset().local_minus_utc() == 0)
}
