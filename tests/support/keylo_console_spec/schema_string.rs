//! Check string constraints used in the OpenAPI examples.

use serde_json::Value;

pub(super) fn matches_string_constraints(schema: &Value, value: &Value) -> bool {
    if let Some(minimum) = schema["minLength"].as_u64() {
        if value
            .as_str()
            .is_none_or(|text| text.chars().count() < minimum as usize)
        {
            return false;
        }
    }
    if let Some(maximum) = schema["maxLength"].as_u64() {
        if value
            .as_str()
            .is_none_or(|text| text.chars().count() > maximum as usize)
        {
            return false;
        }
    }
    if let Some(limits) = schema.get("x-utf8-byte-length") {
        let Some(text) = value.as_str() else {
            return false;
        };
        if limits["min"]
            .as_u64()
            .is_some_and(|min| text.len() < min as usize)
            || limits["max"]
                .as_u64()
                .is_some_and(|max| text.len() > max as usize)
        {
            return false;
        }
    }
    if let Some(text) = value.as_str() {
        if (schema["x-non-blank"] == true && text.trim().is_empty())
            || schema["x-trimmed-max-length"]
                .as_u64()
                .is_some_and(|max| text.trim().chars().count() > max as usize)
            || schema["x-forbidden-normalized-values"]
                .as_array()
                .is_some_and(|values| {
                    values.iter().any(|value| {
                        value.as_str().is_some_and(|reserved| {
                            reserved.to_lowercase() == text.trim().to_lowercase()
                        })
                    })
                })
            || (schema["x-no-surrounding-whitespace"] == true && text.trim() != text)
            || (schema["x-no-control-characters"] == true
                && text
                    .chars()
                    .any(|c| c.is_control() && !(c == '\n' && schema["x-allow-line-feed"] == true)))
        {
            return false;
        }
    }
    true
}
