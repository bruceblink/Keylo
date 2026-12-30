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
        let text = if schema["x-trim-before-validation"] == true {
            text.trim()
        } else {
            text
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
        let normalized = text.trim();
        let valid_format = match schema["x-format"].as_str() {
            Some("contact-email") => normalized.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && !domain.is_empty()
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
                    && !domain.contains('@')
                    && !normalized.chars().any(char::is_whitespace)
            }),
            Some("https-url-without-credentials-query-fragment") => {
                url::Url::parse(normalized).is_ok_and(|url| {
                    url.scheme() == "https"
                        && url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.query().is_none()
                        && url.fragment().is_none()
                }) && normalized.split_once("://").is_some_and(|(_, rest)| {
                    !rest
                        .split(['/', '?', '#'])
                        .next()
                        .unwrap_or_default()
                        .contains('@')
                })
            }
            _ => true,
        };
        if !valid_format {
            return false;
        }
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
