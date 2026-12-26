//! Validate complete, ordered dictionaries at the HTTP boundary.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dictionary {
    pub code: String,
    pub name: String,
    pub enabled: bool,
    pub is_public: bool,
    pub items: Vec<DictionaryItem>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DictionaryItem {
    pub value: String,
    pub label: String,
    pub enabled: bool,
    pub is_public: bool,
}

pub(crate) fn valid_code(code: &str) -> bool {
    let mut bytes = code.bytes();
    (1..=48).contains(&code.len())
        && bytes.next().is_some_and(|c| c.is_ascii_lowercase())
        && bytes.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

fn valid_text(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.chars().count() <= max
        && !text.chars().any(char::is_control)
}

impl Dictionary {
    pub(crate) fn valid(&self) -> bool {
        let mut values = HashSet::new();
        valid_code(&self.code)
            && valid_text(&self.name, 80)
            && self.items.len() <= 100
            && self.items.iter().all(|item| {
                valid_text(&item.value, 64)
                    && valid_text(&item.label, 80)
                    && values.insert(item.value.as_str())
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_unicode_lengths_and_unique_values() {
        let mut data: Dictionary = serde_json::from_value(json!({
            "code":"abc_1", "name":"名称", "enabled":true, "is_public":false,
            "items":[{"value":"一", "label":"标签", "enabled":true, "is_public":false}]
        }))
        .unwrap();
        assert!(data.valid());
        data.name = "名".repeat(81);
        assert!(!data.valid());
        data.name = "名".repeat(80);
        data.items.push(data.items[0].clone());
        assert!(!data.valid());
        assert!(!valid_code("a-b"));
        assert!(!valid_text("a\n", 80));
    }
}
