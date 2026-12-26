//! Encode one dictionary as a UTF-8 CSV file with reversible text protection.

use super::dictionary::Dictionary;

pub(super) const COLUMNS: [&str; 9] = [
    "dictionary_code",
    "dictionary_name",
    "dictionary_enabled",
    "dictionary_public",
    "position",
    "value",
    "label",
    "enabled",
    "is_public",
];

pub(super) fn encode(dictionary: &Dictionary) -> Vec<u8> {
    let mut csv = COLUMNS.join(",");
    csv.push_str("\r\n");
    if dictionary.items.is_empty() {
        row(&mut csv, dictionary, None);
    } else {
        for (index, item) in dictionary.items.iter().enumerate() {
            row(
                &mut csv,
                dictionary,
                Some((
                    index + 1,
                    &item.value,
                    &item.label,
                    item.enabled,
                    item.is_public,
                )),
            );
        }
    }
    csv.into_bytes()
}

fn row(csv: &mut String, dictionary: &Dictionary, item: Option<(usize, &str, &str, bool, bool)>) {
    use std::fmt::Write;
    let code = text_cell(&dictionary.code);
    let name = text_cell(&dictionary.name);
    write!(
        csv,
        "{code},{name},{},{},",
        dictionary.enabled, dictionary.is_public
    )
    .unwrap();
    if let Some((position, value, label, enabled, is_public)) = item {
        let value = text_cell(value);
        let label = text_cell(label);
        write!(csv, "{position},{value},{label},{},{}", enabled, is_public).unwrap();
    } else {
        csv.push_str(",,,,");
    }
    csv.push_str("\r\n");
}

/// Prefix formula-like values and existing prefixes so decoding can remove one layer.
fn text_cell(value: &str) -> String {
    let value = protected_text(value);
    format!("\"{}\"", value.replace('"', "\"\""))
}

/// Add a reversible prefix to text that could be interpreted as a formula.
pub(super) fn protected_text(value: &str) -> String {
    let trimmed = value.trim_start();
    let protect = value.starts_with("text:")
        || trimmed.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠']);
    if protect {
        format!("text:{value}")
    } else {
        value.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_text_and_escapes_csv_without_changing_dictionary() {
        assert_eq!(text_cell("normal"), "\"normal\"");
        assert_eq!(text_cell("a,\"b\""), "\"a,\"\"b\"\"\"");
        assert_eq!(text_cell("=1+1"), "\"text:=1+1\"");
        assert_eq!(text_cell("＠name"), "\"text:＠name\"");
        assert_eq!(text_cell("text:original"), "\"text:text:original\"");
        let dictionary: Dictionary = serde_json::from_value(serde_json::json!({
            "code": "colors", "name": "Colors", "enabled": true, "is_public": false,
            "items": [{"value": "=1+1", "label": "A,B", "enabled": true, "is_public": false}]
        }))
        .unwrap();
        let csv = String::from_utf8(encode(&dictionary)).unwrap();
        assert!(csv
            .ends_with("\"colors\",\"Colors\",true,false,1,\"text:=1+1\",\"A,B\",true,false\r\n"));
        assert_eq!(dictionary.items[0].value, "=1+1");
    }

    #[test]
    fn empty_dictionary_keeps_all_nine_columns() {
        let dictionary = Dictionary {
            code: "colors".into(),
            name: "Colors".into(),
            enabled: true,
            is_public: false,
            items: Vec::new(),
        };
        let expected = format!(
            "{}\r\n\"colors\",\"Colors\",true,false,,,,,\r\n",
            COLUMNS.join(",")
        );
        assert_eq!(encode(&dictionary), expected.as_bytes());
    }
}
