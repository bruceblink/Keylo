//! Decode the dictionary export format without exposing file contents in errors.

use super::{
    dictionary::{Dictionary, DictionaryItem},
    export_csv::{protected_text, COLUMNS},
};
use csv::{ReaderBuilder, StringRecord};

#[derive(Debug)]
pub(super) struct ImportError {
    /// CSV record number, including the header when available.
    pub record: Option<usize>,
}

fn invalid(record: usize) -> ImportError {
    ImportError {
        record: Some(record),
    }
}

/// Decode one complete dictionary. The caller verifies file access and media type.
pub(super) fn decode(bytes: &[u8], code: &str) -> Result<Dictionary, ImportError> {
    if bytes.is_empty() || bytes.len() > 1_048_576 {
        return Err(ImportError { record: None });
    }
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(false)
        .from_reader(bytes);
    let mut records = reader.records();
    let header = records
        .next()
        .ok_or_else(|| invalid(1))?
        .map_err(|_| invalid(1))?;
    if !header.iter().eq(COLUMNS) {
        return Err(invalid(1));
    }
    let first = records
        .next()
        .ok_or_else(|| invalid(2))?
        .map_err(|_| invalid(2))?;
    let mut dictionary = metadata(&first, code).ok_or_else(|| invalid(2))?;
    let empty = first.iter().skip(4).all(str::is_empty);
    if empty {
        if records.next().is_some() {
            return Err(invalid(3));
        }
        if !dictionary.valid() {
            return Err(ImportError { record: None });
        }
        return Ok(dictionary);
    }
    append_item(&mut dictionary, &first, 1).ok_or_else(|| invalid(2))?;
    for (index, row) in records.enumerate() {
        let number = index + 3;
        if index >= 99 {
            return Err(invalid(number));
        }
        let row = row.map_err(|_| invalid(number))?;
        let current = metadata(&row, code).ok_or_else(|| invalid(number))?;
        if current.name != dictionary.name
            || current.enabled != dictionary.enabled
            || current.is_public != dictionary.is_public
        {
            return Err(invalid(number));
        }
        append_item(&mut dictionary, &row, index + 2).ok_or_else(|| invalid(number))?;
    }
    if !dictionary.valid() {
        return Err(ImportError { record: None });
    }
    Ok(dictionary)
}

fn metadata(row: &StringRecord, code: &str) -> Option<Dictionary> {
    if row.len() != COLUMNS.len() || decode_text(&row[0])? != code {
        return None;
    }
    Some(Dictionary {
        code: code.to_owned(),
        name: decode_text(&row[1])?,
        enabled: boolean(&row[2])?,
        is_public: boolean(&row[3])?,
        items: Vec::new(),
    })
}

fn append_item(dictionary: &mut Dictionary, row: &StringRecord, position: usize) -> Option<()> {
    if row[4] != position.to_string() {
        return None;
    }
    dictionary.items.push(DictionaryItem {
        value: decode_text(&row[5])?,
        label: decode_text(&row[6])?,
        enabled: boolean(&row[7])?,
        is_public: boolean(&row[8])?,
    });
    Some(())
}

fn boolean(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Remove one protection prefix and reject noncanonical encodings.
fn decode_text(value: &str) -> Option<String> {
    let decoded = value.strip_prefix("text:").unwrap_or(value);
    (protected_text(decoded) == value).then(|| decoded.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_exported_text_and_empty_dictionaries() {
        for items in [
            Vec::new(),
            vec![
                DictionaryItem {
                    value: "=SUM(1,2)".into(),
                    label: "text:原值".into(),
                    enabled: true,
                    is_public: false,
                },
                DictionaryItem {
                    value: "＠值".into(),
                    label: "带\"引号\"".into(),
                    enabled: false,
                    is_public: true,
                },
            ],
        ] {
            let dictionary = Dictionary {
                code: "colors".into(),
                name: "颜色,名称".into(),
                enabled: true,
                is_public: false,
                items,
            };
            let bytes = super::super::export_csv::encode(&dictionary);
            let decoded = decode(&bytes, "colors").unwrap();
            assert_eq!(
                serde_json::to_value(decoded).unwrap(),
                serde_json::to_value(dictionary).unwrap()
            );
        }
    }

    #[test]
    fn rejects_invalid_rows_without_exposing_values() {
        let header = COLUMNS.join(",");
        for row in [
            "other,Name,true,false,1,a,A,true,false",
            "colors,Name,TRUE,false,1,a,A,true,false",
            "colors,Name,true,false,2,a,A,true,false",
            "colors,Name,true,false,1,=formula,A,true,false",
            "colors,Name,true,false,1,text:ordinary,A,true,false",
            "colors,Name,true,false,1,a,A,true,false\ncolors,Other,true,false,2,b,B,true,false",
            "colors,Name,true,false,1,a,A,true,false\ncolors,Name,true,false,2,a,B,true,false",
            "colors,Name,true,false,,,,,\ncolors,Name,true,false,1,a,A,true,false",
        ] {
            let input = format!("{header}\n{row}\n");
            assert!(decode(input.as_bytes(), "colors").is_err());
        }
    }
}
