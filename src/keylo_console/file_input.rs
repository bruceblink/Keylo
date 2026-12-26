//! Validate bounded UTF-8 text uploads at the browser API boundary.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};

const MAX_CONTENT_BYTES: usize = 1_048_576;
const MAX_BASE64_BYTES: usize = MAX_CONTENT_BYTES.div_ceil(3) * 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Upload {
    name: String,
    media_type: String,
    content_base64: String,
}

pub(super) struct FileInput {
    pub name: String,
    pub media_type: String,
    pub content: Vec<u8>,
}

impl FileInput {
    /// Accept only UTF-8 text or CSV and preserve the original bytes.
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let upload: Upload = serde_json::from_slice(bytes).ok()?;
        if !valid_name(&upload.name, &upload.media_type)
            || upload.content_base64.len() > MAX_BASE64_BYTES
        {
            return None;
        }
        let content = STANDARD.decode(upload.content_base64).ok()?;
        let text = std::str::from_utf8(&content).ok()?;
        if content.is_empty()
            || content.len() > MAX_CONTENT_BYTES
            || text
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        {
            return None;
        }
        Some(Self {
            name: upload.name,
            media_type: upload.media_type,
            content,
        })
    }
}

fn valid_name(name: &str, media_type: &str) -> bool {
    if name.is_empty()
        || name.len() > 255
        || name.trim() != name
        || name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\'))
    {
        return false;
    }
    let Some((stem, extension)) = name.rsplit_once('.') else {
        return false;
    };
    !stem.is_empty()
        && match media_type {
            "text/plain" => extension.eq_ignore_ascii_case("txt"),
            "text/csv" => extension.eq_ignore_ascii_case("csv"),
            _ => false,
        }
}

#[derive(Clone, Serialize, sqlx::FromRow)]
pub(super) struct FileMetadata {
    pub id: String,
    pub name: String,
    pub media_type: String,
    pub size_bytes: i64,
    pub status: String,
    pub created_at: String,
}

#[cfg(test)]
#[path = "file_input_tests.rs"]
mod tests;
