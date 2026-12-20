use axum::{
    extract::State,
    http::{header, HeaderValue},
    response::{IntoResponse, Json, Response},
};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde_json::json;
use std::collections::HashSet;

use crate::{
    db,
    errors::AuthError,
    models::{
        Claims, TabularUserImportRequest, TabularUserRow, MAX_TABULAR_USER_BYTES,
        MAX_TABULAR_USER_ROWS, TABULAR_USER_HEADER,
    },
    state::AppState,
};

fn require_db(state: &AppState) -> Result<&sqlx::PgPool, AuthError> {
    state
        .db
        .as_deref()
        .ok_or_else(|| AuthError::DatabaseError("Database not available".to_string()))
}

fn invalid(message: impl Into<String>) -> AuthError {
    AuthError::InvalidRequest(message.into())
}

fn parse_csv_records(content: &str) -> Result<Vec<Vec<String>>, AuthError> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = content.chars().peekable();
    while let Some(character) = chars.next() {
        if quoted {
            match character {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                    continue;
                }
                '"' => quoted = false,
                character if character.is_control() && character != '\n' => {
                    return Err(invalid("tabular_csv_control_character"));
                }
                _ => field.push(character),
            }
            continue;
        }
        match character {
            '"' if field.is_empty() => quoted = true,
            ',' => {
                record.push(std::mem::take(&mut field));
            }
            '\n' => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                if records.len() > MAX_TABULAR_USER_ROWS + 1 {
                    return Err(invalid("tabular_row_limit_exceeded"));
                }
            }
            '\r' if chars.peek() == Some(&'\n') => {}
            '\r' => return Err(invalid("tabular_csv_invalid_line_break")),
            character if character.is_control() => {
                return Err(invalid("tabular_csv_control_character"));
            }
            _ => field.push(character),
        }
    }
    if quoted {
        return Err(invalid("tabular_csv_unclosed_quote"));
    }
    if !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}

fn validate_cell(value: &str, field: &str, max_len: usize) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid(format!("tabular_{field}_required")));
    }
    if value.len() > max_len || value.chars().any(char::is_control) {
        return Err(invalid(format!("tabular_{field}_invalid")));
    }
    if matches!(value.as_bytes().first(), Some(b'=' | b'+' | b'-' | b'@')) {
        return Err(invalid(format!("tabular_{field}_formula_forbidden")));
    }
    Ok(value.to_owned())
}

fn parse_rows(content: &[u8]) -> Result<Vec<TabularUserRow>, AuthError> {
    if content.is_empty() || content.len() > MAX_TABULAR_USER_BYTES {
        return Err(invalid("tabular_content_size_invalid"));
    }
    let text = std::str::from_utf8(content).map_err(|_| invalid("tabular_csv_utf8_required"))?;
    let records = parse_csv_records(text)?;
    let header = records
        .first()
        .ok_or_else(|| invalid("tabular_header_required"))?;
    if header.len() != TABULAR_USER_HEADER.len()
        || header
            .iter()
            .map(|value| value.trim())
            .ne(TABULAR_USER_HEADER)
    {
        return Err(invalid("tabular_header_invalid"));
    }
    if records.len() <= 1 || records.len() - 1 > MAX_TABULAR_USER_ROWS {
        return Err(invalid("tabular_row_limit_invalid"));
    }

    let mut ids = HashSet::new();
    let mut rows = Vec::with_capacity(records.len() - 1);
    for record in records.into_iter().skip(1) {
        if record.len() != TABULAR_USER_HEADER.len() {
            return Err(invalid("tabular_column_count_invalid"));
        }
        let id = validate_cell(&record[0], "id", 128)?;
        if !ids.insert(id.clone()) {
            return Err(invalid("tabular_duplicate_id"));
        }
        let username = validate_cell(&record[1], "username", 255)?;
        let email = validate_cell(&record[2], "email", 320)?;
        if !email.contains('@') {
            return Err(invalid("tabular_email_invalid"));
        }
        let active = match record[3].trim() {
            "true" | "1" => true,
            "false" | "0" => false,
            _ => return Err(invalid("tabular_active_invalid")),
        };
        rows.push(TabularUserRow {
            id,
            username,
            email,
            active,
        });
    }
    Ok(rows)
}

fn decode_payload(value: &str) -> Result<Vec<u8>, AuthError> {
    if value.starts_with("data:") {
        return Err(invalid("tabular_content_data_url_forbidden"));
    }
    BASE64
        .decode(value)
        .map_err(|_| invalid("tabular_content_base64_invalid"))
}

fn map_db_error(error: anyhow::Error) -> AuthError {
    let message = error.to_string();
    if message.starts_with("tabular_user_not_found") {
        AuthError::Conflict("tabular_user_not_found".to_string())
    } else if message.contains("duplicate key") || message.contains("23505") {
        AuthError::Conflict("tabular_unique_conflict".to_string())
    } else {
        AuthError::DatabaseError(message)
    }
}

pub async fn export_users_csv_handler(
    claims: Claims,
    State(state): State<AppState>,
) -> Result<Response, AuthError> {
    let content = db::export_users_csv(require_db(&state)?, &claims.sub)
        .await
        .map_err(map_db_error)?;
    let mut response =
        ([(header::CONTENT_TYPE, "text/csv; charset=utf-8")], content).into_response();
    response.headers_mut().insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=keylo-users.csv"),
    );
    Ok(response)
}

pub async fn import_users_csv_handler(
    claims: Claims,
    State(state): State<AppState>,
    Json(request): Json<TabularUserImportRequest>,
) -> Result<Json<serde_json::Value>, AuthError> {
    let content = decode_payload(&request.content_base64)?;
    let rows = parse_rows(&content)?;
    let summary = db::import_users_csv(require_db(&state)?, &rows, request.dry_run, &claims.sub)
        .await
        .map_err(map_db_error)?;
    Ok(Json(json!({"success": true, "data": summary})))
}

#[cfg(test)]
mod tests {
    use super::parse_rows;

    #[test]
    fn csv_parser_rejects_formula_cells_and_duplicate_ids() {
        assert!(
            parse_rows(b"id,username,email,active\nuser-1,=evil,a@example.test,true\n").is_err()
        );
        assert!(parse_rows(
            b"id,username,email,active\nuser-1,alice,a@example.test,true\nuser-1,bob,b@example.test,false\n"
        )
        .is_err());
    }

    #[test]
    fn csv_parser_supports_quoted_cells_and_rejects_wrong_headers() {
        let rows =
            parse_rows(b"id,username,email,active\nuser-1,\"Alice, A\",alice@example.test,1\n")
                .expect("quoted CSV must parse");
        assert_eq!(rows[0].username, "Alice, A");
        assert!(parse_rows(b"username,email\nalice,alice@example.test\n").is_err());
    }

    #[test]
    fn csv_parser_preserves_unicode_cells() {
        let rows = parse_rows(
            "id,username,email,active\nuser-1,张三,zhang@example.test,true\n".as_bytes(),
        )
        .expect("unicode CSV must parse");
        assert_eq!(rows[0].username, "张三");
    }
}
