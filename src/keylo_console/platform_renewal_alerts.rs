//! Read platform certificate renewal alerts in the current authorization snapshot.

use super::{
    business_write::{self, BusinessScope},
    organization_pagination::{Page, PageParameters, PageResult},
    routes::{self, RequestId},
};
use crate::{db::private_ca_renewal_operations::platform_alert_page, state::AppState};
use axum::{
    extract::{Extension, RawQuery, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    Json,
};

fn parse(query: Option<&str>) -> Result<(Page, u32, Option<&'static str>), &'static str> {
    let mut page = PageParameters::default();
    let mut days = None;
    let mut severity = None;
    for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "page" | "page_size" => page.set(&key, &value)?,
            "within_days" if days.is_none() => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("within_days");
                }
                let parsed = value.parse::<u32>().map_err(|_| "within_days")?;
                if !(1..=365).contains(&parsed) {
                    return Err("within_days");
                }
                days = Some(parsed);
            }
            "severity" if severity.is_none() => {
                severity = Some(match value.as_ref() {
                    "expired" => "expired",
                    "expiring" => "expiring",
                    _ => return Err("severity"),
                });
            }
            _ => return Err("query"),
        }
    }
    Ok((page.finish(), days.unwrap_or(30), severity))
}

pub(super) async fn list(
    State(state): State<AppState>,
    Extension(id): Extension<RequestId>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let mut access = match business_write::read_access(
        &state,
        &id,
        &headers,
        BusinessScope::Platform,
        Some("platform.private_ca.certificates.read"),
    )
    .await
    {
        Ok(access) => access,
        Err(response) => return *response,
    };
    let (page, days, severity) = match parse(query.as_deref()) {
        Ok(parameters) => parameters,
        Err(field) => return routes::invalid(&id, Some(field)),
    };
    match platform_alert_page(
        &mut access.tx,
        days,
        severity,
        i64::from(page.size),
        page.offset(),
    )
    .await
    {
        Ok((items, total)) => Json(PageResult {
            items,
            pagination: page.pagination(total as u64),
        })
        .into_response(),
        Err(_) => {
            tracing::warn!(request_id = %id.0, "Platform certificate renewal alerts unavailable");
            routes::unavailable(&id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn validates_alert_filters() {
        let (page, days, severity) = parse(None).unwrap();
        assert_eq!((page.number, page.size, days, severity), (1, 20, 30, None));
        let (page, days, severity) =
            parse(Some("page=2&page_size=5&within_days=7&severity=expired")).unwrap();
        assert_eq!(
            (page.number, page.size, days, severity),
            (2, 5, 7, Some("expired"))
        );
        for query in [
            "within_days=0",
            "within_days=366",
            "within_days=-1",
            "within_days=1.5",
            "within_days=7&within_days=7",
            "severity=other",
            "severity=expired&severity=expiring",
            "page=1&page=2",
            "page_size=101",
            "unknown=1",
        ] {
            assert!(parse(Some(query)).is_err(), "{query}");
        }
    }
}
