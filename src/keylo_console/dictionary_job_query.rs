//! Validate bounded filters for the current user's dictionary jobs.

use super::{
    dictionary_job_store::JobKind,
    organization_pagination::{Page, PageParameters},
};

pub(super) struct Query {
    pub page: Page,
    pub kind: Option<JobKind>,
    pub status: Option<&'static str>,
    pub q: Option<String>,
}

pub(super) fn kind_is_allowed(kind: Option<JobKind>, allowed: &[JobKind]) -> bool {
    kind.is_none_or(|kind| allowed.contains(&kind))
}

impl Query {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let mut kind = None;
        let mut status = None;
        let mut q = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "kind" if kind.is_none() => kind = Some(JobKind::parse(&value).ok_or("kind")?),
                "status" if status.is_none() => {
                    status = Some(choice(
                        &value,
                        "status",
                        &["queued", "running", "succeeded", "failed", "cancelled"],
                    )?)
                }
                "q" if q.is_none() => q = Some(search(&value)?),
                _ => return Err("query"),
            }
        }
        Ok(Self {
            page: page.finish(),
            kind,
            status,
            q,
        })
    }
}

fn choice(
    value: &str,
    field: &'static str,
    choices: &[&'static str],
) -> Result<&'static str, &'static str> {
    choices
        .iter()
        .copied()
        .find(|choice| *choice == value)
        .ok_or(field)
}

fn search(value: &str) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if value.chars().any(char::is_control)
        || !(1..=48).contains(&trimmed.chars().count())
        || !trimmed
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return Err("q");
    }
    Ok(trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::Query;
    use crate::keylo_console::dictionary_job_query::kind_is_allowed;
    use crate::keylo_console::dictionary_job_store::JobKind;

    #[test]
    fn accepts_defaults_and_combines_bounded_filters() {
        let default = Query::parse(None).unwrap();
        assert_eq!((default.page.number, default.page.size), (1, 20));
        assert_eq!(default.kind, None);
        assert_eq!(default.status, None);
        assert_eq!(default.q, None);

        let query = Query::parse(Some(
            "page=2&page_size=50&kind=dictionary_csv_import&status=failed&q=%20TICKET_TYPE%20",
        ))
        .unwrap();
        assert_eq!((query.page.number, query.page.size), (2, 50));
        assert_eq!(query.kind, Some(JobKind::Import));
        assert_eq!(query.status, Some("failed"));
        assert_eq!(query.q.as_deref(), Some("ticket_type"));
    }

    #[test]
    fn rejects_ambiguous_invalid_and_unbounded_filters() {
        for query in [
            "kind=unknown",
            "kind=dictionary_csv_export&kind=dictionary_csv_import",
            "status=unknown",
            "status=failed&status=queued",
            "q=",
            "q=%20%20",
            "q=ticket%20type",
            "q=ticket%00type",
            "q=ticket%0Atype",
            "q=with-hyphen",
            "page=2&page=3",
            "unknown=1",
        ] {
            assert!(Query::parse(Some(query)).is_err(), "{query}");
        }
        assert!(Query::parse(Some(&format!("q={}", "x".repeat(49)))).is_err());
        assert!(Query::parse(Some(&format!("q={}", "x".repeat(48)))).is_ok());
    }

    #[test]
    fn rejects_explicit_job_kind_outside_mocked_permissions() {
        let allowed = [JobKind::Import];
        assert!(kind_is_allowed(None, &allowed));
        assert!(kind_is_allowed(Some(JobKind::Import), &allowed));
        assert!(!kind_is_allowed(Some(JobKind::Export), &allowed));
    }
}
