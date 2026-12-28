//! Validate bounded filters for platform and organization dictionary lists.

use super::super::organization_pagination::{Page, PageParameters};

pub(in crate::keylo_console) struct Query {
    pub page: Page,
    pub q: Option<String>,
    pub enabled: Option<bool>,
    pub is_public: Option<bool>,
}

impl Query {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let mut q = None;
        let mut enabled = None;
        let mut is_public = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "q" if q.is_none() => q = Some(search(&value)?),
                "enabled" if enabled.is_none() => enabled = Some(flag(&value, "enabled")?),
                "is_public" if is_public.is_none() => is_public = Some(flag(&value, "is_public")?),
                _ => return Err("query"),
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            enabled,
            is_public,
        })
    }
}

fn search(value: &str) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if value.chars().any(char::is_control) || !(1..=80).contains(&trimmed.chars().count()) {
        return Err("q");
    }
    Ok(trimmed.to_lowercase())
}

fn flag(value: &str, field: &'static str) -> Result<bool, &'static str> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(field),
    }
}

#[cfg(test)]
mod tests {
    use super::Query;

    #[test]
    fn accepts_defaults_and_combines_trimmed_search_and_boolean_filters() {
        let default = Query::parse(None).unwrap();
        assert_eq!((default.page.number, default.page.size), (1, 20));
        assert_eq!(default.q, None);
        assert_eq!(default.enabled, None);
        assert_eq!(default.is_public, None);

        let query = Query::parse(Some(
            "page=2&page_size=50&q=%20TICKET%20TYPE%20&enabled=false&is_public=true",
        ))
        .unwrap();
        assert_eq!((query.page.number, query.page.size), (2, 50));
        assert_eq!(query.q.as_deref(), Some("ticket type"));
        assert_eq!(query.enabled, Some(false));
        assert_eq!(query.is_public, Some(true));
    }

    #[test]
    fn rejects_duplicate_unknown_invalid_and_unbounded_filters() {
        for query in [
            "q=one&q=two",
            "enabled=true&enabled=false",
            "is_public=true&is_public=false",
            "enabled=1",
            "is_public=TRUE",
            "q=",
            "q=%20%20",
            "q=bad%00query",
            "q=bad%0Aquery",
            "page=1&page=2",
            "unknown=1",
        ] {
            assert!(Query::parse(Some(query)).is_err(), "{query}");
        }
        assert!(Query::parse(Some(&format!("q={}", "x".repeat(81)))).is_err());
        assert!(Query::parse(Some(&format!("q={}", "x".repeat(80)))).is_ok());
    }
}
