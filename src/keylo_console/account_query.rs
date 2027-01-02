//! Validate the platform account directory query before reading accounts.

use super::organization_pagination::{Page, PageParameters};

pub(super) struct AccountQuery {
    pub page: Page,
    pub q: Option<String>,
    pub status: Option<&'static str>,
    pub user_class: Option<&'static str>,
}

impl AccountQuery {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let mut q = None;
        let mut status = None;
        let mut user_class = None;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "page" | "page_size" => page.set(&key, &value)?,
                "q" if q.is_none() => q = Some(search(&value)?),
                "status" if status.is_none() => {
                    status = Some(choice(&value, "status", &["active", "disabled"])?)
                }
                "user_class" if user_class.is_none() => {
                    user_class = Some(choice(
                        &value,
                        "user_class",
                        &["internal_employee", "external_customer", "individual"],
                    )?)
                }
                _ => return Err("query"),
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            status,
            user_class,
        })
    }
}

fn search(value: &str) -> Result<String, &'static str> {
    let trimmed = value.trim();
    if value.chars().any(char::is_control) || !(1..=128).contains(&trimmed.chars().count()) {
        return Err("q");
    }
    Ok(trimmed.to_owned())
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

#[cfg(test)]
mod tests {
    use super::AccountQuery;

    #[test]
    fn accepts_defaults_and_combines_filters() {
        let default = AccountQuery::parse(None).unwrap();
        assert_eq!((default.page.number, default.page.size), (1, 20));
        let query = AccountQuery::parse(Some(
            "page=2&page_size=50&q=%20a%25_b%20&status=disabled&user_class=external_customer",
        ))
        .unwrap();
        assert_eq!((query.page.number, query.page.size), (2, 50));
        assert_eq!(query.q.as_deref(), Some("a%_b"));
        assert_eq!(query.status, Some("disabled"));
        assert_eq!(query.user_class, Some("external_customer"));
    }

    #[test]
    fn individual_is_filterable_but_not_admin_assignable() {
        let query = AccountQuery::parse(Some("user_class=individual")).unwrap();
        assert_eq!(query.user_class, Some("individual"));
        assert!(!crate::models::is_valid_user_class("individual"));
    }

    #[test]
    fn rejects_ambiguous_invalid_and_unbounded_filters() {
        for query in [
            "q=",
            "q=%20%20",
            "q=a%00b",
            "q=a%0Ab",
            "q=first&q=second",
            "status=active&status=disabled",
            "status=unknown",
            "user_class=admin",
            "user_class=individual&user_class=external_customer",
            "user_class=Individual",
            "page=0",
            "page_size=101",
            "page=2&page=1",
            "unknown=1",
        ] {
            assert!(AccountQuery::parse(Some(query)).is_err(), "{query}");
        }
        assert!(AccountQuery::parse(Some(&format!("q={}", "x".repeat(129)))).is_err());
        assert!(AccountQuery::parse(Some(&format!("q={}", "x".repeat(128)))).is_ok());
    }
}
