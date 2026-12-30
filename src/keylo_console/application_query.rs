//! Parse the bounded filters for the organization application catalog.

use super::organization_pagination::{Page, PageParameters};

pub(super) const READ: &str = "organization.applications.read";

pub(super) struct ApplicationQuery {
    pub page: Page,
    pub q: Option<String>,
    pub status: Option<&'static str>,
}

impl ApplicationQuery {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = PageParameters::default();
        let (mut q, mut status) = (None, None);
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "q" if q.is_none() => {
                    if value.chars().any(char::is_control) {
                        return Err("q");
                    }
                    let value = value.trim();
                    if !(1..=100).contains(&value.chars().count()) {
                        return Err("q");
                    }
                    q = Some(value.to_owned());
                }
                "status" if status.is_none() => {
                    status = Some(match value.as_ref() {
                        "active" => "active",
                        "disabled" => "disabled",
                        "archived" => "archived",
                        _ => return Err("status"),
                    });
                }
                "q" | "status" => return Err("query"),
                _ => page.set(&key, &value)?,
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            status,
        })
    }
}

#[cfg(test)]
#[path = "application_query_tests.rs"]
mod tests;
