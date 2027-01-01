//! 解析业务列表的有界查询条件。空条件保留原有列表行为。

use super::organization_pagination::{Page, PageParameters};

pub(super) const MEMBER_STATUSES: &[&str] = &["active", "disabled"];
pub(super) const ROLE_STATUSES: &[&str] = &["active", "disabled"];
pub(super) const ANNOUNCEMENT_STATUSES: &[&str] = &["draft", "published", "withdrawn", "archived"];

pub(super) struct DirectoryQuery {
    pub page: Page,
    pub q: Option<String>,
    pub status: Option<&'static str>,
}

impl DirectoryQuery {
    pub fn parse(query: Option<&str>, statuses: &[&'static str]) -> Result<Self, &'static str> {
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
                    status = Some(
                        statuses
                            .iter()
                            .copied()
                            .find(|s| *s == value.as_ref())
                            .ok_or("status")?,
                    );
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
#[path = "directory_query_tests.rs"]
mod tests;
