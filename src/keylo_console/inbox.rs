//! Validate the personal inbox query and state changes.

use super::organization_pagination::{Page, PageParameters, Pagination};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum Scope {
    Platform,
    Organization,
}

impl Scope {
    pub fn value(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Organization => "organization",
        }
    }
}

pub(super) struct Query {
    pub page: Page,
    pub q: Option<String>,
    pub read: Option<bool>,
    pub scope: Option<Scope>,
    pub starred: Option<bool>,
}

impl Query {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        if !super::audit::valid_query_encoding(query.unwrap_or_default()) {
            return Err("query");
        }
        let mut page = PageParameters::default();
        let (mut q, mut read, mut scope, mut starred) = (None, None, None, None);
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
            match key.as_ref() {
                "q" if q.is_none() => {
                    let value = value.trim();
                    if !(1..=100).contains(&value.chars().count())
                        || value.chars().any(char::is_control)
                    {
                        return Err("q");
                    }
                    q = Some(value.to_owned());
                }
                "status" if read.is_none() => {
                    read = Some(match value.as_ref() {
                        "read" => true,
                        "unread" => false,
                        _ => return Err("status"),
                    });
                }
                "scope" if scope.is_none() => {
                    scope = Some(match value.as_ref() {
                        "platform" => Scope::Platform,
                        "organization" => Scope::Organization,
                        _ => return Err("scope"),
                    });
                }
                "starred" if starred.is_none() => {
                    starred = Some(match value.as_ref() {
                        "true" => true,
                        "false" => false,
                        _ => return Err("starred"),
                    });
                }
                "q" => return Err("q"),
                "status" => return Err("status"),
                "scope" => return Err("scope"),
                "starred" => return Err("starred"),
                _ => page.set(&key, &value)?,
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            read,
            scope,
            starred,
        })
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct State {
    pub read: bool,
    pub starred: bool,
}

#[derive(Serialize)]
pub(super) struct PageResult<T> {
    pub items: Vec<T>,
    pub pagination: Pagination,
    pub unread_count: u64,
}

#[cfg(test)]
#[path = "inbox_tests.rs"]
mod tests;
