//! Validate product department requests before opening a transaction.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum DepartmentStatus {
    Active,
    Disabled,
}

impl DepartmentStatus {
    pub fn active(self) -> bool {
        self == Self::Active
    }

    pub fn action(self) -> &'static str {
        match self {
            Self::Active => "department.enable",
            Self::Disabled => "department.disable",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DepartmentInput {
    pub code: String,
    pub name: String,
    #[serde(deserialize_with = "required_parent")]
    pub parent_id: Option<String>,
    pub sort_order: i32,
}

fn required_parent<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

impl DepartmentInput {
    pub fn normalize(mut self) -> Option<Self> {
        if self.code.chars().any(char::is_control) || self.name.chars().any(char::is_control) {
            return None;
        }
        self.code = self.code.trim().into();
        self.name = self.name.trim().into();
        if !(1..=64).contains(&self.code.chars().count())
            || !(1..=128).contains(&self.name.chars().count())
            || self.sort_order < 0
            || self.parent_id.as_ref().is_some_and(|id| !valid_id(id))
        {
            return None;
        }
        Some(self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusInput {
    pub status: DepartmentStatus,
}

pub(super) fn valid_id(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}

pub(super) struct DepartmentQuery {
    pub page: super::organization_pagination::Page,
    pub q: Option<String>,
    pub status: Option<DepartmentStatus>,
    pub parent_id: Option<String>,
}

impl DepartmentQuery {
    pub fn parse(query: Option<&str>) -> Result<Self, &'static str> {
        let mut page = super::organization_pagination::PageParameters::default();
        let (mut q, mut status, mut parent_id) = (None, None, None);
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
                "status" if status.is_none() => {
                    status = Some(match value.as_ref() {
                        "active" => DepartmentStatus::Active,
                        "disabled" => DepartmentStatus::Disabled,
                        _ => return Err("status"),
                    });
                }
                "parent_id" if parent_id.is_none() && valid_id(&value) => {
                    parent_id = Some(value.into_owned())
                }
                "q" => return Err("q"),
                "status" => return Err("status"),
                "parent_id" => return Err("parent_id"),
                _ => page.set(&key, &value)?,
            }
        }
        Ok(Self {
            page: page.finish(),
            q,
            status,
            parent_id,
        })
    }
}

#[cfg(test)]
#[path = "department_input_tests.rs"]
mod tests;
