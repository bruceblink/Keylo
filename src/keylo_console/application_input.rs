//! Validate application metadata at the browser boundary.

use crate::db::application::{
    normalize_api_base_url, normalize_contact_email, normalize_optional_text, normalize_slug,
    required_text,
};
use crate::models::is_valid_application_kind;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateInput {
    slug: String,
    name: String,
    kind: String,
    description: Option<String>,
    contact_email: Option<String>,
    api_base_url: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApplicationInput {
    pub slug: Option<String>,
    pub name: String,
    pub kind: String,
    pub description: Option<String>,
    pub contact_email: Option<String>,
    pub api_base_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplaceInput {
    name: String,
    kind: String,
    #[serde(deserialize_with = "required_optional")]
    description: Option<String>,
    #[serde(deserialize_with = "required_optional")]
    contact_email: Option<String>,
    #[serde(deserialize_with = "required_optional")]
    api_base_url: Option<String>,
}

fn required_optional<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(deserializer)
}

impl CreateInput {
    pub fn normalize(self) -> Result<ApplicationInput, &'static str> {
        if self.slug.chars().any(char::is_control) {
            return Err("slug");
        }
        ApplicationInput {
            slug: Some(normalize_slug(&self.slug).map_err(|_| "slug")?),
            name: self.name,
            kind: self.kind,
            description: self.description,
            contact_email: self.contact_email,
            api_base_url: self.api_base_url,
        }
        .normalize()
    }
}

impl ReplaceInput {
    pub fn normalize(self) -> Result<ApplicationInput, &'static str> {
        ApplicationInput {
            slug: None,
            name: self.name,
            kind: self.kind,
            description: self.description,
            contact_email: self.contact_email,
            api_base_url: self.api_base_url,
        }
        .normalize()
    }
}

impl ApplicationInput {
    fn normalize(mut self) -> Result<Self, &'static str> {
        for (field, value) in [
            ("name", Some(self.name.as_str())),
            ("kind", Some(self.kind.as_str())),
            ("description", self.description.as_deref()),
            ("contact_email", self.contact_email.as_deref()),
            ("api_base_url", self.api_base_url.as_deref()),
        ] {
            if value.is_some_and(|value| value.chars().any(char::is_control)) {
                return Err(field);
            }
        }
        self.name = required_text("application_name", &self.name, 120).map_err(|_| "name")?;
        self.kind = required_text("application_kind", &self.kind, 32).map_err(|_| "kind")?;
        if !is_valid_application_kind(&self.kind) {
            return Err("kind");
        }
        self.description =
            normalize_optional_text("application_description", self.description.as_deref(), 2000)
                .map_err(|_| "description")?;
        self.contact_email =
            normalize_contact_email(self.contact_email.as_deref()).map_err(|_| "contact_email")?;
        if self.contact_email.as_deref().is_some_and(|email| {
            email.chars().any(char::is_whitespace) || email.matches('@').count() != 1
        }) {
            return Err("contact_email");
        }
        self.api_base_url =
            normalize_api_base_url(self.api_base_url.as_deref()).map_err(|_| "api_base_url")?;
        if self
            .api_base_url
            .as_deref()
            .is_some_and(|url| !public_base_url(url))
        {
            return Err("api_base_url");
        }
        Ok(self)
    }
}

/// Hide legacy URLs containing credentials or parameters from product responses.
pub(super) fn public_base_url(value: &str) -> bool {
    let authority = value
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or_default());
    if value.contains('\\') || authority.is_none_or(|authority| authority.contains('@')) {
        return false;
    }
    Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    })
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub(super) enum ApplicationStatus {
    Active,
    Disabled,
}

impl ApplicationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Disabled => "disabled",
        }
    }

    pub fn action(self) -> &'static str {
        match self {
            Self::Active => "application.enable",
            Self::Disabled => "application.disable",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusInput {
    pub status: ApplicationStatus,
}
