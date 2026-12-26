//! The product parameter catalog. Deployment and security settings are excluded.

use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ParameterKey {
    WelcomeMessage,
    AnnouncementLimit,
    ShowActivity,
}

impl ParameterKey {
    pub const ALL: [Self; 3] = [
        Self::AnnouncementLimit,
        Self::ShowActivity,
        Self::WelcomeMessage,
    ];

    pub fn parse(key: &str) -> Option<Self> {
        match key {
            "workbench.welcome_message" => Some(Self::WelcomeMessage),
            "workbench.announcement_limit" => Some(Self::AnnouncementLimit),
            "workbench.show_activity" => Some(Self::ShowActivity),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::WelcomeMessage => "workbench.welcome_message",
            Self::AnnouncementLimit => "workbench.announcement_limit",
            Self::ShowActivity => "workbench.show_activity",
        }
    }

    pub fn value_type(self) -> &'static str {
        match self {
            Self::WelcomeMessage => "string",
            Self::AnnouncementLimit => "integer",
            Self::ShowActivity => "boolean",
        }
    }

    /// Validate native JSON values without coercing strings or fractional numbers.
    pub fn valid(self, value: &Value) -> bool {
        match self {
            Self::WelcomeMessage => value.as_str().is_some_and(|text| {
                text.trim() == text
                    && text.chars().count() <= 120
                    && !text.chars().any(char::is_control)
            }),
            Self::AnnouncementLimit => value
                .as_i64()
                .is_some_and(|number| (1..=10).contains(&number)),
            Self::ShowActivity => value.is_boolean(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlatformParameterUpdate {
    pub value: Value,
    pub overridable: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct OrganizationParameterUpdate {
    pub value: Value,
}

#[cfg(test)]
#[path = "parameter_input_tests.rs"]
mod tests;
