//! Validate announcement text, UTC times and explicit lifecycle transitions.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum AnnouncementAudience {
    All,
    Managers,
}

impl AnnouncementAudience {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Managers => "managers",
        }
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum AnnouncementStatus {
    Draft,
    Published,
    Withdrawn,
    Archived,
}

impl AnnouncementStatus {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "draft" => Some(Self::Draft),
            "published" => Some(Self::Published),
            "withdrawn" => Some(Self::Withdrawn),
            "archived" => Some(Self::Archived),
            _ => None,
        }
    }
    pub fn permits(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Draft, Self::Published | Self::Archived)
                | (Self::Published, Self::Withdrawn)
                | (Self::Withdrawn, Self::Draft | Self::Archived)
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Published => "published",
            Self::Withdrawn => "withdrawn",
            Self::Archived => "archived",
        }
    }
}

fn utc_time<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error> {
    let value = Option::<String>::deserialize(deserializer)?;
    value
        .map(|s| {
            if s.as_bytes().get(10) != Some(&b'T') {
                return Err(serde::de::Error::custom("UTC timestamp required"));
            }
            let Some(utc) = s.strip_suffix('Z').or_else(|| s.strip_suffix("+00:00")) else {
                return Err(serde::de::Error::custom("UTC timestamp required"));
            };
            if let Some((_, fraction)) = utc.rsplit_once('.') {
                if fraction.is_empty()
                    || fraction.len() > 6
                    || !fraction.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(serde::de::Error::custom("microsecond precision required"));
                }
            }
            let time = DateTime::parse_from_rfc3339(&s).map_err(serde::de::Error::custom)?;
            if time.offset().local_minus_utc() != 0 {
                return Err(serde::de::Error::custom("UTC timestamp required"));
            }
            Ok(time.with_timezone(&Utc))
        })
        .transpose()
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnnouncementWrite {
    pub title: String,
    pub body: String,
    pub audience: AnnouncementAudience,
    #[serde(deserialize_with = "utc_time")]
    pub starts_at: Option<DateTime<Utc>>,
    #[serde(deserialize_with = "utc_time")]
    pub ends_at: Option<DateTime<Utc>>,
}

impl AnnouncementWrite {
    pub fn valid(&self) -> bool {
        valid_text(&self.title, 120, false)
            && valid_text(&self.body, 3000, true)
            && !matches!((self.starts_at, self.ends_at), (Some(start), Some(end)) if end <= start)
    }
}

fn valid_text(text: &str, max: usize, multiline: bool) -> bool {
    !text.is_empty()
        && text.trim() == text
        && text.chars().count() <= max
        && !text
            .chars()
            .any(|c| c.is_control() && !(multiline && c == '\n'))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnnouncementStatusUpdate {
    pub status: AnnouncementStatus,
}

#[cfg(test)]
#[path = "announcement_input_tests.rs"]
mod tests;
