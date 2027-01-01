//! Extensible service identifier covering the 14 built-in probe targets plus
//! user-defined custom services while remaining byte-for-byte backward
//! compatible with legacy `themes.json` and `.theme.js` files.
use super::Target;
use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
use std::{borrow::Cow, fmt};

pub const CUSTOM_SERVICE_PREFIX: &str = "custom:";
pub const MAX_CUSTOM_SLUG_LEN: usize = 48;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ServiceId {
    Builtin(Target),
    Custom(String),
}

impl ServiceId {
    pub const EXIT: Self = Self::Builtin(Target::Exit);

    pub const fn builtin(target: Target) -> Self {
        Self::Builtin(target)
    }

    pub fn custom(slug: impl Into<String>) -> Result<Self> {
        let slug = slug.into();
        ensure!(
            Self::is_valid_custom_slug(&slug),
            "自定义服务 ID 仅允许 1–48 位小写字母、数字、-、_，且不能为 exit"
        );
        Ok(Self::Custom(slug))
    }

    pub fn builtin_services() -> Vec<Self> {
        Target::SERVICES.into_iter().map(Self::Builtin).collect()
    }

    pub fn is_valid_custom_slug(slug: &str) -> bool {
        (1..=MAX_CUSTOM_SLUG_LEN).contains(&slug.len())
            && slug != "exit"
            && Target::from_id_str(slug).is_none()
            && slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    }

    pub const fn is_exit(&self) -> bool {
        matches!(self, Self::Builtin(Target::Exit))
    }

    pub const fn is_builtin(&self) -> bool {
        matches!(self, Self::Builtin(_))
    }

    pub const fn is_custom(&self) -> bool {
        matches!(self, Self::Custom(_))
    }

    pub const fn as_builtin(&self) -> Option<Target> {
        match self {
            Self::Builtin(target) => Some(*target),
            Self::Custom(_) => None,
        }
    }

    pub const fn as_builtin_service(&self) -> Option<Target> {
        match self {
            Self::Builtin(Target::Exit) | Self::Custom(_) => None,
            Self::Builtin(target) => Some(*target),
        }
    }

    pub fn custom_slug(&self) -> Option<&str> {
        match self {
            Self::Custom(slug) => Some(slug.as_str()),
            Self::Builtin(_) => None,
        }
    }

    pub fn as_str(&self) -> Cow<'_, str> {
        match self {
            Self::Builtin(target) => Cow::Borrowed(target.id_str()),
            Self::Custom(slug) => Cow::Owned(format!("{CUSTOM_SERVICE_PREFIX}{slug}")),
        }
    }

    /// Strict parser used by serde (`themes.json`, `filter-groups.json`, etc.):
    /// accepts the 14 exact built-in lowercase strings and `"custom:<slug>"`,
    /// rejecting `"exit"` and arbitrary strings.
    pub fn parse_strict(raw: &str) -> Option<Self> {
        if let Some(target) = Target::from_id_str(raw) {
            return Some(Self::Builtin(target));
        }
        let slug = raw.strip_prefix(CUSTOM_SERVICE_PREFIX)?;
        Self::is_valid_custom_slug(slug).then(|| Self::Custom(slug.to_owned()))
    }

    /// Lenient parser for external inputs (Concord service names, JS queries):
    /// accepts case-insensitive built-ins, `"disney-plus"` / `"prime-video"`,
    /// and `"custom:<slug>"`.
    pub fn parse_lenient(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some(strict) = Self::parse_strict(trimmed) {
            return Some(strict);
        }
        let lower = trimmed.to_ascii_lowercase();
        if let Some(strict) = Self::parse_strict(&lower) {
            return Some(strict);
        }
        match lower.as_str() {
            "disney-plus" | "disney+" => Some(Self::Builtin(Target::Disney)),
            "prime-video" | "primevideo" => Some(Self::Builtin(Target::Prime)),
            _ => None,
        }
    }
}

impl From<Target> for ServiceId {
    fn from(target: Target) -> Self {
        Self::Builtin(target)
    }
}

impl fmt::Display for ServiceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

impl Serialize for ServiceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::Builtin(Target::Exit) => Err(ser::Error::custom("exit is not a service id")),
            Self::Builtin(target) => serializer.serialize_str(target.id_str()),
            Self::Custom(slug) => {
                if !Self::is_valid_custom_slug(slug) {
                    return Err(ser::Error::custom("invalid custom service slug"));
                }
                serializer.serialize_str(&format!("{CUSTOM_SERVICE_PREFIX}{slug}"))
            }
        }
    }
}

impl<'de> Deserialize<'de> for ServiceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_strict(&raw)
            .ok_or_else(|| de::Error::custom(format!("unknown or invalid service id: {raw}")))
    }
}

/// Wire serde helpers for IPC messages (`Action::Probe`, `Event::Probe`, etc.)
/// that may legitimately carry `ServiceId::EXIT` alongside the 14 built-in and
/// user-defined custom services. Saved config/theme JSON continues to use the
/// strict `Serialize`/`Deserialize` impl above, which rejects `"exit"`.
pub mod wire {
    use super::*;

    pub fn serialize<S: Serializer>(
        id: &ServiceId,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match id {
            ServiceId::Builtin(Target::Exit) => serializer.serialize_str("exit"),
            other => other.serialize(serializer),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<ServiceId, D::Error> {
        let raw = String::deserialize(deserializer)?;
        if raw == "exit" {
            return Ok(ServiceId::EXIT);
        }
        ServiceId::parse_strict(&raw)
            .ok_or_else(|| de::Error::custom(format!("unknown or invalid wire service id: {raw}")))
    }

    pub mod vec {
        use super::*;

        pub fn serialize<S: Serializer>(
            ids: &[ServiceId],
            serializer: S,
        ) -> std::result::Result<S::Ok, S::Error> {
            use serde::ser::SerializeSeq;
            let mut seq = serializer.serialize_seq(Some(ids.len()))?;
            for id in ids {
                let s = id.as_str();
                seq.serialize_element(s.as_ref())?;
            }
            seq.end()
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> std::result::Result<Vec<ServiceId>, D::Error> {
            let raws = Vec::<String>::deserialize(deserializer)?;
            raws.into_iter()
                .map(|raw| {
                    if raw == "exit" {
                        Ok(ServiceId::EXIT)
                    } else {
                        ServiceId::parse_strict(&raw).ok_or_else(|| {
                            de::Error::custom(format!("unknown or invalid wire service id: {raw}"))
                        })
                    }
                })
                .collect()
        }
    }
}
