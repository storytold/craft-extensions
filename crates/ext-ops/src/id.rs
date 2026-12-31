//! Validated identifiers used by the operations kit.
//!
//! Invariants: identifiers use narrow ASCII alphabets and bounded lengths so look-alike names,
//! invisible formatting, control characters, and oversized strings are refused at construction
//! and during deserialization.

use craft_ext_core::id::{AppId, ExtensionId, IdError};
use craft_ext_core::text::{Lines, TextError, validate_text};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

pub const MAX_OP_ID: usize = 96;
pub const MAX_CONTRIBUTION_NAME: usize = 64;
pub const MAX_CLIENT_ID: usize = 64;
pub const MAX_APP_SCOPE_NAME: usize = 64;

/// Why an identifier was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpsIdError {
    Empty,
    TooLong,
    BadCharacter,
    BadShape,
}

impl fmt::Display for OpsIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OpsIdError::Empty => "the identifier is empty",
            OpsIdError::TooLong => "the identifier is too long",
            OpsIdError::BadCharacter => "the identifier contains a character that is not allowed",
            OpsIdError::BadShape => "the identifier does not have the expected format",
        })
    }
}

impl std::error::Error for OpsIdError {}

fn map_core_id_error(err: IdError) -> OpsIdError {
    match err {
        IdError::Empty => OpsIdError::Empty,
        IdError::TooLong => OpsIdError::TooLong,
        IdError::BadCharacter => OpsIdError::BadCharacter,
        IdError::BadShape => OpsIdError::BadShape,
    }
}

fn is_lower_alnum(c: char) -> bool {
    matches!(c, 'a'..='z' | '0'..='9')
}

pub(crate) fn validate_dotted_lower(text: &str, max_len: usize) -> Result<(), OpsIdError> {
    if text.is_empty() {
        return Err(OpsIdError::Empty);
    }
    if text.len() > max_len {
        return Err(OpsIdError::TooLong);
    }
    if !text.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '-' | '_')) {
        return Err(OpsIdError::BadCharacter);
    }
    let mut segments = 0usize;
    for segment in text.split('.') {
        segments += 1;
        let first_ok = segment.chars().next().is_some_and(is_lower_alnum);
        let last_ok = segment.chars().next_back().is_some_and(is_lower_alnum);
        if !first_ok || !last_ok {
            return Err(OpsIdError::BadShape);
        }
    }
    if segments < 2 {
        return Err(OpsIdError::BadShape);
    }
    Ok(())
}

fn validate_single_lower_segment(text: &str, max_len: usize) -> Result<(), OpsIdError> {
    if text.is_empty() {
        return Err(OpsIdError::Empty);
    }
    if text.len() > max_len {
        return Err(OpsIdError::TooLong);
    }
    if !text.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '-' | '_')) {
        return Err(OpsIdError::BadCharacter);
    }
    let first_ok = text.chars().next().is_some_and(is_lower_alnum);
    let last_ok = text.chars().next_back().is_some_and(is_lower_alnum);
    if !first_ok || !last_ok {
        return Err(OpsIdError::BadShape);
    }
    Ok(())
}

/// A validated operation identifier such as `layer.transform` or `plugin.install`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct OpId(String);

impl OpId {
    pub fn new(text: &str) -> Result<Self, OpsIdError> {
        validate_dotted_lower(text, MAX_OP_ID)?;
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OpId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        OpId::new(&text).map_err(serde::de::Error::custom)
    }
}

/// A validated contribution name within a package, such as `halftone`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ContributionName(String);

impl ContributionName {
    pub fn new(text: &str) -> Result<Self, OpsIdError> {
        validate_single_lower_segment(text, MAX_CONTRIBUTION_NAME)?;
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ContributionName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ContributionName {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ContributionName::new(&text).map_err(serde::de::Error::custom)
    }
}

/// A validated contribution identifier formatted as `<extension-id>/<contribution-name>`.
#[derive(Clone, Debug)]
pub struct ContributionId {
    extension: ExtensionId,
    contribution: ContributionName,
    raw: String,
}

impl ContributionId {
    pub fn new(text: &str) -> Result<Self, OpsIdError> {
        if text.is_empty() {
            return Err(OpsIdError::Empty);
        }
        let Some((ext_str, contrib_str)) = text.split_once('/') else {
            return Err(OpsIdError::BadShape);
        };
        if contrib_str.contains('/') {
            return Err(OpsIdError::BadShape);
        }
        let extension = ExtensionId::new(ext_str).map_err(map_core_id_error)?;
        let contribution = ContributionName::new(contrib_str)?;
        Ok(Self { extension, contribution, raw: text.to_string() })
    }

    pub fn from_parts(extension: ExtensionId, contribution: ContributionName) -> Self {
        let raw = format!("{extension}/{contribution}");
        Self { extension, contribution, raw }
    }

    pub fn extension(&self) -> &ExtensionId {
        &self.extension
    }

    pub fn contribution(&self) -> &ContributionName {
        &self.contribution
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl PartialEq for ContributionId {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for ContributionId {}

impl Hash for ContributionId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl PartialOrd for ContributionId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ContributionId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl fmt::Display for ContributionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for ContributionId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for ContributionId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ContributionId::new(&text).map_err(serde::de::Error::custom)
    }
}

/// A validated identifier for an attached automation client.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ClientId(String);

impl ClientId {
    pub fn new(text: &str) -> Result<Self, OpsIdError> {
        if let Err(err) = validate_text(text, MAX_CLIENT_ID, Lines::One) {
            return Err(match err {
                TextError::Empty | TextError::NothingVisible => OpsIdError::Empty,
                TextError::TooLong => OpsIdError::TooLong,
                TextError::ControlCharacter | TextError::InvisibleFormatting | TextError::NewlineNotAllowed => OpsIdError::BadCharacter,
            });
        }
        if text.len() > MAX_CLIENT_ID {
            return Err(OpsIdError::TooLong);
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(OpsIdError::BadCharacter);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ClientId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ClientId::new(&text).map_err(serde::de::Error::custom)
    }
}

/// An app-defined document scope formatted as `<app-id>:<scope-name>`.
#[derive(Clone, Debug)]
pub struct AppScopeName {
    app: AppId,
    scope: String,
    raw: String,
}

impl AppScopeName {
    pub fn new(text: &str) -> Result<Self, OpsIdError> {
        if text.is_empty() {
            return Err(OpsIdError::Empty);
        }
        if text.len() > MAX_APP_SCOPE_NAME {
            return Err(OpsIdError::TooLong);
        }
        let Some((app_str, scope_str)) = text.split_once(':') else {
            return Err(OpsIdError::BadShape);
        };
        if scope_str.contains(':') {
            return Err(OpsIdError::BadShape);
        }
        let app = AppId::new(app_str).map_err(map_core_id_error)?;
        validate_single_lower_segment(scope_str, MAX_APP_SCOPE_NAME)?;
        Ok(Self { app, scope: scope_str.to_string(), raw: text.to_string() })
    }

    pub fn app(&self) -> &AppId {
        &self.app
    }

    pub fn scope(&self) -> &str {
        &self.scope
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }
}

impl PartialEq for AppScopeName {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for AppScopeName {}

impl Hash for AppScopeName {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl PartialOrd for AppScopeName {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for AppScopeName {
    fn cmp(&self, other: &Self) -> Ordering {
        self.raw.cmp(&other.raw)
    }
}

impl fmt::Display for AppScopeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl Serialize for AppScopeName {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for AppScopeName {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        AppScopeName::new(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_id_accepts_dotted_lowercase_and_rejects_invalid() {
        for ok in ["layer.transform", "plugin.install", "a1.b_2-c", "doc.export.pdf"] {
            let parsed = OpId::new(ok).unwrap();
            assert_eq!(parsed.as_str(), ok);
            assert_eq!(parsed.to_string(), ok);
        }
        let exact_max = format!("a.{}", "b".repeat(94));
        assert_eq!(exact_max.len(), 96);
        assert!(OpId::new(&exact_max).is_ok());

        let too_long = format!("a.{}", "b".repeat(95));
        assert_eq!(OpId::new(&too_long), Err(OpsIdError::TooLong));

        assert_eq!(OpId::new(""), Err(OpsIdError::Empty));
        for bad_shape in ["single", ".a.b", "a..b", "a.b.", "a.-b", "a._b", "a.b-", "a.b_"] {
            assert_eq!(OpId::new(bad_shape), Err(OpsIdError::BadShape), "{bad_shape:?}");
        }
        for bad_char in ["Layer.transform", "a.b\u{200b}", "a.\u{202e}b", "a.b c", "a/b.c", "a.b\0"] {
            assert_eq!(OpId::new(bad_char), Err(OpsIdError::BadCharacter), "{bad_char:?}");
        }
    }

    #[test]
    fn contribution_id_parses_extension_and_name() {
        let cid = ContributionId::new("io.github.ink.grain/halftone").unwrap();
        assert_eq!(cid.extension().as_str(), "io.github.ink.grain");
        assert_eq!(cid.contribution().as_str(), "halftone");
        assert_eq!(cid.as_str(), "io.github.ink.grain/halftone");
        assert_eq!(cid.to_string(), "io.github.ink.grain/halftone");

        let c_name = ContributionName::new("halftone_2-pro").unwrap();
        assert_eq!(c_name.as_str(), "halftone_2-pro");
        assert_eq!(ContributionName::new(&"a".repeat(65)), Err(OpsIdError::TooLong));

        for bad in [
            "",
            "io.github.ink.grain",
            "io.github.ink.grain/a/b",
            "single/halftone",
            "io.github.ink.grain/",
            "/halftone",
            "io.github.ink.grain/Halftone",
            "Io.github.ink.grain/halftone",
            "io.github.ink.grain/-bad",
            "io.github.ink.grain/bad_",
            "io.github.ink.grain/has.dot",
        ] {
            assert!(ContributionId::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn client_id_and_app_scope_name_validate_strictly() {
        assert_eq!(ClientId::new("claude-desktop_1.0").unwrap().as_str(), "claude-desktop_1.0");
        assert!(ClientId::new(&"a".repeat(64)).is_ok());
        assert_eq!(ClientId::new(&"a".repeat(65)), Err(OpsIdError::TooLong));
        for bad in ["", "   ", "bad\nline", "bad\rline", "bad\0null", "bad\tclient", "café", "bad\u{202e}id", "bad\u{200b}id"] {
            assert!(ClientId::new(bad).is_err(), "{bad:?}");
        }

        let scope = AppScopeName::new("filmcraft:markers").unwrap();
        assert_eq!(scope.app().as_str(), "filmcraft");
        assert_eq!(scope.scope(), "markers");
        assert_eq!(scope.as_str(), "filmcraft:markers");
        assert!(AppScopeName::new("pdf-craft2:form_fields-1").is_ok());
        assert_eq!(AppScopeName::new(&format!("app:{}", "a".repeat(61))), Err(OpsIdError::TooLong));
        for bad in [
            "",
            "filmcraft",
            "filmcraft:",
            ":markers",
            "filmcraft:a:b",
            "FilmCraft:markers",
            "filmcraft:Markers",
            "1app:markers",
            "filmcraft:-markers",
            "filmcraft:markers_",
            "filmcraft:a.b",
        ] {
            assert!(AppScopeName::new(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn serde_deserialize_never_bypasses_validation() {
        let too_long = format!("\"{}\"", "a".repeat(129));
        for hostile in ["\"Layer.Transform\"", "\"a.\u{202e}b\"", "\"a.\u{200b}b\"", "\"org.exаmple\"", &too_long] {
            assert!(serde_json::from_str::<OpId>(hostile).is_err(), "OpId: {hostile}");
            assert!(serde_json::from_str::<ContributionName>(hostile).is_err(), "ContributionName: {hostile}");
            assert!(serde_json::from_str::<ContributionId>(hostile).is_err(), "ContributionId: {hostile}");
            assert!(serde_json::from_str::<AppScopeName>(hostile).is_err(), "AppScopeName: {hostile}");
        }
        for hostile_client in ["\"\"", "\"a\u{202e}b\"", "\"a\u{200b}b\"", "\"café\"", "\"a\\nb\"", &too_long] {
            assert!(serde_json::from_str::<ClientId>(hostile_client).is_err(), "ClientId: {hostile_client}");
        }

        let op = OpId::new("layer.transform").unwrap();
        let json = serde_json::to_string(&op).unwrap();
        assert_eq!(json, "\"layer.transform\"");
        assert_eq!(serde_json::from_str::<OpId>(&json).unwrap(), op);
    }

    #[test]
    fn messages_are_plain_language() {
        for err in [OpsIdError::Empty, OpsIdError::TooLong, OpsIdError::BadCharacter, OpsIdError::BadShape] {
            let text = err.to_string().to_lowercase();
            for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
                assert!(!text.contains(jargon), "jargon {jargon} in {text}");
            }
        }
    }
}
