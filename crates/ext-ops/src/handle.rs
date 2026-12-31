//! Revision-carrying handles, opaque file tokens, and artifact roles.
//!
//! Invariants: plugins never see raw filesystem paths; files arrive as opaque host-minted tokens,
//! and document/object handles carry the document revision they were captured at so stale writes
//! fail cleanly.

use crate::id::{OpsIdError, validate_dotted_lower};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const MAX_FILE_TOKEN: usize = 128;
pub const MAX_ARTIFACT_ROLE: usize = 64;

/// Why a handle token or role was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandleError {
    Empty,
    TooLong,
    BadCharacter,
    BadShape,
}

impl fmt::Display for HandleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            HandleError::Empty => "the handle value is empty",
            HandleError::TooLong => "the handle value is too long",
            HandleError::BadCharacter => "the handle value contains a character that is not allowed",
            HandleError::BadShape => "the handle value does not have the expected format",
        })
    }
}

impl std::error::Error for HandleError {}

/// Error returned when a handle's revision no longer matches the document's current revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaleDocument {
    pub doc: DocId,
    pub expected: DocRevision,
    pub current: DocRevision,
}

impl fmt::Display for StaleDocument {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the document changed since this action started (expected revision {}, current revision {})", self.expected.0, self.current.0)
    }
}

impl std::error::Error for StaleDocument {}

/// Opaque document identifier issued by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DocId(pub u64);

/// Monotonic document revision issued by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DocRevision(pub u64);

/// A handle to a document at a specific revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DocHandle {
    pub id: DocId,
    pub revision: DocRevision,
}

impl DocHandle {
    pub fn new(id: DocId, revision: DocRevision) -> Self {
        Self { id, revision }
    }

    pub fn check_current(&self, current: DocRevision) -> Result<(), StaleDocument> {
        if self.revision == current { Ok(()) } else { Err(StaleDocument { doc: self.id, expected: self.revision, current }) }
    }
}

/// A handle to an object inside a document at a specific document revision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ObjectHandle {
    pub doc: DocId,
    pub object: u64,
    pub revision: DocRevision,
}

impl ObjectHandle {
    pub fn new(doc: DocId, object: u64, revision: DocRevision) -> Self {
        Self { doc, object, revision }
    }

    pub fn check_current(&self, current: DocRevision) -> Result<(), StaleDocument> {
        if self.revision == current { Ok(()) } else { Err(StaleDocument { doc: self.doc, expected: self.revision, current }) }
    }
}

/// Opaque host-minted token identifying a user-picked file or folder.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct FileToken(String);

impl FileToken {
    pub fn new(text: &str) -> Result<Self, HandleError> {
        if text.is_empty() {
            return Err(HandleError::Empty);
        }
        if text.len() > MAX_FILE_TOKEN {
            return Err(HandleError::TooLong);
        }
        if !text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.')) {
            return Err(HandleError::BadCharacter);
        }
        if text == "." || text.contains("..") {
            return Err(HandleError::BadShape);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FileToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for FileToken {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        FileToken::new(&text).map_err(serde::de::Error::custom)
    }
}

/// Which file location an operation intends to read or write.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileTarget {
    PickedItem(FileToken),
    InPickedFolder { folder: FileToken, item: FileToken },
    OwnStorage,
}

/// Validated role describing a produced artifact (for example `export.video`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct ArtifactRole(String);

impl ArtifactRole {
    pub fn new(text: &str) -> Result<Self, HandleError> {
        validate_dotted_lower(text, MAX_ARTIFACT_ROLE).map_err(|err| match err {
            OpsIdError::Empty => HandleError::Empty,
            OpsIdError::TooLong => HandleError::TooLong,
            OpsIdError::BadCharacter => HandleError::BadCharacter,
            OpsIdError::BadShape => HandleError::BadShape,
        })?;
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ArtifactRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ArtifactRole {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        ArtifactRole::new(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doc_handle_staleness_and_file_target_round_trip() {
        let doc = DocHandle::new(DocId(7), DocRevision(3));
        assert_eq!(doc.check_current(DocRevision(3)), Ok(()));
        assert_eq!(doc.check_current(DocRevision(4)), Err(StaleDocument { doc: DocId(7), expected: DocRevision(3), current: DocRevision(4) }));

        let obj = ObjectHandle::new(DocId(7), 99, DocRevision(3));
        assert_eq!(obj.check_current(DocRevision(3)), Ok(()));
        assert!(obj.check_current(DocRevision(5)).is_err());

        let tok = FileToken::new("tok_folder-01.abc").unwrap();
        let item = FileToken::new("item_02").unwrap();
        for target in
            [FileTarget::PickedItem(tok.clone()), FileTarget::InPickedFolder { folder: tok.clone(), item: item.clone() }, FileTarget::OwnStorage]
        {
            let json = serde_json::to_string(&target).unwrap();
            let round_trip: FileTarget = serde_json::from_str(&json).unwrap();
            assert_eq!(round_trip, target);
        }
    }

    #[test]
    fn serde_deserialize_never_bypasses_validation() {
        let exact_token = "a".repeat(128);
        assert!(FileToken::new(&exact_token).is_ok());
        let too_long_token = "a".repeat(129);
        assert_eq!(FileToken::new(&too_long_token), Err(HandleError::TooLong));

        let too_long_json = format!("\"{too_long_token}\"");
        for bad_tok in [
            "\"\"",
            "\"a..b\"",
            "\"../secret\"",
            "\"a/b\"",
            "\"a\\\\b\"",
            "\"has space\"",
            "\"a\u{202e}b\"",
            "\"a\u{200b}b\"",
            "\"café\"",
            &too_long_json,
        ] {
            assert!(serde_json::from_str::<FileToken>(bad_tok).is_err(), "FileToken: {bad_tok}");
        }

        assert!(ArtifactRole::new("export.video").is_ok());
        assert!(ArtifactRole::new(&format!("a.{}", "b".repeat(62))).is_ok());
        assert_eq!(ArtifactRole::new(&format!("a.{}", "b".repeat(63))), Err(HandleError::TooLong));
        for bad_role in
            ["\"\"", "\"single\"", "\"Export.Video\"", "\"a..b\"", "\"a.\u{202e}b\"", "\"a.\u{200b}b\"", "\"org.exаmple\"", &too_long_json]
        {
            assert!(serde_json::from_str::<ArtifactRole>(bad_role).is_err(), "ArtifactRole: {bad_role}");
        }
    }

    #[test]
    fn messages_are_plain_language() {
        let stale = StaleDocument { doc: DocId(1), expected: DocRevision(2), current: DocRevision(3) };
        let texts = [
            HandleError::Empty.to_string(),
            HandleError::TooLong.to_string(),
            HandleError::BadCharacter.to_string(),
            HandleError::BadShape.to_string(),
            stale.to_string(),
        ];
        for text in texts {
            let lower = text.to_lowercase();
            for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
                assert!(!lower.contains(jargon), "jargon {jargon} in {text}");
            }
        }
    }
}
