//! The catalogue index: what can be installed, and what must be switched off.
//!
//! Invariants: read with a size cap; entries and revocations are bounded; every entry is checked as
//! hard as a manifest; an index that has expired, or is older than one already seen, is refused (the
//! clock and the last seen version are passed in, this crate has neither). Signatures over the index are
//! a later gate; until then only first-party entries are admitted to a release build.

use crate::id::{AppId, ExtensionId};
use crate::manifest::{Kind, MAX_APPS, Manifest, is_sha256_hex, valid_https_url};
use crate::text::{Lines, validate_text};
use crate::tier::{Policy, Tier};
use crate::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

pub const MAX_INDEX_BYTES: usize = 1024 * 1024;
pub const MAX_ENTRIES: usize = 2000;
pub const MAX_REVOCATIONS: usize = 2000;
pub const SCHEMA: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    pub id: ExtensionId,
    pub version: Version,
    pub kind: Kind,
    pub name: String,
    pub tier: Tier,
    pub url: String,
    pub sha256: String,
    pub size: u64,
    pub apps: Vec<AppId>,
    /// The craft.ing listing's stable `public_id`, when this release is its current offer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_project_id: Option<String>,
}

/// An extension (or every version of it below `below`) that must be turned off wherever it is installed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revocation {
    pub id: ExtensionId,
    /// Revoke versions strictly below this one. Absent means every version.
    #[serde(default)]
    pub below: Option<Version>,
    /// Withdraw only this archive, optionally in addition to the range in `below`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    pub schema: u32,
    /// Grows with every published index. Used to refuse a replayed older one.
    pub version: u64,
    /// Unix seconds after which the index must not be trusted.
    pub expires_at: u64,
    pub entries: Vec<IndexEntry>,
    #[serde(default)]
    pub revoked: Vec<Revocation>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexError {
    TooLarge,
    NotReadable,
    UnsupportedSchema(u32),
    Expired,
    Older,
    TooManyEntries,
    TooManyRevocations,
    BadEntry,
    DuplicateEntry,
    DuplicateProjectOffer,
    BadRevocation,
    PackageMismatch,
}

impl fmt::Display for IndexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IndexError::TooLarge => "the catalogue is too large",
            IndexError::NotReadable => "the catalogue cannot be read",
            IndexError::UnsupportedSchema(_) => "the catalogue is in a newer format than this app knows",
            IndexError::Expired => "the catalogue is out of date",
            IndexError::Older => "the catalogue is older than one already seen",
            IndexError::TooManyEntries => "the catalogue lists too many items",
            IndexError::TooManyRevocations => "the catalogue lists too many withdrawn items",
            IndexError::BadEntry => "the catalogue has an item that is not valid",
            IndexError::DuplicateEntry => "the catalogue lists the same item twice",
            IndexError::DuplicateProjectOffer => "the catalogue offers two downloads for the same Craft Hub listing",
            IndexError::BadRevocation => "the catalogue has a withdrawn item that is not valid",
            IndexError::PackageMismatch => "the downloaded package does not match its catalogue listing",
        })
    }
}

impl std::error::Error for IndexError {}

impl IndexEntry {
    /// Checks the record's fields. The caller verifies where the record came from.
    pub fn check(&self) -> Result<(), IndexError> {
        let policy = Policy::standard();
        let limits = self.kind.limits();
        let ok = validate_text(&self.name, 64, Lines::One).is_ok()
            && valid_https_url(&self.url, 300)
            && is_sha256_hex(&self.sha256)
            && self.size <= limits.max_total
            && !self.apps.is_empty()
            && self.apps.len() <= MAX_APPS
            && self.apps.iter().collect::<BTreeSet<_>>().len() == self.apps.len()
            && self.hub_project_id.as_deref().is_none_or(|id| valid_hub_project_id(id) && github_release_asset(&self.url) && self.size > 0)
            && self.tier != Tier::FromFile
            && policy.check_id(self.tier, &self.id).is_ok();
        if ok { Ok(()) } else { Err(IndexError::BadEntry) }
    }

    /// Checks that the parsed package has the advertised identity and supports exactly the listed apps.
    pub fn check_manifest(&self, manifest: &Manifest) -> Result<(), IndexError> {
        if self.id != manifest.id
            || self.version != manifest.version
            || self.kind != manifest.kind
            || self.apps.len() != manifest.compat.len()
            || !manifest.compat.keys().all(|app| self.apps.contains(app))
        {
            return Err(IndexError::PackageMismatch);
        }
        Ok(())
    }
}

fn valid_hub_project_id(id: &str) -> bool {
    id.strip_prefix("project_").is_some_and(|payload| {
        payload.len() == 26
            && payload.starts_with(|c| matches!(c, '0'..='7'))
            && payload.bytes().all(|b| b"0123456789abcdefghjkmnpqrstvwxyz".contains(&b))
    })
}

/// Checks the shape of the download URL. The catalogue publisher verifies ownership of the repo.
fn github_release_asset(url: &str) -> bool {
    let Some(path) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    let mut parts = path.split('/');
    matches!((parts.next(), parts.next(), parts.next(), parts.next()), (Some(_), Some(_), Some("releases"), Some("download")))
        && parts.clone().count() >= 2
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
        && !path.contains(['?', '#', '\\'])
}

#[derive(Deserialize)]
struct Head {
    schema: u32,
}

impl Index {
    /// Reads an index. `now` is unix seconds; `newest_seen` is the highest index version this
    /// machine has accepted before (0 if none).
    pub fn parse(bytes: &[u8], now: u64, newest_seen: u64) -> Result<Self, IndexError> {
        if bytes.len() > MAX_INDEX_BYTES {
            return Err(IndexError::TooLarge);
        }
        let head: Head = serde_json::from_slice(bytes).map_err(|_| IndexError::NotReadable)?;
        if head.schema != SCHEMA {
            return Err(IndexError::UnsupportedSchema(head.schema));
        }
        let index: Index = serde_json::from_slice(bytes).map_err(|_| IndexError::NotReadable)?;
        if index.expires_at <= now {
            return Err(IndexError::Expired);
        }
        if index.version < newest_seen {
            return Err(IndexError::Older);
        }
        if index.entries.len() > MAX_ENTRIES {
            return Err(IndexError::TooManyEntries);
        }
        if index.revoked.len() > MAX_REVOCATIONS {
            return Err(IndexError::TooManyRevocations);
        }
        let mut seen = BTreeSet::new();
        let mut project_offers = BTreeSet::new();
        for entry in &index.entries {
            entry.check()?;
            if !seen.insert((&entry.id, entry.version)) {
                return Err(IndexError::DuplicateEntry);
            }
            if let Some(project) = &entry.hub_project_id
                && !project_offers.insert(project)
            {
                return Err(IndexError::DuplicateProjectOffer);
            }
        }
        for r in &index.revoked {
            if validate_text(&r.reason, 200, Lines::One).is_err() || r.sha256.as_deref().is_some_and(|hash| !is_sha256_hex(hash)) {
                return Err(IndexError::BadRevocation);
            }
        }
        Ok(index)
    }

    /// Entries this build may offer: the policy decides which tiers count.
    pub fn admitted<'a>(&'a self, policy: &Policy) -> impl Iterator<Item = &'a IndexEntry> + use<'a> {
        let policy = *policy;
        self.entries.iter().filter(move |e| policy.admit(e.tier).is_ok())
    }

    /// Resolves a craft.ing listing's `public_id` against an authenticated catalogue.
    /// The caller verifies authenticity and rollback protection before using the catalogue.
    pub fn pinned_for_hub_project(&self, public_id: &str, now: u64, policy: &Policy) -> Option<&IndexEntry> {
        if self.expires_at <= now {
            return None;
        }
        self.admitted(policy).find(|entry| {
            entry.hub_project_id.as_deref() == Some(public_id)
                && !self.is_revoked(&entry.id, entry.version)
                && !self.revoked.iter().any(|r| r.sha256.as_deref() == Some(&entry.sha256))
        })
    }

    /// True when this id and version has been withdrawn.
    pub fn is_revoked(&self, id: &ExtensionId, version: Version) -> bool {
        self.revoked.iter().any(|r| &r.id == id && r.below.map_or(r.sha256.is_none(), |limit| version < limit))
    }
}

#[cfg(test)]
mod tests;
