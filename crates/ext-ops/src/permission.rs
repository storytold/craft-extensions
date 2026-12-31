//! Canonical permissions, static domain validation, normalized capability sets, and machine policy.
//!
//! Invariants:
//! - Every permission serializes as one flat canonical string matching `manifest.permissions` and CLI syntax.
//! - `Domain` statically refuses IP literals, loopback/local/internal names, ports, credentials, wildcards,
//!   and uppercase characters at construction and deserialization.
//! - `Account` is intentionally absent from the first release (ARCHITECTURE.md §8).

use crate::handle::FileToken;
use crate::id::{AppScopeName, OpId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;

const RESERVED_LOCAL_TLDS: &[&str] = &["localhost", "local", "internal", "arpa", "localdomain"];

/// Why a permission string or domain was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionError {
    Empty,
    UnknownFamily,
    BadAccess,
    BadScope,
    BadDomain,
    BadToken,
}

impl fmt::Display for PermissionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PermissionError::Empty => "the permission is empty",
            PermissionError::UnknownFamily => "the permission kind is not recognized",
            PermissionError::BadAccess => "the permission access mode is not recognized",
            PermissionError::BadScope => "the permission scope is not valid",
            PermissionError::BadDomain => "the network domain must be a valid public host name",
            PermissionError::BadToken => "the file or folder token in the permission is not valid",
        })
    }
}

impl std::error::Error for PermissionError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DocumentAccess {
    Read,
    Edit,
}

impl DocumentAccess {
    fn as_str(self) -> &'static str {
        match self {
            DocumentAccess::Read => "read",
            DocumentAccess::Edit => "edit",
        }
    }

    fn parse(text: &str) -> Result<Self, PermissionError> {
        match text {
            "read" => Ok(DocumentAccess::Read),
            "edit" => Ok(DocumentAccess::Edit),
            _ => Err(PermissionError::BadAccess),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DocumentScope {
    Selection,
    CurrentDocument,
    AllOpenDocuments,
    /// App-defined sub-scope of the current document (hosts must still filter objects to the named scope).
    AppScoped(AppScopeName),
}

impl DocumentScope {
    /// True when `self` covers everything `other` covers.
    pub fn subsumes(&self, other: &Self) -> bool {
        match (self, other) {
            (DocumentScope::AllOpenDocuments, DocumentScope::AllOpenDocuments | DocumentScope::CurrentDocument | DocumentScope::Selection) => true,
            (DocumentScope::CurrentDocument, DocumentScope::CurrentDocument | DocumentScope::Selection) => true,
            (DocumentScope::Selection, DocumentScope::Selection) => true,
            (DocumentScope::AppScoped(a), DocumentScope::AppScoped(b)) => a == b,
            _ => false,
        }
    }

    /// Returns the narrower scope if the two scopes overlap.
    pub fn narrower(&self, other: &Self) -> Option<Self> {
        if self.subsumes(other) {
            Some(other.clone())
        } else if other.subsumes(self) {
            Some(self.clone())
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FileAccess {
    Read,
    Write,
}

impl FileAccess {
    fn as_str(self) -> &'static str {
        match self {
            FileAccess::Read => "read",
            FileAccess::Write => "write",
        }
    }

    fn parse(text: &str) -> Result<Self, PermissionError> {
        match text {
            "read" => Ok(FileAccess::Read),
            "write" => Ok(FileAccess::Write),
            _ => Err(PermissionError::BadAccess),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileScope {
    PickedItem,
    PickedFolder(FileToken),
    OwnStorage,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ClipboardAccess {
    Read,
    Write,
}

impl ClipboardAccess {
    fn as_str(self) -> &'static str {
        match self {
            ClipboardAccess::Read => "read",
            ClipboardAccess::Write => "write",
        }
    }

    fn parse(text: &str) -> Result<Self, PermissionError> {
        match text {
            "read" => Ok(ClipboardAccess::Read),
            "write" => Ok(ClipboardAccess::Write),
            _ => Err(PermissionError::BadAccess),
        }
    }
}

/// A validated public lowercase ASCII DNS host name.
///
/// Rejects schemes, ports, paths, credentials, wildcards, IPv4/IPv6 literals (including numeric/hex
/// encodings), single-label hosts, and reserved local suffixes (`localhost`, `local`, `internal`, `arpa`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(transparent)]
pub struct Domain(String);

impl Domain {
    pub fn new(text: &str) -> Result<Self, PermissionError> {
        if text.is_empty() || text.len() > MAX_DOMAIN_LEN {
            return Err(PermissionError::BadDomain);
        }
        if !text.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.')) {
            return Err(PermissionError::BadDomain);
        }
        let mut label_count = 0usize;
        let mut last_label = "";
        for label in text.split('.') {
            label_count += 1;
            if label.is_empty() || label.len() > MAX_DNS_LABEL_LEN {
                return Err(PermissionError::BadDomain);
            }
            let first_ok = label.bytes().next().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            let last_ok = label.bytes().last().is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
            if !first_ok || !last_ok {
                return Err(PermissionError::BadDomain);
            }
            last_label = label;
        }
        if label_count < 2 {
            return Err(PermissionError::BadDomain);
        }
        if RESERVED_LOCAL_TLDS.contains(&last_label) {
            return Err(PermissionError::BadDomain);
        }
        let alpha_tld = last_label.len() >= 2 && last_label.bytes().all(|b| b.is_ascii_lowercase());
        let punycode_tld = last_label.starts_with("xn--") && last_label.len() >= 5;
        if !alpha_tld && !punycode_tld {
            return Err(PermissionError::BadDomain);
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Domain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Domain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Domain::new(&text).map_err(serde::de::Error::custom)
    }
}

/// A single first-release capability permission.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Permission {
    Document { access: DocumentAccess, scope: DocumentScope },
    Files { access: FileAccess, scope: FileScope },
    Network { domain: Domain },
    Clipboard { access: ClipboardAccess },
}

impl Permission {
    pub fn parse(text: &str) -> Result<Self, PermissionError> {
        if text.is_empty() {
            return Err(PermissionError::Empty);
        }
        if let Some(rest) = text.strip_prefix("document.") {
            let Some((access_str, scope_str)) = rest.split_once('.') else {
                return Err(PermissionError::BadScope);
            };
            let access = DocumentAccess::parse(access_str)?;
            let scope = match scope_str {
                "selection" => DocumentScope::Selection,
                "current" => DocumentScope::CurrentDocument,
                "all" => DocumentScope::AllOpenDocuments,
                other => {
                    let Some(app_scope) = other.strip_prefix("app:") else {
                        return Err(PermissionError::BadScope);
                    };
                    let parsed = AppScopeName::new(app_scope).map_err(|_| PermissionError::BadScope)?;
                    DocumentScope::AppScoped(parsed)
                }
            };
            return Ok(Permission::Document { access, scope });
        }
        if let Some(rest) = text.strip_prefix("files.") {
            let Some((access_str, scope_str)) = rest.split_once('.') else {
                return Err(PermissionError::BadScope);
            };
            let access = FileAccess::parse(access_str)?;
            let scope = match scope_str {
                "picked-item" => FileScope::PickedItem,
                "own-storage" => FileScope::OwnStorage,
                other => {
                    let Some(tok_str) = other.strip_prefix("picked-folder:") else {
                        return Err(PermissionError::BadScope);
                    };
                    let token = FileToken::new(tok_str).map_err(|_| PermissionError::BadToken)?;
                    FileScope::PickedFolder(token)
                }
            };
            return Ok(Permission::Files { access, scope });
        }
        if let Some(domain_str) = text.strip_prefix("network.connect:") {
            let domain = Domain::new(domain_str)?;
            return Ok(Permission::Network { domain });
        }
        if let Some(access_str) = text.strip_prefix("clipboard.") {
            let access = ClipboardAccess::parse(access_str)?;
            return Ok(Permission::Clipboard { access });
        }
        Err(PermissionError::UnknownFamily)
    }

    /// True when this permission is granted without an explicit consent prompt for active session
    /// plugins (still subject to grant liveness and [`MachinePolicy::allow_plugin_own_storage`]).
    pub fn is_always_free(&self) -> bool {
        matches!(self, Permission::Files { scope: FileScope::OwnStorage, .. })
    }

    fn subsumes(&self, other: &Self) -> bool {
        match (self, other) {
            (Permission::Document { access: a1, scope: s1 }, Permission::Document { access: a2, scope: s2 }) => a1 == a2 && s1.subsumes(s2),
            _ => self == other,
        }
    }
}

impl fmt::Display for Permission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Permission::Document { access, scope } => match scope {
                DocumentScope::Selection => write!(f, "document.{}.selection", access.as_str()),
                DocumentScope::CurrentDocument => write!(f, "document.{}.current", access.as_str()),
                DocumentScope::AllOpenDocuments => write!(f, "document.{}.all", access.as_str()),
                DocumentScope::AppScoped(name) => write!(f, "document.{}.app:{name}", access.as_str()),
            },
            Permission::Files { access, scope } => match scope {
                FileScope::PickedItem => write!(f, "files.{}.picked-item", access.as_str()),
                FileScope::PickedFolder(token) => write!(f, "files.{}.picked-folder:{token}", access.as_str()),
                FileScope::OwnStorage => write!(f, "files.{}.own-storage", access.as_str()),
            },
            Permission::Network { domain } => write!(f, "network.connect:{domain}"),
            Permission::Clipboard { access } => write!(f, "clipboard.{}", access.as_str()),
        }
    }
}

impl FromStr for Permission {
    type Err = PermissionError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Permission::parse(s)
    }
}

impl Serialize for Permission {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Permission {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Permission::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// High-risk permission combination surfaced to users on setup and optional-consent prompts.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DangerCombination {
    DocumentReadAndNetwork { domains: Vec<Domain> },
    FilesReadAndNetwork { domains: Vec<Domain> },
    ClipboardReadAndNetwork { domains: Vec<Domain> },
}

/// A deterministic, sorted set of permissions with scope-aware normalization and intersection.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CapabilitySet(BTreeSet<Permission>);

impl CapabilitySet {
    pub fn empty() -> Self {
        Self(BTreeSet::new())
    }

    pub fn insert(&mut self, perm: Permission) -> bool {
        self.0.insert(perm)
    }

    pub fn contains(&self, perm: &Permission) -> bool {
        self.0.contains(perm)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> std::collections::btree_set::Iter<'_, Permission> {
        self.0.iter()
    }

    /// Removes permissions strictly subsumed by wider permissions in the same set.
    pub fn normalized(&self) -> Self {
        let mut out = BTreeSet::new();
        for perm in &self.0 {
            let strictly_subsumed = self.0.iter().any(|other| other != perm && other.subsumes(perm));
            if !strictly_subsumed {
                out.insert(perm.clone());
            }
        }
        Self(out)
    }

    /// True when a single required permission is satisfied by any permission in `self`.
    pub fn satisfies_one(&self, required: &Permission) -> bool {
        self.0.iter().any(|held| held.subsumes(required))
    }

    /// True when every permission in `required` is satisfied by `self` (strict; does not auto-allow `OwnStorage`).
    pub fn satisfies(&self, required: &Self) -> bool {
        required.0.iter().all(|req| self.satisfies_one(req))
    }

    /// Returns the normalized subset of `required` not covered by `self`.
    pub fn missing(&self, required: &Self) -> Self {
        let mut out = BTreeSet::new();
        for req in &required.0 {
            if !self.satisfies_one(req) {
                out.insert(req.clone());
            }
        }
        Self(out).normalized()
    }

    /// Like [`CapabilitySet::satisfies`], optionally treating always-free `OwnStorage` permissions as covered.
    pub fn satisfies_with_free_own_storage(&self, required: &Self, allow_own_storage: bool) -> bool {
        required.0.iter().all(|req| if req.is_always_free() { allow_own_storage } else { self.satisfies_one(req) })
    }

    /// Like [`CapabilitySet::missing`], optionally treating always-free `OwnStorage` permissions as covered.
    pub fn missing_with_free_own_storage(&self, required: &Self, allow_own_storage: bool) -> Self {
        let mut out = BTreeSet::new();
        for req in &required.0 {
            let covered = if req.is_always_free() { allow_own_storage } else { self.satisfies_one(req) };
            if !covered {
                out.insert(req.clone());
            }
        }
        Self(out).normalized()
    }

    /// Scope-aware intersection of two capability sets (for example `document.read.all ∩ document.read.selection = document.read.selection`).
    pub fn intersect(&self, other: &Self) -> Self {
        let mut out = BTreeSet::new();
        for lhs in &self.0 {
            for rhs in &other.0 {
                match (lhs, rhs) {
                    (Permission::Document { access: a1, scope: s1 }, Permission::Document { access: a2, scope: s2 }) if a1 == a2 => {
                        if let Some(narrow) = s1.narrower(s2) {
                            out.insert(Permission::Document { access: *a1, scope: narrow });
                        }
                    }
                    _ if lhs == rhs => {
                        out.insert(lhs.clone());
                    }
                    _ => {}
                }
            }
        }
        Self(out).normalized()
    }

    pub fn union(&self, other: &Self) -> Self {
        let mut out = self.0.clone();
        out.extend(other.0.iter().cloned());
        Self(out).normalized()
    }

    /// Detects combinations that could read user data and send it over the network.
    pub fn danger_combinations(&self) -> Vec<DangerCombination> {
        let domains: Vec<Domain> = self
            .0
            .iter()
            .filter_map(|p| match p {
                Permission::Network { domain } => Some(domain.clone()),
                _ => None,
            })
            .collect();
        if domains.is_empty() {
            return Vec::new();
        }
        let mut warnings = Vec::new();
        if self.0.iter().any(|p| matches!(p, Permission::Document { access: DocumentAccess::Read, .. })) {
            warnings.push(DangerCombination::DocumentReadAndNetwork { domains: domains.clone() });
        }
        if self.0.iter().any(|p| matches!(p, Permission::Files { access: FileAccess::Read, .. })) {
            warnings.push(DangerCombination::FilesReadAndNetwork { domains: domains.clone() });
        }
        if self.0.iter().any(|p| matches!(p, Permission::Clipboard { access: ClipboardAccess::Read })) {
            warnings.push(DangerCombination::ClipboardReadAndNetwork { domains });
        }
        warnings
    }

    /// Filters this capability set through machine-wide policy limits.
    pub fn apply_machine_policy(&self, policy: &MachinePolicy) -> Self {
        let mut out = BTreeSet::new();
        for perm in &self.0 {
            let allowed = match perm {
                Permission::Network { domain } => policy.allow_plugin_network && !policy.blocked_domains.contains(domain),
                Permission::Clipboard { .. } => policy.allow_plugin_clipboard,
                Permission::Files { scope: FileScope::OwnStorage, .. } => policy.allow_plugin_own_storage,
                Permission::Document { .. } | Permission::Files { .. } => true,
            };
            if allowed {
                out.insert(perm.clone());
            }
        }
        Self(out)
    }
}

impl FromIterator<Permission> for CapabilitySet {
    fn from_iter<T: IntoIterator<Item = Permission>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

fn default_true() -> bool {
    true
}

/// Optional machine-wide policy applied across all apps and callers.
///
/// Unknown fields are ignored during deserialization for forward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachinePolicy {
    #[serde(default = "default_true")]
    pub allow_plugin_network: bool,
    #[serde(default = "default_true")]
    pub allow_plugin_clipboard: bool,
    #[serde(default = "default_true")]
    pub allow_plugin_own_storage: bool,
    #[serde(default)]
    pub blocked_domains: BTreeSet<Domain>,
    #[serde(default)]
    pub denied_ops: BTreeSet<OpId>,
}

impl Default for MachinePolicy {
    fn default() -> Self {
        Self {
            allow_plugin_network: true,
            allow_plugin_clipboard: true,
            allow_plugin_own_storage: true,
            blocked_domains: BTreeSet::new(),
            denied_ops: BTreeSet::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::FileToken;
    use crate::id::{AppScopeName, OpId};

    #[test]
    fn domain_accepts_public_dns_and_rejects_obfuscated_local_targets() {
        for ok in ["api.example.com", "a-1.sub.example.co.uk", "cdn2.artcraft.dev", "sub.xn--nxasmq6b.com"] {
            let d = Domain::new(ok).unwrap();
            assert_eq!(d.as_str(), ok);
            assert_eq!(serde_json::to_string(&d).unwrap(), format!("\"{ok}\""));
            assert_eq!(serde_json::from_str::<Domain>(&format!("\"{ok}\"")).unwrap(), d);
        }

        let too_long_domain = format!("{}.{}.{}.{}.com", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(70));
        assert!(too_long_domain.len() > 253);
        let too_long_label = format!("{}.example.com", "a".repeat(64));

        for bad in [
            "",
            "localhost",
            "localhost.",
            "foo.localhost",
            "printer.local",
            "svc.internal",
            "1.0.0.127.in-addr.arpa",
            "host.localdomain",
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0x7f000001",
            "0x7f.0x0.0x0.0x1",
            "2130706433",
            "::1",
            "[::1]",
            "::ffff:127.0.0.1",
            "https://api.example.com",
            "api.example.com:443",
            "api.example.com/v1",
            "user@api.example.com",
            "*.example.com",
            "API.Example.com",
            "-bad.example.com",
            "bad-.example.com",
            ".example.com",
            "example.com.",
            "a..example.com",
            "singlelabel",
            &too_long_domain,
            &too_long_label,
        ] {
            assert!(Domain::new(bad).is_err(), "expected Domain::new to reject {bad:?}");
            assert!(serde_json::from_str::<Domain>(&format!("\"{bad}\"")).is_err(), "expected serde to reject {bad:?}");
        }
    }

    #[test]
    fn permission_canonical_string_round_trip() {
        let cases = [
            ("document.read.selection", Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::Selection }),
            ("document.edit.current", Permission::Document { access: DocumentAccess::Edit, scope: DocumentScope::CurrentDocument }),
            ("document.read.all", Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::AllOpenDocuments }),
            (
                "document.edit.app:filmcraft:markers",
                Permission::Document {
                    access: DocumentAccess::Edit,
                    scope: DocumentScope::AppScoped(AppScopeName::new("filmcraft:markers").unwrap()),
                },
            ),
            ("files.read.picked-item", Permission::Files { access: FileAccess::Read, scope: FileScope::PickedItem }),
            (
                "files.write.picked-folder:tok_1",
                Permission::Files { access: FileAccess::Write, scope: FileScope::PickedFolder(FileToken::new("tok_1").unwrap()) },
            ),
            ("files.write.own-storage", Permission::Files { access: FileAccess::Write, scope: FileScope::OwnStorage }),
            ("network.connect:api.example.com", Permission::Network { domain: Domain::new("api.example.com").unwrap() }),
            ("clipboard.read", Permission::Clipboard { access: ClipboardAccess::Read }),
            ("clipboard.write", Permission::Clipboard { access: ClipboardAccess::Write }),
        ];

        for (raw, expected) in cases {
            let parsed = Permission::parse(raw).unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
            let json = serde_json::to_string(&parsed).unwrap();
            assert_eq!(json, format!("\"{raw}\""));
            assert_eq!(serde_json::from_str::<Permission>(&json).unwrap(), expected);
        }

        assert!(Permission::parse("files.read.own-storage").unwrap().is_always_free());
        assert!(Permission::parse("files.write.own-storage").unwrap().is_always_free());
        assert!(!Permission::parse("files.read.picked-item").unwrap().is_always_free());

        for bad in [
            "",
            "account.use",
            "document.delete.selection",
            "document.read.unknown",
            "document.read.app:",
            "document.read.app:FilmCraft:markers",
            "files.read.picked-folder:",
            "files.read.picked-folder:../escape",
            "network.connect:127.0.0.1",
            "network.connect:localhost",
            "clipboard.clear",
            "document.read.selection.extra",
        ] {
            assert!(Permission::parse(bad).is_err(), "expected reject for {bad:?}");
            assert!(serde_json::from_str::<Permission>(&format!("\"{bad}\"")).is_err());
        }
    }

    #[test]
    fn capability_set_subsumption_and_asymmetric_intersection() {
        let p_sel_r = Permission::parse("document.read.selection").unwrap();
        let p_cur_r = Permission::parse("document.read.current").unwrap();
        let p_all_r = Permission::parse("document.read.all").unwrap();
        let p_all_e = Permission::parse("document.edit.all").unwrap();
        let p_app_1 = Permission::parse("document.read.app:filmcraft:markers").unwrap();
        let p_app_2 = Permission::parse("document.read.app:filmcraft:tracks").unwrap();
        let p_own = Permission::parse("files.write.own-storage").unwrap();

        let all_read = CapabilitySet::from_iter([p_all_r.clone()]);
        assert!(all_read.satisfies(&CapabilitySet::from_iter([p_sel_r.clone()])));
        assert!(all_read.satisfies(&CapabilitySet::from_iter([p_cur_r.clone()])));
        assert!(!all_read.satisfies(&CapabilitySet::from_iter([p_all_e.clone()])));
        assert!(!all_read.satisfies(&CapabilitySet::from_iter([p_app_1.clone()])));

        let all_edit = CapabilitySet::from_iter([p_all_e.clone()]);
        assert!(!all_edit.satisfies(&CapabilitySet::from_iter([p_sel_r.clone()])));

        let redundant = CapabilitySet::from_iter([p_sel_r.clone(), p_cur_r.clone(), p_all_r.clone(), p_app_1.clone()]);
        let normalized = redundant.normalized();
        assert_eq!(normalized.iter().cloned().collect::<Vec<_>>(), vec![p_all_r.clone(), p_app_1.clone()]);

        let lhs = CapabilitySet::from_iter([p_all_r.clone(), p_app_1.clone()]);
        let rhs = CapabilitySet::from_iter([p_sel_r.clone(), p_app_2.clone()]);
        let inter = lhs.intersect(&rhs);
        assert_eq!(inter.iter().cloned().collect::<Vec<_>>(), vec![p_sel_r.clone()]);

        let rhs_same_app = CapabilitySet::from_iter([p_cur_r.clone(), p_app_1.clone()]);
        assert_eq!(lhs.intersect(&rhs_same_app).iter().cloned().collect::<Vec<_>>(), vec![p_cur_r, p_app_1]);

        let empty = CapabilitySet::empty();
        let need_own = CapabilitySet::from_iter([p_own.clone()]);
        assert!(empty.satisfies_with_free_own_storage(&need_own, true));
        assert!(!empty.satisfies_with_free_own_storage(&need_own, false));
        assert_eq!(empty.missing_with_free_own_storage(&need_own, true), CapabilitySet::empty());
        assert_eq!(empty.missing_with_free_own_storage(&need_own, false), need_own);
    }

    #[test]
    fn danger_combinations_detects_read_plus_network() {
        let d_b = Domain::new("b.example.com").unwrap();
        let d_a = Domain::new("a.example.com").unwrap();

        let safe_edit_net =
            CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap(), Permission::Network { domain: d_a.clone() }]);
        assert!(safe_edit_net.danger_combinations().is_empty());

        let safe_read_only = CapabilitySet::from_iter([Permission::parse("document.read.all").unwrap()]);
        assert!(safe_read_only.danger_combinations().is_empty());

        let risky = CapabilitySet::from_iter([
            Permission::parse("document.read.selection").unwrap(),
            Permission::parse("files.read.picked-item").unwrap(),
            Permission::parse("clipboard.read").unwrap(),
            Permission::Network { domain: d_b.clone() },
            Permission::Network { domain: d_a.clone() },
        ]);
        assert_eq!(
            risky.danger_combinations(),
            vec![
                DangerCombination::DocumentReadAndNetwork { domains: vec![d_a.clone(), d_b.clone()] },
                DangerCombination::FilesReadAndNetwork { domains: vec![d_a.clone(), d_b.clone()] },
                DangerCombination::ClipboardReadAndNetwork { domains: vec![d_a, d_b] },
            ]
        );
    }

    #[test]
    fn machine_policy_ignores_unknown_fields_and_filters_capabilities() {
        let raw = r#"{
            "allow_plugin_network": true,
            "allow_plugin_clipboard": false,
            "allow_plugin_own_storage": false,
            "blocked_domains": ["blocked.example.com"],
            "denied_ops": ["plugin.install"],
            "future_flag": true
        }"#;
        let policy: MachinePolicy = serde_json::from_str(raw).unwrap();
        assert!(policy.allow_plugin_network);
        assert!(!policy.allow_plugin_clipboard);
        assert!(!policy.allow_plugin_own_storage);
        assert!(policy.denied_ops.contains(&OpId::new("plugin.install").unwrap()));

        let caps = CapabilitySet::from_iter([
            Permission::parse("document.read.current").unwrap(),
            Permission::parse("network.connect:allowed.example.com").unwrap(),
            Permission::parse("network.connect:blocked.example.com").unwrap(),
            Permission::parse("clipboard.read").unwrap(),
            Permission::parse("files.write.own-storage").unwrap(),
        ]);
        let filtered = caps.apply_machine_policy(&policy);
        assert_eq!(
            filtered.iter().cloned().collect::<Vec<_>>(),
            vec![Permission::parse("document.read.current").unwrap(), Permission::parse("network.connect:allowed.example.com").unwrap(),]
        );

        let no_net = MachinePolicy { allow_plugin_network: false, ..MachinePolicy::default() };
        let filtered_no_net = caps.apply_machine_policy(&no_net);
        assert!(!filtered_no_net.iter().any(|p| matches!(p, Permission::Network { .. })));
    }

    #[test]
    fn messages_are_plain_language() {
        for err in [
            PermissionError::Empty,
            PermissionError::UnknownFamily,
            PermissionError::BadAccess,
            PermissionError::BadScope,
            PermissionError::BadDomain,
            PermissionError::BadToken,
        ] {
            let text = err.to_string().to_lowercase();
            for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
                assert!(!text.contains(jargon), "jargon {jargon} in {text}");
            }
        }
    }
}
