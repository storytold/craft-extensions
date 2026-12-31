//! Grant records, generation counters, effective-authority intersection, and GUI optional-consent preflight.
//!
//! Invariants:
//! - Every grant carries a `generation` and `granted_release`; revoking or upgrading invalidates older handles
//!   on the very next operation call (gate G6).
//! - `GrantRecord.permissions` is the single source of truth for picked folders (no duplicate `picked_folders` field).
//! - `Dispatcher` never returns `NeedsConsent`; optional-permission prompting is an explicit GUI preflight
//!   via [`check_optional_consent`].

use crate::error::{ConsentRequest, DenyReason};
use crate::handle::FileToken;
use crate::permission::{CapabilitySet, FileScope, MachinePolicy, Permission};
use craft_ext_core::id::{AppId, ExtensionId};
use craft_ext_core::tier::Tier;
use craft_ext_core::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Monotonic grant generation counter checked on every plugin host call (gate G6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GrantGeneration(pub u64);

/// Interaction style declared by a plugin contract (T01).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InteractionStyle {
    Transform,
    Session,
    Data,
}

/// Why a [`SourceBinding`] was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SourceBindingError {
    BadArchiveSha256,
}

impl fmt::Display for SourceBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SourceBindingError::BadArchiveSha256 => f.write_str("the archive checksum must be 64 lowercase hexadecimal characters"),
        }
    }
}

impl std::error::Error for SourceBindingError {}

fn is_sha256_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Host-assigned provenance binding recorded on a grant.
///
/// Unknown fields are ignored during deserialization for forward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SourceBinding {
    tier: Tier,
    archive_sha256: Option<String>,
}

impl SourceBinding {
    pub fn new(tier: Tier, archive_sha256: Option<String>) -> Result<Self, SourceBindingError> {
        if let Some(ref hash) = archive_sha256
            && !is_sha256_hex(hash)
        {
            return Err(SourceBindingError::BadArchiveSha256);
        }
        Ok(Self { tier, archive_sha256 })
    }

    pub fn tier(&self) -> Tier {
        self.tier
    }

    pub fn archive_sha256(&self) -> Option<&str> {
        self.archive_sha256.as_deref()
    }
}

#[derive(Deserialize)]
struct RawSourceBinding {
    tier: Tier,
    #[serde(default)]
    archive_sha256: Option<String>,
}

impl<'de> Deserialize<'de> for SourceBinding {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawSourceBinding::deserialize(d)?;
        SourceBinding::new(raw.tier, raw.archive_sha256).map_err(serde::de::Error::custom)
    }
}

/// Machine-local permission grant record for one `(app, package)` pair.
///
/// Unknown fields are ignored during deserialization for forward compatibility.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRecord {
    pub app: AppId,
    pub package: ExtensionId,
    pub source: SourceBinding,
    pub permissions: CapabilitySet,
    pub generation: GrantGeneration,
    pub granted_release: Version,
    pub granted_at: u64,
    #[serde(default)]
    pub revoked: bool,
}

impl GrantRecord {
    /// Derives the set of remembered picked-folder tokens directly from `permissions`.
    pub fn picked_folders(&self) -> BTreeSet<FileToken> {
        self.permissions
            .iter()
            .filter_map(|perm| match perm {
                Permission::Files { scope: FileScope::PickedFolder(token), .. } => Some(token.clone()),
                _ => None,
            })
            .collect()
    }

    /// True when the grant is not revoked and matches both generation and release version.
    pub fn is_active_for(&self, expected_generation: GrantGeneration, expected_release: &Version) -> bool {
        !self.revoked && self.generation == expected_generation && &self.granted_release == expected_release
    }
}

/// Host lookup interface for reading live grant state on every invocation and before commit.
pub trait GrantLookup {
    fn current_grant(&self, app: &AppId, package: &ExtensionId) -> Option<GrantRecord>;
}

/// Narrow scope-constrained capability families (`Document`, `Files::PickedItem`, `Clipboard`)
/// against `scope_caps`, leaving `Network`, `Files::PickedFolder`, and `Files::OwnStorage` intact.
fn narrow_by_invocation_scope(caps: &CapabilitySet, scope_caps: &CapabilitySet) -> CapabilitySet {
    let mut out = CapabilitySet::empty();
    let doc_inter = caps.intersect(scope_caps);
    for perm in doc_inter.iter() {
        if matches!(perm, Permission::Document { .. }) {
            out.insert(perm.clone());
        }
    }
    for perm in caps.iter() {
        match perm {
            Permission::Document { .. } => {}
            Permission::Files { scope: FileScope::PickedItem, .. } | Permission::Clipboard { .. } => {
                if scope_caps.satisfies_one(perm) {
                    out.insert(perm.clone());
                }
            }
            Permission::Network { .. } | Permission::Files { scope: FileScope::PickedFolder(_) | FileScope::OwnStorage, .. } => {
                out.insert(perm.clone());
            }
        }
    }
    out.normalized()
}

/// Computes effective authority as the five-way intersection (T02):
/// `style_imports ∩ grant.permissions ∩ host_caps ∩ scope_caps(scoped families) ∩ machine_policy`.
pub fn compute_effective_authority(
    style: InteractionStyle,
    style_imports: &CapabilitySet,
    grant: &GrantRecord,
    host_caps: &CapabilitySet,
    scope_caps: &CapabilitySet,
    policy: &MachinePolicy,
) -> CapabilitySet {
    if grant.revoked || style != InteractionStyle::Session {
        return CapabilitySet::empty();
    }
    let static_caps = style_imports.intersect(&grant.permissions).intersect(host_caps);
    let scoped = narrow_by_invocation_scope(&static_caps, scope_caps);
    scoped.apply_machine_policy(policy).normalized()
}

/// Checks whether a computed effective capability set satisfies `required`.
///
/// Always-free `OwnStorage` permissions do not require explicit entries in `grant.permissions`,
/// `style_imports`, or `host_caps`, but are strictly gated on `style == InteractionStyle::Session`,
/// `!grant.revoked`, and `policy.allow_plugin_own_storage` (hosts without private storage disable
/// them via [`MachinePolicy::allow_plugin_own_storage`]).
pub fn effective_satisfies_required(
    style: InteractionStyle,
    grant: &GrantRecord,
    effective: &CapabilitySet,
    required: &CapabilitySet,
    policy: &MachinePolicy,
) -> bool {
    if grant.revoked || style != InteractionStyle::Session {
        return false;
    }
    effective.satisfies_with_free_own_storage(required, policy.allow_plugin_own_storage)
}

/// Computes which required permissions are missing from `effective` (accounting for always-free `OwnStorage`).
pub fn effective_missing_required(
    style: InteractionStyle,
    grant: &GrantRecord,
    effective: &CapabilitySet,
    required: &CapabilitySet,
    policy: &MachinePolicy,
) -> CapabilitySet {
    let allow_own_storage = style == InteractionStyle::Session && !grant.revoked && policy.allow_plugin_own_storage;
    effective.missing_with_free_own_storage(required, allow_own_storage)
}

/// Outcome of the GUI-only optional-permission preflight.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentCheck {
    AlreadyGranted,
    NeedsConsent(ConsentRequest),
    Denied(DenyReason),
}

/// Pure GUI preflight helper deciding whether an interactive prompt may be shown for optional
/// permissions. Never called inside `Dispatcher::execute*` so CLI, MCP, automation, and background
/// callers can never receive a consent prompt.
pub fn check_optional_consent(
    user_initiated: bool,
    grant: &GrantRecord,
    declared_optional: &CapabilitySet,
    required: &CapabilitySet,
    policy: &MachinePolicy,
) -> ConsentCheck {
    if grant.revoked {
        return ConsentCheck::Denied(DenyReason::GrantRevokedOrStale);
    }
    let policy_allowed = required.apply_machine_policy(policy);
    if !policy_allowed.satisfies(required) {
        return ConsentCheck::Denied(DenyReason::BlockedByPolicy);
    }
    if !user_initiated && required.iter().any(|p| matches!(p, Permission::Clipboard { .. })) {
        return ConsentCheck::Denied(DenyReason::ClipboardRequiresUserAction);
    }
    let current_allowed = grant.permissions.apply_machine_policy(policy);
    let missing = current_allowed.missing_with_free_own_storage(required, policy.allow_plugin_own_storage);
    if missing.is_empty() {
        return ConsentCheck::AlreadyGranted;
    }
    if !user_initiated || !declared_optional.satisfies(&missing) {
        return ConsentCheck::Denied(DenyReason::missing_permissions(&grant.app, &grant.package, missing));
    }
    let dangers = current_allowed.union(&missing).danger_combinations();
    ConsentCheck::NeedsConsent(ConsentRequest { app: grant.app.clone(), package: grant.package.clone(), requested: missing, dangers })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::DenyReason;
    use crate::handle::FileToken;
    use crate::permission::{CapabilitySet, DangerCombination, Domain, MachinePolicy, Permission};
    use craft_ext_core::id::{AppId, ExtensionId};
    use craft_ext_core::tier::Tier;
    use craft_ext_core::version::Version;
    use std::collections::BTreeSet;

    fn sample_grant(perms: &[&str], revoked: bool) -> GrantRecord {
        GrantRecord {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new("io.github.ink.grain").unwrap(),
            source: SourceBinding::new(Tier::FirstParty, Some("a".repeat(64))).unwrap(),
            permissions: CapabilitySet::from_iter(perms.iter().map(|p| Permission::parse(p).unwrap())),
            generation: GrantGeneration(3),
            granted_release: Version::new(1, 2, 0),
            granted_at: 1_700_000_000,
            revoked,
        }
    }

    #[test]
    fn source_binding_validates_sha256_hex() {
        assert!(SourceBinding::new(Tier::FirstParty, None).is_ok());
        let valid_hash = "0123456789abcdef".repeat(4);
        let sb = SourceBinding::new(Tier::FromFile, Some(valid_hash.clone())).unwrap();
        assert_eq!(sb.tier(), Tier::FromFile);
        assert_eq!(sb.archive_sha256(), Some(valid_hash.as_str()));

        let json = serde_json::to_string(&sb).unwrap();
        assert_eq!(serde_json::from_str::<SourceBinding>(&json).unwrap(), sb);

        for bad_hash in ["A".repeat(64), "a".repeat(63), "a".repeat(65), format!("g{}", "a".repeat(63)), "".to_string()] {
            assert_eq!(SourceBinding::new(Tier::FromFile, Some(bad_hash.clone())), Err(SourceBindingError::BadArchiveSha256));
            let raw = format!(r#"{{"tier":"from-file","archive_sha256":"{bad_hash}"}}"#);
            assert!(serde_json::from_str::<SourceBinding>(&raw).is_err(), "expected serde reject for {bad_hash:?}");
        }

        let msg = SourceBindingError::BadArchiveSha256.to_string().to_lowercase();
        for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
            assert!(!msg.contains(jargon), "jargon {jargon} in {msg}");
        }
    }

    #[test]
    fn grant_record_derives_picked_folders_and_ignores_unknown_fields() {
        let raw = r#"{
            "app": "filmcraft",
            "package": "io.github.ink.grain",
            "source": { "tier": "first-party", "archive_sha256": null, "extra_source_field": 1 },
            "permissions": ["files.read.picked-folder:folder_a", "files.write.picked-folder:folder_b", "document.read.selection"],
            "generation": 7,
            "granted_release": "1.0.0",
            "granted_at": 1700000000,
            "revoked": false,
            "future_metadata": "ignored"
        }"#;
        let record: GrantRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(record.generation, GrantGeneration(7));
        assert_eq!(record.picked_folders(), BTreeSet::from([FileToken::new("folder_a").unwrap(), FileToken::new("folder_b").unwrap()]));
        assert!(record.is_active_for(GrantGeneration(7), &Version::new(1, 0, 0)));
        assert!(!record.is_active_for(GrantGeneration(6), &Version::new(1, 0, 0)));
        assert!(!record.is_active_for(GrantGeneration(7), &Version::new(1, 0, 1)));
    }

    #[test]
    fn effective_authority_intersects_all_five_factors() {
        let grant =
            sample_grant(&["document.read.all", "files.read.picked-folder:tok_dir", "network.connect:api.example.com", "clipboard.read"], false);
        let style_imports = CapabilitySet::from_iter([
            Permission::parse("document.read.current").unwrap(),
            Permission::parse("files.read.picked-folder:tok_dir").unwrap(),
            Permission::parse("network.connect:api.example.com").unwrap(),
            Permission::parse("clipboard.read").unwrap(),
        ]);
        let host_caps = CapabilitySet::from_iter([
            Permission::parse("document.read.all").unwrap(),
            Permission::parse("files.read.picked-folder:tok_dir").unwrap(),
            Permission::parse("network.connect:api.example.com").unwrap(),
            Permission::parse("clipboard.read").unwrap(),
        ]);
        let scope_caps = CapabilitySet::from_iter([Permission::parse("document.read.selection").unwrap()]);
        let policy = MachinePolicy::default();

        // Scope narrows Document to Selection and strips Clipboard (no user action in scope_caps),
        // while preserving Network and PickedFolder.
        let effective = compute_effective_authority(InteractionStyle::Session, &style_imports, &grant, &host_caps, &scope_caps, &policy);
        assert_eq!(
            effective.iter().cloned().collect::<Vec<_>>(),
            vec![
                Permission::parse("document.read.selection").unwrap(),
                Permission::parse("files.read.picked-folder:tok_dir").unwrap(),
                Permission::parse("network.connect:api.example.com").unwrap(),
            ]
        );

        // Data style always produces empty effective authority.
        assert!(compute_effective_authority(InteractionStyle::Data, &style_imports, &grant, &host_caps, &scope_caps, &policy).is_empty());

        // Machine policy disabling network strips network even when granted.
        let no_net = MachinePolicy { allow_plugin_network: false, ..MachinePolicy::default() };
        let effective_no_net = compute_effective_authority(InteractionStyle::Session, &style_imports, &grant, &host_caps, &scope_caps, &no_net);
        assert!(!effective_no_net.iter().any(|p| matches!(p, Permission::Network { .. })));
    }

    #[test]
    fn own_storage_respects_revocation_and_machine_policy() {
        let active_empty = sample_grant(&[], false);
        let revoked_empty = sample_grant(&[], true);
        let need_own = CapabilitySet::from_iter([Permission::parse("files.write.own-storage").unwrap()]);
        let policy_allow = MachinePolicy::default();
        let policy_block = MachinePolicy { allow_plugin_own_storage: false, ..MachinePolicy::default() };

        let eff_active = compute_effective_authority(
            InteractionStyle::Session,
            &CapabilitySet::empty(),
            &active_empty,
            &CapabilitySet::empty(),
            &CapabilitySet::empty(),
            &policy_allow,
        );
        assert!(effective_satisfies_required(InteractionStyle::Session, &active_empty, &eff_active, &need_own, &policy_allow));
        assert!(!effective_satisfies_required(InteractionStyle::Session, &active_empty, &eff_active, &need_own, &policy_block));
        assert!(!effective_satisfies_required(InteractionStyle::Session, &revoked_empty, &CapabilitySet::empty(), &need_own, &policy_allow));
        assert!(!effective_satisfies_required(InteractionStyle::Transform, &active_empty, &CapabilitySet::empty(), &need_own, &policy_allow));
    }

    #[test]
    fn check_optional_consent_only_prompts_for_user_initiated_declared_optional() {
        let grant = sample_grant(&["document.read.selection"], false);
        let net_perm = Permission::parse("network.connect:api.example.com").unwrap();
        let declared_optional = CapabilitySet::from_iter([net_perm.clone()]);
        let required = CapabilitySet::from_iter([net_perm]);
        let policy = MachinePolicy::default();

        // User-initiated + declared optional + policy permits => NeedsConsent with cross-grant danger warning!
        match check_optional_consent(true, &grant, &declared_optional, &required, &policy) {
            ConsentCheck::NeedsConsent(req) => {
                assert_eq!(req.requested, required);
                assert_eq!(req.dangers, vec![DangerCombination::DocumentReadAndNetwork { domains: vec![Domain::new("api.example.com").unwrap()] }]);
            }
            other => panic!("expected NeedsConsent, got {other:?}"),
        }

        // Non-user-initiated => Denied (never prompt!)
        assert!(matches!(
            check_optional_consent(false, &grant, &declared_optional, &required, &policy),
            ConsentCheck::Denied(DenyReason::MissingPermissions { .. })
        ));

        // Undeclared permission => Denied
        let undeclared = CapabilitySet::from_iter([Permission::parse("clipboard.read").unwrap()]);
        assert!(matches!(
            check_optional_consent(true, &grant, &declared_optional, &undeclared, &policy),
            ConsentCheck::Denied(DenyReason::MissingPermissions { .. })
        ));

        // Revoked grant => Denied(GrantRevokedOrStale)
        let revoked = sample_grant(&["document.read.selection"], true);
        assert_eq!(
            check_optional_consent(true, &revoked, &declared_optional, &required, &policy),
            ConsentCheck::Denied(DenyReason::GrantRevokedOrStale)
        );

        // Policy blocks network => Denied(BlockedByPolicy)
        let no_net = MachinePolicy { allow_plugin_network: false, ..MachinePolicy::default() };
        assert_eq!(check_optional_consent(true, &grant, &declared_optional, &required, &no_net), ConsentCheck::Denied(DenyReason::BlockedByPolicy));

        // Already satisfied => AlreadyGranted
        let already = CapabilitySet::from_iter([Permission::parse("document.read.selection").unwrap()]);
        assert_eq!(check_optional_consent(true, &grant, &declared_optional, &already, &policy), ConsentCheck::AlreadyGranted);

        // Regression (Self-Audit Bug 3a): Clipboard requires user_initiated == true even if already granted!
        let clip_grant = sample_grant(&["clipboard.read"], false);
        let req_clip = CapabilitySet::from_iter([Permission::parse("clipboard.read").unwrap()]);
        assert_eq!(
            check_optional_consent(false, &clip_grant, &CapabilitySet::empty(), &req_clip, &policy),
            ConsentCheck::Denied(DenyReason::ClipboardRequiresUserAction)
        );
        assert_eq!(check_optional_consent(true, &clip_grant, &CapabilitySet::empty(), &req_clip, &policy), ConsentCheck::AlreadyGranted);

        // Regression (Self-Audit Bug 3b): Policy-blocked domains already in grant.permissions must not pollute danger warnings!
        let blocked_domain = Domain::new("blocked.example.com").unwrap();
        let grant_with_blocked = sample_grant(&["network.connect:blocked.example.com"], false);
        let opt_read = CapabilitySet::from_iter([Permission::parse("document.read.selection").unwrap()]);
        let policy_block_dom = MachinePolicy { blocked_domains: BTreeSet::from([blocked_domain]), ..MachinePolicy::default() };
        match check_optional_consent(true, &grant_with_blocked, &opt_read, &opt_read, &policy_block_dom) {
            ConsentCheck::NeedsConsent(req) => assert!(req.dangers.is_empty(), "blocked domain should not trigger danger: {:?}", req.dangers),
            other => panic!("expected NeedsConsent, got {other:?}"),
        }
    }
}
