//! Oracle-free exposure and authorization checks (`docs/ARCHITECTURE.md` §7 & §8).
//!
//! Ordering invariants:
//! 1. [`check_exposure`] runs BEFORE JSON deserialization or argument resolution so unauthorized
//!    callers cannot probe parameter shapes of protected or hidden operations.
//! 2. [`authorize_resolved`] runs AFTER pure syntactic resolution and BEFORE any document revision
//!    check (`StaleDocument`) or `availability()` UI hint, preventing existence/revision oracles.
//! 3. Every active (non-replayed) `PluginPrincipal` in `{principal} ∪ origin` is verified against live
//!    grants, release version, style, capabilities, and target IDs (never skipped for explicit targets).

use crate::descriptor::{Interaction, Marking, OpDescriptor};
use crate::error::{DenyReason, OpError};
use crate::grant::{GrantLookup, InteractionStyle, compute_effective_authority, effective_missing_required};
use crate::handle::{DocHandle, FileTarget, ObjectHandle};
use crate::invocation::{CapturedScope, Invocation};
use crate::permission::{CapabilitySet, DocumentAccess, DocumentScope, FileAccess, FileScope, MachinePolicy, Permission};
use crate::principal::Principal;

/// Pure syntactic resolution output computed from operation arguments before any host state read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedRequest {
    pub required_caps: CapabilitySet,
    pub target_docs: Vec<DocHandle>,
    pub target_objects: Vec<ObjectHandle>,
    pub target_files: Vec<(FileAccess, FileTarget)>,
    pub missing_inputs: Vec<String>,
    pub explicit_targets: bool,
}

/// Successful authorization summary containing effective capabilities for each active plugin in the chain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuthDecision {
    pub effective_plugin_caps: Vec<CapabilitySet>,
}

/// Step 1 (before argument parsing): enforces caller-surface exposure and protected markings,
/// including non-escalation whenever any non-replayed plugin is present in `{principal} ∪ origin`.
pub fn check_exposure(inv: &Invocation, desc: &OpDescriptor) -> Result<(), OpError> {
    if !inv.active_plugin_principals().is_empty() {
        if desc.marking() != Marking::Normal {
            return Err(OpError::Denied(DenyReason::ProtectedOperation));
        }
        if !desc.exposure().plugin {
            return Err(OpError::Denied(DenyReason::NotExposedToCaller));
        }
    }

    if !inv.is_replayed_by_user() {
        for ancestor in inv.origin().iter() {
            if let Principal::Automation { management_approved, .. } = ancestor {
                if !desc.exposure().automation {
                    return Err(OpError::Denied(DenyReason::NotExposedToCaller));
                }
                if desc.marking() == Marking::Management && !*management_approved {
                    return Err(OpError::Denied(DenyReason::ManagementApprovalRequired));
                }
            }
        }
    }

    match inv.principal() {
        Principal::Plugin(_) => {
            if desc.marking() != Marking::Normal {
                return Err(OpError::Denied(DenyReason::ProtectedOperation));
            }
            if !desc.exposure().plugin {
                return Err(OpError::Denied(DenyReason::NotExposedToCaller));
            }
        }
        Principal::Automation { management_approved, .. } => {
            if !desc.exposure().automation {
                return Err(OpError::Denied(DenyReason::NotExposedToCaller));
            }
            if desc.marking() == Marking::Management && !*management_approved {
                return Err(OpError::Denied(DenyReason::ManagementApprovalRequired));
            }
        }
        Principal::Gui => {
            if !desc.exposure().gui {
                return Err(OpError::Denied(DenyReason::NotExposedToCaller));
            }
        }
        Principal::Cli => {
            if !desc.exposure().cli {
                return Err(OpError::Denied(DenyReason::NotExposedToCaller));
            }
        }
    }

    Ok(())
}

/// Step 2 (after pure argument resolution, before `DocRevision` and `Availability`):
/// validates machine policy, every active plugin's style/grant/generation/release/capabilities,
/// target scope membership by ID, file target bounds, and `Interaction::Required` missing inputs.
pub fn authorize_resolved(
    inv: &Invocation,
    desc: &OpDescriptor,
    resolved: &ResolvedRequest,
    grants: &dyn GrantLookup,
    host_caps: &CapabilitySet,
    policy: &MachinePolicy,
) -> Result<AuthDecision, OpError> {
    if policy.denied_ops.contains(desc.id()) {
        return Err(OpError::Denied(DenyReason::BlockedByPolicy));
    }

    let active_plugins = inv.active_plugin_principals();
    let mut effective_plugin_caps = Vec::with_capacity(active_plugins.len());

    if !active_plugins.is_empty() {
        let scope_caps = inv.scope().project_capabilities();
        let needs_clipboard = resolved.required_caps.iter().any(|p| matches!(p, Permission::Clipboard { .. }));

        for plugin in active_plugins {
            if plugin.style != InteractionStyle::Session {
                return Err(OpError::Denied(DenyReason::StyleCannotInvokeOperations));
            }

            let Some(grant) = grants.current_grant(&plugin.app, &plugin.package) else {
                return Err(OpError::Denied(DenyReason::GrantRevokedOrStale));
            };
            if !grant.is_active_for(plugin.grant_generation, &plugin.release) {
                return Err(OpError::Denied(DenyReason::GrantRevokedOrStale));
            }

            if needs_clipboard {
                if !policy.allow_plugin_clipboard {
                    return Err(OpError::Denied(DenyReason::BlockedByPolicy));
                }
                if !inv.scope().user_initiated_action {
                    return Err(OpError::Denied(DenyReason::ClipboardRequiresUserAction));
                }
            }

            if !resolved.required_caps.apply_machine_policy(policy).satisfies(&resolved.required_caps) {
                return Err(OpError::Denied(DenyReason::BlockedByPolicy));
            }

            let effective = compute_effective_authority(plugin.style, &plugin.style_imports, &grant, host_caps, &scope_caps, policy);
            let missing = effective_missing_required(plugin.style, &grant, &effective, &resolved.required_caps, policy);
            if !missing.is_empty() {
                return Err(OpError::Denied(DenyReason::missing_permissions(&plugin.app, &plugin.package, missing)));
            }

            check_document_targets_parts(inv.scope(), &resolved.required_caps, &resolved.target_docs, &resolved.target_objects, &effective)?;
            check_file_targets_slice(inv.scope(), &resolved.target_files, &effective, policy)?;
            effective_plugin_caps.push(effective);
        }
    }

    if desc.interaction() == Interaction::Required && !resolved.missing_inputs.is_empty() {
        return Err(OpError::InputRequired(resolved.missing_inputs.clone()));
    }

    Ok(AuthDecision { effective_plugin_caps })
}

/// Convenience helper combining [`check_exposure`] and [`authorize_resolved`] when arguments are already resolved.
pub fn authorize(
    inv: &Invocation,
    desc: &OpDescriptor,
    resolved: &ResolvedRequest,
    grants: &dyn GrantLookup,
    host_caps: &CapabilitySet,
    policy: &MachinePolicy,
) -> Result<AuthDecision, OpError> {
    check_exposure(inv, desc)?;
    authorize_resolved(inv, desc, resolved, grants, host_caps, policy)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GeneralDocScope {
    Selection,
    CurrentDocument,
    AllOpenDocuments,
}

fn widest_general_doc_scope(effective: &CapabilitySet, access: DocumentAccess) -> Option<GeneralDocScope> {
    let mut widest: Option<GeneralDocScope> = None;
    for perm in effective.iter() {
        if let Permission::Document { access: perm_access, scope } = perm
            && *perm_access == access
        {
            let candidate = match scope {
                DocumentScope::AllOpenDocuments => Some(GeneralDocScope::AllOpenDocuments),
                DocumentScope::CurrentDocument => Some(GeneralDocScope::CurrentDocument),
                DocumentScope::Selection => Some(GeneralDocScope::Selection),
                DocumentScope::AppScoped(_) => None,
            };
            widest = match (widest, candidate) {
                (_, Some(GeneralDocScope::AllOpenDocuments)) | (Some(GeneralDocScope::AllOpenDocuments), _) => {
                    Some(GeneralDocScope::AllOpenDocuments)
                }
                (_, Some(GeneralDocScope::CurrentDocument)) | (Some(GeneralDocScope::CurrentDocument), _) => Some(GeneralDocScope::CurrentDocument),
                (_, Some(GeneralDocScope::Selection)) | (Some(GeneralDocScope::Selection), _) => Some(GeneralDocScope::Selection),
                (None, None) => None,
            };
        }
    }
    widest
}

fn has_app_scoped_doc_access(effective: &CapabilitySet, access: DocumentAccess, scope: &CapturedScope) -> bool {
    effective.iter().any(|perm| {
        matches!(
            perm,
            Permission::Document { access: perm_access, scope: DocumentScope::AppScoped(name) }
            if *perm_access == access && scope.app_scopes.contains(name)
        )
    })
}

pub(crate) fn check_document_targets_parts(
    scope: &CapturedScope,
    required_caps: &CapabilitySet,
    target_docs: &[DocHandle],
    target_objects: &[ObjectHandle],
    effective: &CapabilitySet,
) -> Result<(), OpError> {
    if target_docs.is_empty() && target_objects.is_empty() {
        return Ok(());
    }

    let needs_read = required_caps.iter().any(|p| matches!(p, Permission::Document { access: DocumentAccess::Read, .. }));
    let needs_edit = required_caps.iter().any(|p| matches!(p, Permission::Document { access: DocumentAccess::Edit, .. }));

    if !needs_read && !needs_edit {
        return Err(OpError::Denied(DenyReason::OutOfScope));
    }

    for (needed, access) in [(needs_read, DocumentAccess::Read), (needs_edit, DocumentAccess::Edit)] {
        if !needed {
            continue;
        }
        let requires_general = required_caps.iter().any(|p| {
            matches!(
                p,
                Permission::Document {
                    access: perm_access,
                    scope: DocumentScope::Selection | DocumentScope::CurrentDocument | DocumentScope::AllOpenDocuments,
                } if *perm_access == access
            )
        });
        if !requires_general {
            if !has_app_scoped_doc_access(effective, access, scope) {
                return Err(OpError::Denied(DenyReason::OutOfScope));
            }
            if widest_general_doc_scope(effective, access) == Some(GeneralDocScope::AllOpenDocuments) {
                for doc in target_docs {
                    if !scope.open_docs.contains(&doc.id) {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
                for obj in target_objects {
                    if !scope.open_docs.contains(&obj.doc) {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            } else {
                let Some(cur) = scope.doc else {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                };
                for doc in target_docs {
                    if doc.id != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
                for obj in target_objects {
                    if obj.doc != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            }
            continue;
        }
        match widest_general_doc_scope(effective, access) {
            Some(GeneralDocScope::AllOpenDocuments) => {
                for doc in target_docs {
                    if !scope.open_docs.contains(&doc.id) {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
                for obj in target_objects {
                    if !scope.open_docs.contains(&obj.doc) {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            }
            Some(GeneralDocScope::CurrentDocument) => {
                let Some(cur) = scope.doc else {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                };
                for doc in target_docs {
                    if doc.id != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
                for obj in target_objects {
                    if obj.doc != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            }
            Some(GeneralDocScope::Selection) => {
                if !target_docs.is_empty() {
                    let Some(cur) = scope.doc else {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    };
                    for doc in target_docs {
                        if doc.id != cur.id {
                            return Err(OpError::Denied(DenyReason::OutOfScope));
                        }
                    }
                }
                for obj in target_objects {
                    let in_selection = scope.selection.iter().any(|s| s.doc == obj.doc && s.object == obj.object);
                    if !in_selection {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            }
            None => {
                if !has_app_scoped_doc_access(effective, access, scope) {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                }
                let Some(cur) = scope.doc else {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                };
                for doc in target_docs {
                    if doc.id != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
                for obj in target_objects {
                    if obj.doc != cur.id {
                        return Err(OpError::Denied(DenyReason::OutOfScope));
                    }
                }
            }
        }
    }

    Ok(())
}

pub(crate) fn check_file_targets_slice(
    scope: &CapturedScope,
    target_files: &[(FileAccess, FileTarget)],
    effective: &CapabilitySet,
    policy: &MachinePolicy,
) -> Result<(), OpError> {
    for (access, target) in target_files {
        match target {
            FileTarget::PickedItem(token) => {
                let needed = Permission::Files { access: *access, scope: FileScope::PickedItem };
                if !effective.satisfies_one(&needed) || !scope.picked_files.contains(token) {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                }
            }
            FileTarget::InPickedFolder { folder, .. } => {
                let needed = Permission::Files { access: *access, scope: FileScope::PickedFolder(folder.clone()) };
                if !effective.satisfies_one(&needed) {
                    return Err(OpError::Denied(DenyReason::OutOfScope));
                }
            }
            FileTarget::OwnStorage => {
                if !policy.allow_plugin_own_storage {
                    return Err(OpError::Denied(DenyReason::BlockedByPolicy));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptor::{Exposure, Interaction, Marking, OpDescriptor, OpKind, OpVersion};
    use crate::error::{DenyReason, ExitCode, OpError};
    use crate::grant::{GrantGeneration, GrantLookup, GrantRecord, InteractionStyle, SourceBinding};
    use crate::handle::{DocHandle, DocId, DocRevision, FileTarget, FileToken, ObjectHandle};
    use crate::id::{ClientId, ContributionId, OpId};
    use crate::invocation::{CapturedScope, Invocation};
    use crate::permission::{CapabilitySet, FileAccess, MachinePolicy, Permission};
    use crate::principal::{OriginChain, PluginPrincipal, Principal};
    use craft_ext_core::id::{AppId, ExtensionId};
    use craft_ext_core::tier::Tier;
    use craft_ext_core::version::Version;
    use std::collections::{BTreeMap, BTreeSet};

    struct MapGrants(BTreeMap<(AppId, ExtensionId), GrantRecord>);

    impl GrantLookup for MapGrants {
        fn current_grant(&self, app: &AppId, package: &ExtensionId) -> Option<GrantRecord> {
            self.0.get(&(app.clone(), package.clone())).cloned()
        }
    }

    fn make_desc(id: &str, marking: Marking, interaction: Interaction) -> OpDescriptor {
        let exposure = Exposure::default_for(marking, true, true, true);
        OpDescriptor::new(OpId::new(id).unwrap(), "Test Action", OpKind::Edit, marking, exposure, interaction, OpVersion::new(Version::new(1, 0, 0)))
            .unwrap()
    }

    fn make_plugin(pkg: &str, style: InteractionStyle, imports: &[&str], generation: u64, rel: Version) -> PluginPrincipal {
        PluginPrincipal {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            release: rel,
            contribution: ContributionId::new(&format!("{pkg}/cmd")).unwrap(),
            style,
            style_imports: CapabilitySet::from_iter(imports.iter().map(|s| Permission::parse(s).unwrap())),
            grant_generation: GrantGeneration(generation),
        }
    }

    fn make_grant(pkg: &str, perms: &[&str], generation: u64, rel: Version, revoked: bool) -> GrantRecord {
        GrantRecord {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            source: SourceBinding::new(Tier::FirstParty, None).unwrap(),
            permissions: CapabilitySet::from_iter(perms.iter().map(|s| Permission::parse(s).unwrap())),
            generation: GrantGeneration(generation),
            granted_release: rel,
            granted_at: 1_700_000_000,
            revoked,
        }
    }

    #[test]
    fn exposure_blocks_plugins_and_unapproved_automation_before_arg_parsing() {
        let mgmt = make_desc("plugin.install", Marking::Management, Interaction::None);
        let core = make_desc("history.undo", Marking::Core, Interaction::None);
        let internal = OpDescriptor::new(
            OpId::new("internal.gc").unwrap(),
            "Internal GC",
            OpKind::Effect,
            Marking::Internal,
            Exposure { gui: false, cli: false, automation: false, plugin: false },
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap();

        let p = make_plugin("io.github.ink.grain", InteractionStyle::Session, &[], 1, Version::new(1, 0, 0));
        let inv_plugin = Invocation::new(Principal::Plugin(Box::new(p.clone())), OriginChain::empty(), CapturedScope::default());
        let inv_plugin_to_gui =
            Invocation::new(Principal::Gui, OriginChain::from_vec(vec![Principal::Plugin(Box::new(p))]).unwrap(), CapturedScope::default());

        for desc in [&mgmt, &core, &internal] {
            assert_eq!(check_exposure(&inv_plugin, desc), Err(OpError::Denied(DenyReason::ProtectedOperation)));
            assert_eq!(check_exposure(&inv_plugin_to_gui, desc), Err(OpError::Denied(DenyReason::ProtectedOperation)));
        }

        let auto_unapproved = Invocation::new(
            Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: false },
            OriginChain::empty(),
            CapturedScope::default(),
        );
        assert_eq!(check_exposure(&auto_unapproved, &mgmt), Err(OpError::Denied(DenyReason::ManagementApprovalRequired)));

        let auto_approved = Invocation::new(
            Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: true },
            OriginChain::empty(),
            CapturedScope::default(),
        );
        assert_eq!(check_exposure(&auto_approved, &mgmt), Ok(()));

        let cli = Invocation::new(Principal::Cli, OriginChain::empty(), CapturedScope::default());
        assert_eq!(check_exposure(&cli, &mgmt), Ok(()));

        // Regression (Fix 2): unapproved Automation ancestor cannot escalate through Gui/Cli.
        let unapproved_auto_origin =
            OriginChain::from_vec(vec![Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: false }]).unwrap();
        let inv_auto_to_gui = Invocation::new(Principal::Gui, unapproved_auto_origin.clone(), CapturedScope::default());
        assert_eq!(check_exposure(&inv_auto_to_gui, &mgmt), Err(OpError::Denied(DenyReason::ManagementApprovalRequired)));

        let gui_only = OpDescriptor::new(
            OpId::new("ui.focus").unwrap(),
            "Focus Panel",
            OpKind::Query,
            Marking::Normal,
            Exposure { gui: true, cli: false, automation: false, plugin: false },
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap();
        assert_eq!(check_exposure(&inv_auto_to_gui, &gui_only), Err(OpError::Denied(DenyReason::NotExposedToCaller)));

        // Explicit user replay overrides Automation ancestor restriction.
        let inv_auto_replayed = Invocation::for_replay(Principal::Gui, unapproved_auto_origin, CapturedScope::default()).unwrap();
        assert_eq!(check_exposure(&inv_auto_replayed, &mgmt), Ok(()));
    }

    #[test]
    fn authorize_resolved_enforces_style_grant_generation_release_scope_and_explicit_targets() {
        let normal = make_desc("layer.edit", Marking::Normal, Interaction::None);
        let rel = Version::new(1, 0, 0);
        let app = AppId::new("filmcraft").unwrap();
        let pkg_a = ExtensionId::new("io.github.alpha.one").unwrap();
        let pkg_b = ExtensionId::new("io.github.beta.two").unwrap();
        let host_caps = CapabilitySet::from_iter([
            Permission::parse("document.read.all").unwrap(),
            Permission::parse("document.edit.all").unwrap(),
            Permission::parse("files.read.picked-item").unwrap(),
            Permission::parse("files.write.picked-folder:dir_1").unwrap(),
            Permission::parse("network.connect:api.example.com").unwrap(),
            Permission::parse("clipboard.read").unwrap(),
        ]);
        let policy = MachinePolicy::default();

        // 1. Data & Transform plugins denied even on zero-cap ops.
        let mut grants = MapGrants(BTreeMap::new());
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &[], 1, rel, false));
        for style in [InteractionStyle::Data, InteractionStyle::Transform] {
            let p = make_plugin(pkg_a.as_str(), style, &[], 1, rel);
            let inv = Invocation::new(Principal::Plugin(Box::new(p)), OriginChain::empty(), CapturedScope::default());
            assert_eq!(
                authorize_resolved(&inv, &normal, &ResolvedRequest::default(), &grants, &host_caps, &policy),
                Err(OpError::Denied(DenyReason::StyleCannotInvokeOperations))
            );
        }

        // 2. Zero-cap Session plugin denied on missing grant, revoked, wrong gen, or wrong release.
        let p_sess = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &[], 2, rel);
        let inv_sess = Invocation::new(Principal::Plugin(Box::new(p_sess)), OriginChain::empty(), CapturedScope::default());
        assert_eq!(
            authorize_resolved(&inv_sess, &normal, &ResolvedRequest::default(), &MapGrants(BTreeMap::new()), &host_caps, &policy),
            Err(OpError::Denied(DenyReason::GrantRevokedOrStale))
        );
        // Wrong gen (1 vs 2)
        assert_eq!(
            authorize_resolved(&inv_sess, &normal, &ResolvedRequest::default(), &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::GrantRevokedOrStale))
        );
        // Revoked
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &[], 2, rel, true));
        assert_eq!(
            authorize_resolved(&inv_sess, &normal, &ResolvedRequest::default(), &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::GrantRevokedOrStale))
        );
        // Wrong release
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &[], 2, Version::new(1, 1, 0), false));
        assert_eq!(
            authorize_resolved(&inv_sess, &normal, &ResolvedRequest::default(), &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::GrantRevokedOrStale))
        );
        // Matching active grant succeeds for zero-cap op
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &[], 2, rel, false));
        assert!(authorize_resolved(&inv_sess, &normal, &ResolvedRequest::default(), &grants, &host_caps, &policy).is_ok());

        // 3. Selection scope matches (doc, object) ignoring revision, and rejects out-of-selection even with explicit_targets = true.
        let doc1 = DocHandle::new(DocId(1), DocRevision(5));
        let obj_sel = ObjectHandle::new(DocId(1), 10, DocRevision(5));
        let obj_sel_stale = ObjectHandle::new(DocId(1), 10, DocRevision(1));
        let obj_other = ObjectHandle::new(DocId(1), 99, DocRevision(5));
        let scope_sel = CapturedScope {
            doc: Some(doc1),
            open_docs: BTreeSet::from([DocId(1), DocId(2)]),
            selection: BTreeSet::from([obj_sel]),
            ..CapturedScope::default()
        };
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &["document.edit.selection"], 2, rel, false));
        let p_sel = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["document.edit.selection"], 2, rel);
        let inv_sel = Invocation::new(Principal::Plugin(Box::new(p_sel)), OriginChain::empty(), scope_sel.clone());

        let req_stale_selected = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap()]),
            target_docs: vec![doc1],
            target_objects: vec![obj_sel_stale],
            explicit_targets: true,
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_sel, &normal, &req_stale_selected, &grants, &host_caps, &policy).is_ok());

        let req_unselected = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap()]),
            target_docs: vec![doc1],
            target_objects: vec![obj_other],
            explicit_targets: true,
            ..ResolvedRequest::default()
        };
        assert_eq!(
            authorize_resolved(&inv_sel, &normal, &req_unselected, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::OutOfScope))
        );

        // 4. CurrentDocument allows any object in doc 1, rejects doc 2.
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &["document.edit.current"], 2, rel, false));
        let p_cur = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["document.edit.current"], 2, rel);
        let inv_cur = Invocation::new(Principal::Plugin(Box::new(p_cur)), OriginChain::empty(), scope_sel.clone());
        let req_cur_ok = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
            target_docs: vec![doc1],
            target_objects: vec![obj_other],
            explicit_targets: true,
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_cur, &normal, &req_cur_ok, &grants, &host_caps, &policy).is_ok());
        let req_other_doc = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
            target_docs: vec![DocHandle::new(DocId(2), DocRevision(1))],
            explicit_targets: true,
            ..ResolvedRequest::default()
        };
        assert_eq!(authorize_resolved(&inv_cur, &normal, &req_other_doc, &grants, &host_caps, &policy), Err(OpError::Denied(DenyReason::OutOfScope)));

        // 5. AllOpenDocuments allows doc 2 (in open_docs), rejects doc 99 (not open).
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &["document.read.all"], 2, rel, false));
        let p_all = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["document.read.all"], 2, rel);
        let inv_all = Invocation::new(Principal::Plugin(Box::new(p_all)), OriginChain::empty(), scope_sel);
        let req_open_ok = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.read.all").unwrap()]),
            target_docs: vec![DocHandle::new(DocId(2), DocRevision(1))],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_all, &normal, &req_open_ok, &grants, &host_caps, &policy).is_ok());
        let req_unknown_doc = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.read.all").unwrap()]),
            target_docs: vec![DocHandle::new(DocId(99), DocRevision(1))],
            ..ResolvedRequest::default()
        };
        assert_eq!(
            authorize_resolved(&inv_all, &normal, &req_unknown_doc, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::OutOfScope))
        );

        // 6. FileTarget variants (PickedItem, InPickedFolder, OwnStorage).
        let tok_picked = FileToken::new("picked_file").unwrap();
        let tok_unpicked = FileToken::new("other_file").unwrap();
        let tok_dir = FileToken::new("dir_1").unwrap();
        let tok_other_dir = FileToken::new("dir_2").unwrap();
        let scope_files = CapturedScope { picked_files: BTreeSet::from([tok_picked.clone()]), ..CapturedScope::default() };
        grants.0.insert(
            (app.clone(), pkg_a.clone()),
            make_grant(pkg_a.as_str(), &["files.read.picked-item", "files.write.picked-folder:dir_1"], 2, rel, false),
        );
        let p_files = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["files.read.picked-item", "files.write.picked-folder:dir_1"], 2, rel);
        let inv_files = Invocation::new(Principal::Plugin(Box::new(p_files)), OriginChain::empty(), scope_files);
        let req_picked_ok = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("files.read.picked-item").unwrap()]),
            target_files: vec![(FileAccess::Read, FileTarget::PickedItem(tok_picked))],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_files, &normal, &req_picked_ok, &grants, &host_caps, &policy).is_ok());

        let req_picked_bad = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("files.read.picked-item").unwrap()]),
            target_files: vec![(FileAccess::Read, FileTarget::PickedItem(tok_unpicked))],
            ..ResolvedRequest::default()
        };
        assert_eq!(
            authorize_resolved(&inv_files, &normal, &req_picked_bad, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::OutOfScope))
        );

        let req_folder_ok = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("files.write.picked-folder:dir_1").unwrap()]),
            target_files: vec![(FileAccess::Write, FileTarget::InPickedFolder { folder: tok_dir, item: FileToken::new("a.png").unwrap() })],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_files, &normal, &req_folder_ok, &grants, &host_caps, &policy).is_ok());

        let req_folder_bad = ResolvedRequest {
            required_caps: CapabilitySet::empty(),
            target_files: vec![(FileAccess::Write, FileTarget::InPickedFolder { folder: tok_other_dir, item: FileToken::new("a.png").unwrap() })],
            ..ResolvedRequest::default()
        };
        assert_eq!(
            authorize_resolved(&inv_files, &normal, &req_folder_bad, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::OutOfScope))
        );

        let req_own = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("files.write.own-storage").unwrap()]),
            target_files: vec![(FileAccess::Write, FileTarget::OwnStorage)],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_files, &normal, &req_own, &grants, &host_caps, &policy).is_ok());
        let no_own = MachinePolicy { allow_plugin_own_storage: false, ..MachinePolicy::default() };
        assert_eq!(
            authorize_resolved(&inv_files, &normal, &req_own, &grants, &host_caps, &no_own),
            Err(OpError::Denied(DenyReason::BlockedByPolicy))
        );

        // 7. Clipboard denied when user_initiated_action == false.
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &["clipboard.read"], 2, rel, false));
        let p_clip = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["clipboard.read"], 2, rel);
        let inv_clip_bg = Invocation::new(Principal::Plugin(Box::new(p_clip.clone())), OriginChain::empty(), CapturedScope::default());
        let req_clip =
            ResolvedRequest { required_caps: CapabilitySet::from_iter([Permission::parse("clipboard.read").unwrap()]), ..ResolvedRequest::default() };
        assert_eq!(
            authorize_resolved(&inv_clip_bg, &normal, &req_clip, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::ClipboardRequiresUserAction))
        );
        let inv_clip_user = Invocation::new(
            Principal::Plugin(Box::new(p_clip)),
            OriginChain::empty(),
            CapturedScope { user_initiated_action: true, ..CapturedScope::default() },
        );
        assert!(authorize_resolved(&inv_clip_user, &normal, &req_clip, &grants, &host_caps, &policy).is_ok());

        // 8. [Plugin A (DocRead only)] -> [Plugin B (Network only)] blocked on Network call (prevents exfiltration!).
        grants.0.insert((app.clone(), pkg_a.clone()), make_grant(pkg_a.as_str(), &["document.read.selection"], 2, rel, false));
        grants.0.insert((app, pkg_b.clone()), make_grant(pkg_b.as_str(), &["network.connect:api.example.com"], 1, rel, false));
        let p_reader = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &["document.read.selection"], 2, rel);
        let p_sender = make_plugin(pkg_b.as_str(), InteractionStyle::Session, &["network.connect:api.example.com"], 1, rel);
        let inv_chain = Invocation::new(
            Principal::Plugin(Box::new(p_sender)),
            OriginChain::from_vec(vec![Principal::Plugin(Box::new(p_reader))]).unwrap(),
            CapturedScope::default(),
        );
        let req_net = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("network.connect:api.example.com").unwrap()]),
            ..ResolvedRequest::default()
        };
        assert!(matches!(
            authorize_resolved(&inv_chain, &normal, &req_net, &grants, &host_caps, &policy),
            Err(OpError::Denied(DenyReason::MissingPermissions { .. }))
        ));

        // 9. Interaction::Required with missing_inputs returns InputRequired (ExitCode 3) for ALL callers.
        let interactive_desc = make_desc("layer.blur", Marking::Normal, Interaction::Required);
        let req_missing = ResolvedRequest { missing_inputs: vec!["radius".to_string()], ..ResolvedRequest::default() };
        let callers = [
            Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()),
            Invocation::new(Principal::Cli, OriginChain::empty(), CapturedScope::default()),
            Invocation::new(
                Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: false },
                OriginChain::empty(),
                CapturedScope::default(),
            ),
            inv_sess,
        ];
        for inv in callers {
            let err = authorize_resolved(&inv, &interactive_desc, &req_missing, &grants, &host_caps, &policy).unwrap_err();
            assert_eq!(err, OpError::InputRequired(vec!["radius".to_string()]));
            assert_eq!(err.exit_code(), ExitCode::InputRequired);
        }

        // 10. Regression (Fix 5): AppScoped without AllOpenDocuments must stay restricted to scope.doc (not other open_docs).
        let app_scope_perm = "document.edit.app:filmcraft:markers";
        let host_caps_app = CapabilitySet::from_iter([Permission::parse(app_scope_perm).unwrap()]);
        let scope_app = CapturedScope {
            doc: Some(doc1),
            open_docs: BTreeSet::from([DocId(1), DocId(2)]),
            app_scopes: BTreeSet::from([crate::id::AppScopeName::new("filmcraft:markers").unwrap()]),
            ..CapturedScope::default()
        };
        grants.0.insert((AppId::new("filmcraft").unwrap(), pkg_a.clone()), make_grant(pkg_a.as_str(), &[app_scope_perm], 2, rel, false));
        let p_app = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &[app_scope_perm], 2, rel);
        let inv_app = Invocation::new(Principal::Plugin(Box::new(p_app)), OriginChain::empty(), scope_app);
        let req_app_cur = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse(app_scope_perm).unwrap()]),
            target_docs: vec![doc1],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_app, &normal, &req_app_cur, &grants, &host_caps_app, &policy).is_ok());

        let req_app_other_open = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse(app_scope_perm).unwrap()]),
            target_docs: vec![DocHandle::new(DocId(2), DocRevision(1))],
            ..ResolvedRequest::default()
        };
        assert_eq!(
            authorize_resolved(&inv_app, &normal, &req_app_other_open, &grants, &host_caps_app, &policy),
            Err(OpError::Denied(DenyReason::OutOfScope))
        );

        // 11. Regression (Self-Audit Bug 1): Monotonicity — holding BOTH AppScoped and Selection must STILL allow
        //     an AppScoped-only operation targeting an unselected object in scope.doc!
        let host_caps_both =
            CapabilitySet::from_iter([Permission::parse(app_scope_perm).unwrap(), Permission::parse("document.edit.selection").unwrap()]);
        grants.0.insert(
            (AppId::new("filmcraft").unwrap(), pkg_a.clone()),
            make_grant(pkg_a.as_str(), &[app_scope_perm, "document.edit.selection"], 2, rel, false),
        );
        let p_both = make_plugin(pkg_a.as_str(), InteractionStyle::Session, &[app_scope_perm, "document.edit.selection"], 2, rel);
        let scope_both = CapturedScope {
            doc: Some(doc1),
            open_docs: BTreeSet::from([DocId(1), DocId(2)]),
            selection: BTreeSet::from([obj_sel]),
            app_scopes: BTreeSet::from([crate::id::AppScopeName::new("filmcraft:markers").unwrap()]),
            ..CapturedScope::default()
        };
        let inv_both = Invocation::new(Principal::Plugin(Box::new(p_both)), OriginChain::empty(), scope_both);
        let req_app_unselected_obj = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse(app_scope_perm).unwrap()]),
            target_docs: vec![doc1],
            target_objects: vec![obj_other],
            ..ResolvedRequest::default()
        };
        assert!(authorize_resolved(&inv_both, &normal, &req_app_unselected_obj, &grants, &host_caps_both, &policy).is_ok());
    }
}
