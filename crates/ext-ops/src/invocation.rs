//! Invocation context, captured scopes, transaction ids, and zero-recursion control-plane JSON validation.
//!
//! Invariants:
//! - `Invocation` fields are private so `replayed_by_user` cannot be forged and `principal` cannot be swapped
//!   after [`Invocation::for_replay`].
//! - Any non-replayed invocation containing a `Plugin` anywhere in `{principal} ∪ origin` keeps every such
//!   plugin active in [`Invocation::active_plugin_principals`] to prevent confused-deputy escalation.
//! - [`validate_control_json`] bounds payload size and container nesting iteratively before `serde_json` runs.

use crate::error::OpError;
use crate::handle::{DocHandle, DocId, FileToken, ObjectHandle};
use crate::id::AppScopeName;
use crate::permission::{CapabilitySet, ClipboardAccess, DocumentAccess, DocumentScope, FileAccess, FileScope, Permission};
use crate::principal::{OriginChain, OriginError, PluginPrincipal, Principal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Default maximum control-plane JSON payload size (1 MiB).
pub const MAX_CONTROL_JSON_BYTES: usize = 1024 * 1024;
/// Default maximum control-plane JSON nesting depth.
pub const MAX_CONTROL_JSON_DEPTH: usize = 32;

/// Configurable limits for control-plane JSON payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPayloadLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
}

impl Default for ControlPayloadLimits {
    fn default() -> Self {
        Self { max_bytes: MAX_CONTROL_JSON_BYTES, max_depth: MAX_CONTROL_JSON_DEPTH }
    }
}

/// Validates control-plane JSON size and container nesting depth in a single iterative pass
/// without recursion before handing bytes to `serde_json`.
pub fn validate_control_json(bytes: &[u8]) -> Result<(), OpError> {
    validate_control_json_with_limits(bytes, ControlPayloadLimits::default())
}

/// Like [`validate_control_json`] with explicit byte and depth limits.
pub fn validate_control_json_with_limits(bytes: &[u8], limits: ControlPayloadLimits) -> Result<(), OpError> {
    if bytes.len() > limits.max_bytes {
        return Err(OpError::PayloadTooLarge { limit_bytes: limits.max_bytes, actual_bytes: bytes.len() });
    }
    let mut in_string = false;
    let mut escaped = false;
    let mut stack: Vec<u8> = Vec::new();

    for &b in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' => {
                if stack.len() >= limits.max_depth {
                    return Err(OpError::PayloadTooDeep { max_depth: limits.max_depth });
                }
                stack.push(b'}');
            }
            b'[' => {
                if stack.len() >= limits.max_depth {
                    return Err(OpError::PayloadTooDeep { max_depth: limits.max_depth });
                }
                stack.push(b']');
            }
            b'}' | b']' => match stack.pop() {
                Some(expected) if expected == b => {}
                _ => return Err(OpError::InvalidArguments("mismatched or unexpected closing delimiter".to_string())),
            },
            _ => {}
        }
    }

    if in_string {
        return Err(OpError::InvalidArguments("unterminated string in payload".to_string()));
    }
    if !stack.is_empty() {
        return Err(OpError::InvalidArguments("unclosed container in payload".to_string()));
    }
    Ok(())
}

/// Opaque transaction identifier minted by the host when an `Edit` transaction opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TxnId(pub u64);

/// Snapshot of the user/app scope captured when an invocation begins.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedScope {
    pub doc: Option<DocHandle>,
    pub open_docs: BTreeSet<DocId>,
    pub selection: BTreeSet<ObjectHandle>,
    pub app_scopes: BTreeSet<AppScopeName>,
    pub picked_files: BTreeSet<FileToken>,
    pub user_initiated_action: bool,
}

impl CapturedScope {
    /// Projects the captured scope into the maximum capability envelope available to this invocation
    /// for scope-constrained permission families (`Document`, `Files::PickedItem`, `Clipboard`).
    pub fn project_capabilities(&self) -> CapabilitySet {
        let mut caps = CapabilitySet::empty();
        if self.doc.is_some() || !self.selection.is_empty() {
            caps.insert(Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::Selection });
            caps.insert(Permission::Document { access: DocumentAccess::Edit, scope: DocumentScope::Selection });
        }
        if self.doc.is_some() {
            caps.insert(Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::CurrentDocument });
            caps.insert(Permission::Document { access: DocumentAccess::Edit, scope: DocumentScope::CurrentDocument });
        }
        if !self.open_docs.is_empty() {
            caps.insert(Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::AllOpenDocuments });
            caps.insert(Permission::Document { access: DocumentAccess::Edit, scope: DocumentScope::AllOpenDocuments });
        }
        for app_scope in &self.app_scopes {
            caps.insert(Permission::Document { access: DocumentAccess::Read, scope: DocumentScope::AppScoped(app_scope.clone()) });
            caps.insert(Permission::Document { access: DocumentAccess::Edit, scope: DocumentScope::AppScoped(app_scope.clone()) });
        }
        if !self.picked_files.is_empty() {
            caps.insert(Permission::Files { access: FileAccess::Read, scope: FileScope::PickedItem });
            caps.insert(Permission::Files { access: FileAccess::Write, scope: FileScope::PickedItem });
        }
        if self.user_initiated_action {
            caps.insert(Permission::Clipboard { access: ClipboardAccess::Read });
            caps.insert(Permission::Clipboard { access: ClipboardAccess::Write });
        }
        caps.normalized()
    }
}

/// Complete, unforgeable caller context required by every operation dispatch entry point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    principal: Principal,
    origin: OriginChain,
    scope: CapturedScope,
    deadline_ms: Option<u64>,
    transaction: Option<TxnId>,
    replayed_by_user: bool,
    replayed_from_plugin: bool,
}

impl Invocation {
    pub fn new(principal: Principal, origin: OriginChain, scope: CapturedScope) -> Self {
        Self { principal, origin, scope, deadline_ms: None, transaction: None, replayed_by_user: false, replayed_from_plugin: false }
    }

    pub fn with_transaction(mut self, txn: TxnId) -> Self {
        self.transaction = Some(txn);
        self
    }

    pub fn with_deadline_ms(mut self, deadline_ms: u64) -> Self {
        self.deadline_ms = Some(deadline_ms);
        self
    }

    /// Creates a replay invocation running as the person replaying it (`Gui` or `Cli` only),
    /// while preserving provenance and flagging whether the original chain involved a plugin.
    pub fn for_replay(replayer: Principal, original_chain: OriginChain, scope: CapturedScope) -> Result<Self, OriginError> {
        if !matches!(replayer, Principal::Gui | Principal::Cli) {
            return Err(OriginError::ReplayNotAllowedForCaller);
        }
        let replayed_from_plugin = original_chain.contains_plugin();
        Ok(Self {
            principal: replayer,
            origin: original_chain,
            scope,
            deadline_ms: None,
            transaction: None,
            replayed_by_user: true,
            replayed_from_plugin,
        })
    }

    /// Derives a new post-commit event invocation: appends `self.principal` to `origin` (enforcing
    /// [`crate::principal::MAX_ORIGIN_DEPTH`]), clears any prior transaction id, clears replay status,
    /// and forces `new_scope.user_initiated_action = false`.
    pub fn derive_for_post_commit_event(&self, next_principal: Principal, mut new_scope: CapturedScope) -> Result<Self, OriginError> {
        let next_origin = self.origin.with_pushed(self.principal.clone())?;
        new_scope.user_initiated_action = false;
        Ok(Self {
            principal: next_principal,
            origin: next_origin,
            scope: new_scope,
            deadline_ms: self.deadline_ms,
            transaction: None,
            replayed_by_user: false,
            replayed_from_plugin: false,
        })
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn origin(&self) -> &OriginChain {
        &self.origin
    }

    pub fn scope(&self) -> &CapturedScope {
        &self.scope
    }

    pub fn deadline_ms(&self) -> Option<u64> {
        self.deadline_ms
    }

    pub fn transaction(&self) -> Option<TxnId> {
        self.transaction
    }

    pub fn is_replayed_by_user(&self) -> bool {
        self.replayed_by_user
    }

    pub fn is_replayed_from_plugin(&self) -> bool {
        self.replayed_from_plugin
    }

    /// Returns every `PluginPrincipal` whose exposure and grant constraints govern this invocation.
    ///
    /// Empty for explicit user replays (`for_replay`) or pure non-plugin chains; otherwise contains
    /// every plugin in `origin` followed by `principal` if it is a plugin, blocking confused-deputy
    /// escalation (`[Plugin] -> Gui`) and cross-plugin data exfiltration (`[Plugin A] -> Plugin B`).
    pub fn active_plugin_principals(&self) -> Vec<&PluginPrincipal> {
        if self.replayed_by_user {
            return Vec::new();
        }
        let mut plugins: Vec<&PluginPrincipal> = self.origin.iter().filter_map(Principal::as_plugin).collect();
        if let Some(plugin) = self.principal.as_plugin() {
            plugins.push(plugin);
        }
        plugins
    }

    /// True only when this invocation originates directly from the user in the GUI with no
    /// non-replayed plugin or automation ancestor (`docs/ARCHITECTURE.md` §7).
    pub fn trains_habit_learning(&self) -> bool {
        matches!(self.principal, Principal::Gui) && (self.replayed_by_user || self.origin.iter().all(|p| matches!(p, Principal::Gui)))
    }

    pub fn undo_label(&self, op_display_name: &str) -> String {
        self.principal.undo_label(op_display_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{ExitCode, OpError};
    use crate::grant::{GrantGeneration, InteractionStyle};
    use crate::handle::{DocHandle, DocId, DocRevision, FileToken, ObjectHandle};
    use crate::id::{AppScopeName, ClientId, ContributionId};
    use crate::permission::{CapabilitySet, Permission};
    use crate::principal::{OriginChain, OriginError, PluginPrincipal, Principal};
    use craft_ext_core::id::{AppId, ExtensionId};
    use craft_ext_core::version::Version;
    use std::collections::BTreeSet;

    fn plugin_principal(pkg: &str, contrib: &str) -> PluginPrincipal {
        PluginPrincipal {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            release: Version::new(1, 0, 0),
            contribution: ContributionId::new(&format!("{pkg}/{contrib}")).unwrap(),
            style: InteractionStyle::Session,
            style_imports: CapabilitySet::empty(),
            grant_generation: GrantGeneration(1),
        }
    }

    #[test]
    fn active_plugin_principals_and_replay_semantics() {
        let p_a = plugin_principal("io.github.alpha.one", "reader");
        let p_b = plugin_principal("io.github.beta.two", "sender");

        // [Gui] -> Plugin A => [Plugin A]
        let gui_origin = OriginChain::from_vec(vec![Principal::Gui]).unwrap();
        let inv_gui_to_a = Invocation::new(Principal::Plugin(Box::new(p_a.clone())), gui_origin, CapturedScope::default());
        assert_eq!(inv_gui_to_a.active_plugin_principals(), vec![&p_a]);

        // [Plugin A] -> Plugin B => [Plugin A, Plugin B]
        let a_origin = OriginChain::from_vec(vec![Principal::Plugin(Box::new(p_a.clone()))]).unwrap();
        let inv_a_to_b = Invocation::new(Principal::Plugin(Box::new(p_b.clone())), a_origin.clone(), CapturedScope::default());
        assert_eq!(inv_a_to_b.active_plugin_principals(), vec![&p_a, &p_b]);

        // [Plugin A] -> Gui => [Plugin A] (non-escalation!)
        let inv_a_to_gui = Invocation::new(Principal::Gui, a_origin.clone(), CapturedScope::default());
        assert_eq!(inv_a_to_gui.active_plugin_principals(), vec![&p_a]);
        assert!(!inv_a_to_gui.trains_habit_learning());

        // Explicit user replay switches authority to replayer and flags replayed_from_plugin.
        let replay = Invocation::for_replay(Principal::Gui, a_origin.clone(), CapturedScope::default()).unwrap();
        assert!(replay.is_replayed_by_user());
        assert!(replay.is_replayed_from_plugin());
        assert!(replay.active_plugin_principals().is_empty());

        // Plugin or Automation cannot call for_replay.
        assert_eq!(
            Invocation::for_replay(Principal::Plugin(Box::new(p_b)), a_origin.clone(), CapturedScope::default()),
            Err(OriginError::ReplayNotAllowedForCaller)
        );
        let auto = Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: true };
        assert_eq!(Invocation::for_replay(auto, a_origin, CapturedScope::default()), Err(OriginError::ReplayNotAllowedForCaller));
    }

    #[test]
    fn derive_for_post_commit_event_appends_origin_and_resets_user_action() {
        let p_a = plugin_principal("io.github.alpha.one", "reader");
        let p_b = plugin_principal("io.github.beta.two", "sender");
        let scope_in = CapturedScope { user_initiated_action: true, ..CapturedScope::default() };
        let parent = Invocation::new(Principal::Plugin(Box::new(p_a.clone())), OriginChain::empty(), scope_in).with_transaction(TxnId(42));

        let child_scope = CapturedScope { user_initiated_action: true, ..CapturedScope::default() };
        let child = parent.derive_for_post_commit_event(Principal::Plugin(Box::new(p_b.clone())), child_scope).unwrap();

        assert_eq!(child.origin().len(), 1);
        assert_eq!(child.transaction(), None);
        assert!(!child.scope().user_initiated_action);
        assert!(!child.is_replayed_by_user());
        assert_eq!(child.active_plugin_principals(), vec![&p_a, &p_b]);
    }

    #[test]
    fn trains_habit_learning_and_undo_labels() {
        let gui_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());
        assert!(gui_inv.trains_habit_learning());
        assert_eq!(gui_inv.undo_label("Halftone"), "Halftone");

        let cli_inv = Invocation::new(Principal::Cli, OriginChain::empty(), CapturedScope::default());
        assert!(!cli_inv.trains_habit_learning());

        let auto_inv = Invocation::new(
            Principal::Automation { client: ClientId::new("agent").unwrap(), management_approved: false },
            OriginChain::empty(),
            CapturedScope::default(),
        );
        assert!(!auto_inv.trains_habit_learning());

        let p = plugin_principal("io.github.ink.grain", "halftone");
        let plugin_inv = Invocation::new(Principal::Plugin(Box::new(p)), OriginChain::empty(), CapturedScope::default());
        assert!(!plugin_inv.trains_habit_learning());
        assert_eq!(plugin_inv.undo_label("Halftone"), "Halftone · io.github.ink.grain/halftone");
    }

    #[test]
    fn captured_scope_projects_capabilities_accurately() {
        let scope = CapturedScope {
            doc: Some(DocHandle::new(DocId(1), DocRevision(1))),
            open_docs: BTreeSet::from([DocId(1), DocId(2)]),
            selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(1))]),
            app_scopes: BTreeSet::from([AppScopeName::new("filmcraft:markers").unwrap()]),
            picked_files: BTreeSet::from([FileToken::new("tok_1").unwrap()]),
            user_initiated_action: true,
        };
        let projected = scope.project_capabilities();
        assert!(projected.satisfies_one(&Permission::parse("document.read.all").unwrap()));
        assert!(projected.satisfies_one(&Permission::parse("document.edit.current").unwrap()));
        assert!(projected.satisfies_one(&Permission::parse("document.read.app:filmcraft:markers").unwrap()));
        assert!(projected.satisfies_one(&Permission::parse("files.read.picked-item").unwrap()));
        assert!(projected.satisfies_one(&Permission::parse("clipboard.write").unwrap()));

        let bg_scope = CapturedScope::default();
        assert!(bg_scope.project_capabilities().is_empty());
    }

    #[test]
    fn validate_control_json_handles_strings_escapes_depth_and_size() {
        // 100 braces & brackets inside a string value with escaped quotes \" and \\" must PASS.
        let braces = "{[".repeat(50);
        let valid_payload = format!(r#"{{"text": "quote \" and backslash \\", "braces": "{braces}"}}"#);
        assert_eq!(validate_control_json(valid_payload.as_bytes()), Ok(()));

        // Exactly 32 nested arrays must PASS.
        let depth_32 = format!("{}{}", "[".repeat(32), "]".repeat(32));
        assert_eq!(validate_control_json(depth_32.as_bytes()), Ok(()));

        // 33 nested arrays must FAIL with PayloadTooDeep (ExitCode::Usage).
        let depth_33 = format!("{}{}", "[".repeat(33), "]".repeat(33));
        let err = validate_control_json(depth_33.as_bytes()).unwrap_err();
        assert_eq!(err, OpError::PayloadTooDeep { max_depth: MAX_CONTROL_JSON_DEPTH });
        assert_eq!(err.exit_code(), ExitCode::Usage);

        // Escaped backslash right before closing quote ends string properly so subsequent nesting counts!
        let escaped_close_then_deep = format!(r#""abc\\"{}{}"#, "[".repeat(33), "]".repeat(33));
        assert_eq!(validate_control_json(escaped_close_then_deep.as_bytes()), Err(OpError::PayloadTooDeep { max_depth: MAX_CONTROL_JSON_DEPTH }));

        // > 1 MiB payload must FAIL with PayloadTooLarge (ExitCode::Usage).
        let oversize = vec![b' '; MAX_CONTROL_JSON_BYTES + 1];
        let err_big = validate_control_json(&oversize).unwrap_err();
        assert_eq!(err_big, OpError::PayloadTooLarge { limit_bytes: MAX_CONTROL_JSON_BYTES, actual_bytes: MAX_CONTROL_JSON_BYTES + 1 });
        assert_eq!(err_big.exit_code(), ExitCode::Usage);

        // Unterminated string and unmatched closer must FAIL with InvalidArguments (ExitCode::Usage).
        assert!(matches!(validate_control_json(br#"{"a": "unterminated"#), Err(OpError::InvalidArguments(_))));
        assert!(matches!(validate_control_json(br#"}}"#), Err(OpError::InvalidArguments(_))));
        assert!(matches!(validate_control_json(br#"{"a": [1, 2}"#), Err(OpError::InvalidArguments(_))));
    }
}
