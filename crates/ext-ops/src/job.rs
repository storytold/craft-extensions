//! Multi-document asynchronous job records and pre-commit verification (`docs/ARCHITECTURE.md` §7 & §18).
//!
//! Invariants:
//! - [`JobProgress`] strictly rejects `NaN`, infinities, and values outside `0.0..=1.0` both at
//!   construction and during deserialization.
//! - [`JobRecord::verify_before_commit`] re-checks cancellation, deadline, machine policy, live grants
//!   for every plugin in `{owner} ∪ origin`, and document revisions for every document in `base_docs`.
//! - Unknown fields on `JobRecord` are ignored during deserialization for forward compatibility.

use crate::auth::{check_document_targets_parts, check_file_targets_slice};
use crate::dispatch::DispatchHost;
use crate::error::{DenyReason, OpError};
use crate::grant::{InteractionStyle, compute_effective_authority, effective_missing_required};
use crate::handle::{ArtifactRole, DocHandle, FileTarget};
use crate::id::OpId;
use crate::invocation::{CapturedScope, Invocation};
use crate::permission::{CapabilitySet, FileAccess};
use crate::principal::{OriginChain, PluginPrincipal, Principal};
use craft_ext_core::text::{Lines, validate_text};
use serde::{Deserialize, Serialize};

const MAX_JOB_TEXT_CHARS: usize = 256;

/// Opaque job identifier issued by the host.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct JobId(pub u64);

/// Lifecycle state of an asynchronous job (`docs/ARCHITECTURE.md` §18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JobState {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

/// Validated progress snapshot with optional `fraction` in `0.0..=1.0`.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct JobProgress {
    fraction: Option<f32>,
    message: Option<String>,
}

impl JobProgress {
    pub fn new(fraction: Option<f32>, message: Option<String>) -> Result<Self, OpError> {
        if let Some(value) = fraction
            && (!value.is_finite() || !(0.0..=1.0).contains(&value))
        {
            return Err(OpError::InvalidArguments("job progress fraction must be between 0.0 and 1.0".to_string()));
        }
        if let Some(ref text) = message
            && validate_text(text, MAX_JOB_TEXT_CHARS, Lines::One).is_err()
        {
            return Err(OpError::InvalidArguments("job progress message contains text that is not allowed".to_string()));
        }
        Ok(Self { fraction, message })
    }

    pub fn fraction(&self) -> Option<f32> {
        self.fraction
    }

    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }
}

#[derive(Deserialize)]
struct RawJobProgress {
    #[serde(default)]
    fraction: Option<f32>,
    #[serde(default)]
    message: Option<String>,
}

impl<'de> Deserialize<'de> for JobProgress {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawJobProgress::deserialize(d)?;
        JobProgress::new(raw.fraction, raw.message).map_err(serde::de::Error::custom)
    }
}

/// A single output artifact produced by a completed job.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct JobOutput {
    role: ArtifactRole,
    description: String,
}

impl JobOutput {
    pub fn new(role: ArtifactRole, description: impl Into<String>) -> Result<Self, OpError> {
        let description = description.into();
        if validate_text(&description, MAX_JOB_TEXT_CHARS, Lines::One).is_err() {
            return Err(OpError::InvalidArguments("job output description contains text that is not allowed".to_string()));
        }
        Ok(Self { role, description })
    }

    pub fn role(&self) -> &ArtifactRole {
        &self.role
    }

    pub fn description(&self) -> &str {
        &self.description
    }
}

#[derive(Deserialize)]
struct RawJobOutput {
    role: ArtifactRole,
    description: String,
}

impl<'de> Deserialize<'de> for JobOutput {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawJobOutput::deserialize(d)?;
        JobOutput::new(raw.role, raw.description).map_err(serde::de::Error::custom)
    }
}

/// Shared job record across CLI, MCP, attached clients, and plugins (`docs/ARCHITECTURE.md` §18).
///
/// Unknown fields are ignored during deserialization for forward compatibility.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: JobId,
    pub owner: Principal,
    pub origin: OriginChain,
    #[serde(default)]
    pub replayed_by_user: bool,
    pub op: OpId,
    #[serde(default)]
    pub scope: CapturedScope,
    #[serde(default)]
    pub base_docs: Vec<DocHandle>,
    #[serde(default)]
    pub target_files: Vec<(FileAccess, FileTarget)>,
    #[serde(default)]
    pub required_caps: CapabilitySet,
    pub state: JobState,
    #[serde(default)]
    pub progress: JobProgress,
    #[serde(default)]
    pub outputs: Vec<JobOutput>,
    #[serde(default)]
    pub error: Option<OpError>,
}

impl JobRecord {
    /// Builds a queued [`JobRecord`] from an active [`Invocation`], preserving provenance in
    /// `origin` while carrying forward explicit user replay authority (`replayed_by_user`).
    pub fn for_invocation(
        id: JobId,
        inv: &Invocation,
        op: OpId,
        base_docs: Vec<DocHandle>,
        target_files: Vec<(FileAccess, FileTarget)>,
        required_caps: CapabilitySet,
    ) -> Self {
        Self {
            id,
            owner: inv.principal().clone(),
            origin: inv.origin().clone(),
            replayed_by_user: inv.is_replayed_by_user(),
            op,
            scope: inv.scope().clone(),
            base_docs,
            target_files,
            required_caps,
            state: JobState::Queued,
            progress: JobProgress::default(),
            outputs: Vec::new(),
            error: None,
        }
    }

    /// Collects all plugin principals governing this job's authorization.
    ///
    /// An explicit user replay (`replayed_by_user` with a `Gui` or `Cli` owner) runs under the
    /// replaying person's authority while keeping `origin` intact for attribution
    /// (`docs/ARCHITECTURE.md` §7). Plugin or automation owners cannot bypass plugin checks via
    /// `replayed_by_user`.
    fn job_plugin_principals(&self) -> Vec<&PluginPrincipal> {
        if self.replayed_by_user && matches!(self.owner, Principal::Gui | Principal::Cli) {
            return Vec::new();
        }
        let mut plugins: Vec<&PluginPrincipal> = self.origin.iter().filter_map(Principal::as_plugin).collect();
        if let Some(plugin) = self.owner.as_plugin() {
            plugins.push(plugin);
        }
        plugins
    }

    /// Re-verifies job state, cancellation, deadline, machine policy, live grants across
    /// `{owner} ∪ origin` using the job's own captured [`CapturedScope`], document scope membership,
    /// and every base document revision before committing an asynchronous job's results.
    pub fn verify_before_commit<H: DispatchHost>(&self, host: &H, inv_for_cancel: &Invocation) -> Result<(), OpError> {
        match self.state {
            JobState::Cancelled => return Err(OpError::Cancelled),
            JobState::Failed => {
                return Err(self.error.clone().unwrap_or_else(|| OpError::ExecutionFailed("the job already failed".to_string())));
            }
            JobState::Succeeded => {
                return Err(OpError::ExecutionFailed("the job has already completed".to_string()));
            }
            JobState::Queued | JobState::Running => {}
        }

        if host.is_cancelled(inv_for_cancel) {
            return Err(OpError::Cancelled);
        }
        if let Some(deadline) = inv_for_cancel.deadline_ms()
            && host.now_ms() > deadline
        {
            return Err(OpError::TimedOut);
        }

        let policy = host.machine_policy();
        if policy.denied_ops.contains(&self.op) {
            return Err(OpError::Denied(DenyReason::BlockedByPolicy));
        }

        let plugins = self.job_plugin_principals();
        if !plugins.is_empty() {
            let scope_caps = self.scope.project_capabilities();
            let host_caps = host.host_capabilities();
            let grants = host.grants();
            let needs_clipboard = self.required_caps.iter().any(|p| matches!(p, crate::permission::Permission::Clipboard { .. }));

            for plugin in plugins {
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
                    if !self.scope.user_initiated_action {
                        return Err(OpError::Denied(DenyReason::ClipboardRequiresUserAction));
                    }
                }
                if !self.required_caps.apply_machine_policy(policy).satisfies(&self.required_caps) {
                    return Err(OpError::Denied(DenyReason::BlockedByPolicy));
                }
                let effective = compute_effective_authority(plugin.style, &plugin.style_imports, &grant, host_caps, &scope_caps, policy);
                let missing = effective_missing_required(plugin.style, &grant, &effective, &self.required_caps, policy);
                if !missing.is_empty() {
                    return Err(OpError::Denied(DenyReason::missing_permissions(&plugin.app, &plugin.package, missing)));
                }
                check_document_targets_parts(&self.scope, &self.required_caps, &self.base_docs, &[], &effective)?;
                check_file_targets_slice(&self.scope, &self.target_files, &effective, policy)?;
            }
        }

        for doc in &self.base_docs {
            let Some(current) = host.current_revision(doc.id) else {
                return Err(OpError::ExecutionFailed("target document is no longer open".to_string()));
            };
            doc.check_current(current)?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dispatch::DispatchHost;
    use crate::error::{DenyReason, ExitCode, OpError};
    use crate::grant::{GrantGeneration, GrantLookup, GrantRecord, InteractionStyle, SourceBinding};
    use crate::handle::{ArtifactRole, DocHandle, DocId, DocRevision};
    use crate::id::{ContributionId, OpId};
    use crate::invocation::{CapturedScope, Invocation, TxnId};
    use crate::permission::{CapabilitySet, MachinePolicy, Permission};
    use crate::principal::{OriginChain, PluginPrincipal, Principal};
    use craft_ext_core::id::{AppId, ExtensionId};
    use craft_ext_core::tier::Tier;
    use craft_ext_core::version::Version;
    use std::collections::BTreeMap;

    struct DummyHost {
        cancelled: bool,
        now_ms: u64,
        revs: BTreeMap<DocId, DocRevision>,
        grants: DummyGrants,
        host_caps: CapabilitySet,
        policy: MachinePolicy,
    }

    struct DummyGrants(BTreeMap<(AppId, ExtensionId), GrantRecord>);

    impl GrantLookup for DummyGrants {
        fn current_grant(&self, app: &AppId, package: &ExtensionId) -> Option<GrantRecord> {
            self.0.get(&(app.clone(), package.clone())).cloned()
        }
    }

    impl DispatchHost for DummyHost {
        type Effect = String;
        type Event = String;

        fn now_ms(&self) -> u64 {
            self.now_ms
        }
        fn is_cancelled(&self, _inv: &Invocation) -> bool {
            self.cancelled
        }
        fn grants(&self) -> &dyn GrantLookup {
            &self.grants
        }
        fn host_capabilities(&self) -> &CapabilitySet {
            &self.host_caps
        }
        fn machine_policy(&self) -> &MachinePolicy {
            &self.policy
        }
        fn current_revision(&self, doc: DocId) -> Option<DocRevision> {
            self.revs.get(&doc).copied()
        }
        fn begin_transaction(&mut self, _label: &str, _origin: &Principal) -> Result<TxnId, OpError> {
            Ok(TxnId(1))
        }
        fn commit_transaction(&mut self, _txn: TxnId) -> Result<(), OpError> {
            Ok(())
        }
        fn rollback_transaction(&mut self, _txn: TxnId) {}
        fn run_effect(&mut self, effect: Self::Effect) -> Result<String, OpError> {
            Ok(effect)
        }
        fn enqueue_job(&mut self, job: JobRecord) -> Result<JobId, OpError> {
            Ok(job.id)
        }
        fn emit_post_commit_event(&mut self, _event: Self::Event) {}
    }

    fn plugin(pkg: &str, perms: &[&str], generation: u64) -> PluginPrincipal {
        PluginPrincipal {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            release: Version::new(1, 0, 0),
            contribution: ContributionId::new(&format!("{pkg}/render")).unwrap(),
            style: InteractionStyle::Session,
            style_imports: CapabilitySet::from_iter(perms.iter().map(|s| Permission::parse(s).unwrap())),
            grant_generation: GrantGeneration(generation),
        }
    }

    fn grant(pkg: &str, perms: &[&str], generation: u64, revoked: bool) -> GrantRecord {
        GrantRecord {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            source: SourceBinding::new(Tier::FirstParty, None).unwrap(),
            permissions: CapabilitySet::from_iter(perms.iter().map(|s| Permission::parse(s).unwrap())),
            generation: GrantGeneration(generation),
            granted_release: Version::new(1, 0, 0),
            granted_at: 1_700_000_000,
            revoked,
        }
    }

    #[test]
    fn job_progress_rejects_nan_and_out_of_range() {
        assert!(JobProgress::new(None, None).is_ok());
        assert!(JobProgress::new(Some(0.0), Some("starting".to_string())).is_ok());
        assert!(JobProgress::new(Some(0.5), None).is_ok());
        assert!(JobProgress::new(Some(1.0), Some("done".to_string())).is_ok());

        for bad in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, -0.01, 1.01] {
            let err = JobProgress::new(Some(bad), None).unwrap_err();
            assert_eq!(err.exit_code(), ExitCode::Usage);
        }

        // Deserialization rejects out-of-range fraction too.
        assert!(serde_json::from_str::<JobProgress>(r#"{"fraction": 1.5}"#).is_err());
        assert!(serde_json::from_str::<JobProgress>(r#"{"fraction": -0.1}"#).is_err());

        // Regression (T4): hostile bidi/control text in JobProgress.message and JobOutput.description is rejected.
        assert!(JobProgress::new(Some(0.5), Some("bad\u{202e}msg".to_string())).is_err());
        assert!(JobProgress::new(Some(0.5), Some("bad\x1b[31m".to_string())).is_err());
        assert!(serde_json::from_str::<JobProgress>(r#"{"fraction": 0.5, "message": "bad\u{202e}msg"}"#).is_err());
        assert!(JobOutput::new(ArtifactRole::new("export.video").unwrap(), "bad\u{202e}clip.mp4").is_err());
        assert!(serde_json::from_str::<JobOutput>(r#"{"role": "export.video", "description": "bad\u{200b}clip.mp4"}"#).is_err());

        // JobRecord ignores unknown fields on deserialize.
        let raw = r#"{
            "id": 9,
            "owner": "gui",
            "origin": [],
            "op": "export.render",
            "base_docs": [{"id": 1, "revision": 2}],
            "required_caps": [],
            "state": "queued",
            "progress": {"fraction": 0.25, "message": "working"},
            "outputs": [{"role": "export.video", "description": "clip.mp4"}],
            "error": null,
            "future_job_field": true
        }"#;
        let rec: JobRecord = serde_json::from_str(raw).unwrap();
        assert_eq!(rec.id, JobId(9));
        assert!(rec.target_files.is_empty());
        assert_eq!(rec.outputs, vec![JobOutput::new(ArtifactRole::new("export.video").unwrap(), "clip.mp4").unwrap()]);
    }

    #[test]
    fn job_record_verify_before_commit_checks_all_docs_grants_and_policy() {
        let app = AppId::new("filmcraft").unwrap();
        let pkg_a = ExtensionId::new("io.github.alpha.one").unwrap();
        let pkg_b = ExtensionId::new("io.github.beta.two").unwrap();
        let p_a = plugin(pkg_a.as_str(), &["document.edit.all"], 1);
        let p_b = plugin(pkg_b.as_str(), &["document.edit.all"], 1);

        let mut grants = BTreeMap::new();
        grants.insert((app.clone(), pkg_a.clone()), grant(pkg_a.as_str(), &["document.edit.all"], 1, false));
        grants.insert((app.clone(), pkg_b.clone()), grant(pkg_b.as_str(), &["document.edit.all"], 1, false));

        let mut host = DummyHost {
            cancelled: false,
            now_ms: 100,
            revs: BTreeMap::from([(DocId(1), DocRevision(5)), (DocId(2), DocRevision(8))]),
            grants: DummyGrants(grants),
            host_caps: CapabilitySet::from_iter([Permission::parse("document.edit.all").unwrap()]),
            policy: MachinePolicy::default(),
        };

        let job = JobRecord {
            id: JobId(42),
            owner: Principal::Plugin(Box::new(p_b.clone())),
            origin: OriginChain::from_vec(vec![Principal::Plugin(Box::new(p_a.clone()))]).unwrap(),
            replayed_by_user: false,
            op: OpId::new("timeline.render").unwrap(),
            scope: CapturedScope {
                doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
                open_docs: std::collections::BTreeSet::from([DocId(1), DocId(2)]),
                ..CapturedScope::default()
            },
            base_docs: vec![DocHandle::new(DocId(1), DocRevision(5)), DocHandle::new(DocId(2), DocRevision(8))],
            target_files: vec![],
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.all").unwrap()]),
            state: JobState::Running,
            progress: JobProgress::new(Some(0.9), None).unwrap(),
            outputs: Vec::new(),
            error: None,
        };

        let inv = Invocation::new(
            Principal::Plugin(Box::new(p_b)),
            OriginChain::from_vec(vec![Principal::Plugin(Box::new(p_a))]).unwrap(),
            CapturedScope {
                doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
                open_docs: std::collections::BTreeSet::from([DocId(1), DocId(2)]),
                ..CapturedScope::default()
            },
        )
        .with_deadline_ms(500);

        // Baseline passes.
        assert_eq!(job.verify_before_commit(&host, &inv), Ok(()));

        // 1. Cancel fails with ExitCode::Cancelled.
        host.cancelled = true;
        let err = job.verify_before_commit(&host, &inv).unwrap_err();
        assert_eq!(err, OpError::Cancelled);
        assert_eq!(err.exit_code(), ExitCode::Cancelled);
        host.cancelled = false;

        // 2. Second doc stale fails with StaleDocument (ExitCode::Failed).
        host.revs.insert(DocId(2), DocRevision(9));
        let err = job.verify_before_commit(&host, &inv).unwrap_err();
        assert!(matches!(err, OpError::StaleDocument(s) if s.doc == DocId(2)));
        assert_eq!(err.exit_code(), ExitCode::Failed);
        host.revs.insert(DocId(2), DocRevision(8));

        // 3. Policy newly denying the op fails with ExitCode::NotPermittedOrMissingPlugin.
        host.policy.denied_ops.insert(OpId::new("timeline.render").unwrap());
        let err = job.verify_before_commit(&host, &inv).unwrap_err();
        assert_eq!(err, OpError::Denied(DenyReason::BlockedByPolicy));
        assert_eq!(err.exit_code(), ExitCode::NotPermittedOrMissingPlugin);
        host.policy.denied_ops.clear();

        // 4. Ancestor plugin grant revoked fails with GrantRevokedOrStale (ExitCode::NotPermittedOrMissingPlugin).
        host.grants.0.insert((app.clone(), pkg_a.clone()), grant(pkg_a.as_str(), &["document.edit.all"], 1, true));
        let err = job.verify_before_commit(&host, &inv).unwrap_err();
        assert_eq!(err, OpError::Denied(DenyReason::GrantRevokedOrStale));
        assert_eq!(err.exit_code(), ExitCode::NotPermittedOrMissingPlugin);
        host.grants.0.insert((app.clone(), pkg_a.clone()), grant(pkg_a.as_str(), &["document.edit.all"], 1, false));

        // 5. Regression (Fix 4a): Terminal JobState values fail even if host.is_cancelled is false.
        let mut cancelled_job = job.clone();
        cancelled_job.state = JobState::Cancelled;
        assert_eq!(cancelled_job.verify_before_commit(&host, &inv), Err(OpError::Cancelled));

        let mut succeeded_job = job.clone();
        succeeded_job.state = JobState::Succeeded;
        assert!(matches!(succeeded_job.verify_before_commit(&host, &inv), Err(OpError::ExecutionFailed(_))));

        // 6. Regression (Fix 4b): verify_before_commit uses job.scope (not caller-supplied inv_for_cancel.scope),
        //    so a minimal cancel invocation still succeeds AND a widened cancel invocation cannot bypass scope!
        let minimal_cancel_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()).with_deadline_ms(500);
        assert_eq!(job.verify_before_commit(&host, &minimal_cancel_inv), Ok(()));

        // 7. Regression (Fix 4c): base_docs outside plugin's effective document scope (e.g. CurrentDocument vs doc 2) fail OutOfScope!
        let p_cur = plugin(pkg_a.as_str(), &["document.edit.current"], 1);
        host.grants.0.insert((app, pkg_a.clone()), grant(pkg_a.as_str(), &["document.edit.current"], 1, false));
        let cur_job = JobRecord {
            id: JobId(43),
            owner: Principal::Plugin(Box::new(p_cur)),
            origin: OriginChain::empty(),
            replayed_by_user: false,
            op: OpId::new("timeline.render").unwrap(),
            scope: CapturedScope {
                doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
                open_docs: std::collections::BTreeSet::from([DocId(1), DocId(2)]),
                ..CapturedScope::default()
            },
            base_docs: vec![DocHandle::new(DocId(1), DocRevision(5)), DocHandle::new(DocId(2), DocRevision(8))],
            target_files: vec![],
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
            state: JobState::Running,
            progress: JobProgress::new(Some(0.9), None).unwrap(),
            outputs: Vec::new(),
            error: None,
        };
        assert_eq!(cur_job.verify_before_commit(&host, &minimal_cancel_inv), Err(OpError::Denied(DenyReason::OutOfScope)));

        // 8. Regression (Self-Audit Bug 4): Clipboard job without user_initiated_action returns ClipboardRequiresUserAction.
        let p_clip = plugin(pkg_a.as_str(), &["clipboard.read"], 1);
        host.host_caps.insert(Permission::parse("clipboard.read").unwrap());
        host.grants.0.insert((AppId::new("filmcraft").unwrap(), pkg_a), grant("io.github.alpha.one", &["clipboard.read"], 1, false));
        let clip_job = JobRecord {
            id: JobId(44),
            owner: Principal::Plugin(Box::new(p_clip)),
            origin: OriginChain::empty(),
            replayed_by_user: false,
            op: OpId::new("clipboard.copy").unwrap(),
            scope: CapturedScope { user_initiated_action: false, ..CapturedScope::default() },
            base_docs: vec![],
            target_files: vec![],
            required_caps: CapabilitySet::from_iter([Permission::parse("clipboard.read").unwrap()]),
            state: JobState::Running,
            progress: JobProgress::new(Some(0.5), None).unwrap(),
            outputs: Vec::new(),
            error: None,
        };
        assert_eq!(clip_job.verify_before_commit(&host, &minimal_cancel_inv), Err(OpError::Denied(DenyReason::ClipboardRequiresUserAction)));
    }

    #[test]
    fn job_record_preserves_replay_authority_and_blocks_plugin_bypass() {
        let app = AppId::new("filmcraft").unwrap();
        let pkg_a = ExtensionId::new("io.github.alpha.one").unwrap();
        let p_a = plugin(pkg_a.as_str(), &["document.edit.current"], 1);

        // Plugin A's grant is revoked!
        let mut grants = BTreeMap::new();
        grants.insert((app, pkg_a), grant("io.github.alpha.one", &["document.edit.current"], 1, true));

        let host = DummyHost {
            cancelled: false,
            now_ms: 100,
            revs: BTreeMap::from([(DocId(1), DocRevision(5))]),
            grants: DummyGrants(grants),
            host_caps: CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
            policy: MachinePolicy::default(),
        };

        let scope = CapturedScope {
            doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
            open_docs: std::collections::BTreeSet::from([DocId(1)]),
            ..CapturedScope::default()
        };
        let plugin_origin = OriginChain::from_vec(vec![Principal::Plugin(Box::new(p_a.clone()))]).unwrap();
        let replay_inv = Invocation::for_replay(Principal::Gui, plugin_origin.clone(), scope.clone()).unwrap();

        // 1. Explicit GUI replay preserves plugin provenance in `origin` but runs under GUI authority
        //    even after Plugin A's grant has been revoked.
        let replay_job = JobRecord::for_invocation(
            JobId(50),
            &replay_inv,
            OpId::new("timeline.render").unwrap(),
            vec![DocHandle::new(DocId(1), DocRevision(5))],
            vec![],
            CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
        );
        assert!(replay_job.replayed_by_user);
        assert_eq!(replay_job.owner, Principal::Gui);
        assert_eq!(replay_job.origin, plugin_origin);
        assert_eq!(replay_job.verify_before_commit(&host, &replay_inv), Ok(()));

        // 2. Non-replay [Plugin A] -> Gui (confused deputy) STILL fails closed when Plugin A is revoked.
        let non_replay_inv = Invocation::new(Principal::Gui, plugin_origin.clone(), scope.clone());
        let non_replay_job = JobRecord::for_invocation(
            JobId(51),
            &non_replay_inv,
            OpId::new("timeline.render").unwrap(),
            vec![DocHandle::new(DocId(1), DocRevision(5))],
            vec![],
            CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]),
        );
        assert!(!non_replay_job.replayed_by_user);
        assert_eq!(non_replay_job.verify_before_commit(&host, &non_replay_inv), Err(OpError::Denied(DenyReason::GrantRevokedOrStale)));

        // 3. Tampered JobRecord with replayed_by_user=true on a Plugin owner STILL checks Plugin A's grant.
        let mut tampered = replay_job;
        tampered.owner = Principal::Plugin(Box::new(p_a));
        assert_eq!(tampered.verify_before_commit(&host, &replay_inv), Err(OpError::Denied(DenyReason::GrantRevokedOrStale)));
    }

    #[test]
    fn job_record_verify_before_commit_checks_target_files_independently_of_required_caps() {
        let app = AppId::new("filmcraft").unwrap();
        let pkg_a = ExtensionId::new("io.github.alpha.one").unwrap();
        let p_a = plugin(pkg_a.as_str(), &[], 1);

        let mut grants = BTreeMap::new();
        grants.insert((app, pkg_a), grant("io.github.alpha.one", &[], 1, false));

        let mut host = DummyHost {
            cancelled: false,
            now_ms: 100,
            revs: BTreeMap::new(),
            grants: DummyGrants(grants),
            host_caps: CapabilitySet::empty(),
            policy: MachinePolicy::default(),
        };

        let inv = Invocation::new(Principal::Plugin(Box::new(p_a)), OriginChain::empty(), CapturedScope::default());

        // 1. OwnStorage target with empty required_caps passes while policy allows own storage,
        //    and fails BlockedByPolicy once machine policy disables allow_plugin_own_storage.
        let own_storage_job = JobRecord::for_invocation(
            JobId(60),
            &inv,
            OpId::new("plugin.export_cache").unwrap(),
            vec![],
            vec![(crate::permission::FileAccess::Write, crate::handle::FileTarget::OwnStorage)],
            CapabilitySet::empty(),
        );
        assert_eq!(own_storage_job.verify_before_commit(&host, &inv), Ok(()));
        host.policy.allow_plugin_own_storage = false;
        assert_eq!(own_storage_job.verify_before_commit(&host, &inv), Err(OpError::Denied(DenyReason::BlockedByPolicy)));
        host.policy.allow_plugin_own_storage = true;

        // 2. PickedItem target outside captured scope fails OutOfScope even with empty required_caps.
        let picked_job = JobRecord::for_invocation(
            JobId(61),
            &inv,
            OpId::new("plugin.write_file").unwrap(),
            vec![],
            vec![(crate::permission::FileAccess::Write, crate::handle::FileTarget::PickedItem(crate::handle::FileToken::new("tok_1").unwrap()))],
            CapabilitySet::empty(),
        );
        assert_eq!(picked_job.verify_before_commit(&host, &inv), Err(OpError::Denied(DenyReason::OutOfScope)));

        // 3. Round-trip serialization preserves target_files, and legacy JSON omitting target_files defaults to empty.
        let json = serde_json::to_string(&own_storage_job).unwrap();
        let decoded: JobRecord = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.target_files, own_storage_job.target_files);
    }
}
