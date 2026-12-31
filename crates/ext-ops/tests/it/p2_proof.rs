//! End-to-end P2 security proof suite (`docs/ARCHITECTURE.md` §22):
//! - Denial before any side effect or availability probe;
//! - Management/Core/Internal operations unreachable by plugins;
//! - Oracle-free check ordering (Exposure -> Parse/Resolve -> Authorization -> Revision -> Availability);
//! - Nested failure transaction poisoning even when outer handler swallows errors;
//! - Pre-commit grant revocation rollback with zero Outbox flush;
//! - Post-commit event dispatch before fail-fast Outbox flush with partial-failure reporting;
//! - Atomic batch rollback on mid-batch denial;
//! - Zero-JSON typed GUI hot path with origin-labelled commits and habit learning.

use craft_ext_core::id::{AppId, ExtensionId};
use craft_ext_core::tier::Tier;
use craft_ext_core::version::Version;
use craft_ext_ops::auth::ResolvedRequest;
use craft_ext_ops::descriptor::{Exposure, Interaction, Marking, OpDescriptor, OpKind, OpVersion};
use craft_ext_ops::dispatch::{DispatchHost, Dispatcher, EffectOutcome, JsonOpHandler, TypedOp};
use craft_ext_ops::error::{DenyReason, ExitCode, OpError};
use craft_ext_ops::grant::{GrantGeneration, GrantLookup, GrantRecord, InteractionStyle, SourceBinding};
use craft_ext_ops::handle::{DocHandle, DocId, DocRevision, ObjectHandle};
use craft_ext_ops::id::{ContributionId, OpId};
use craft_ext_ops::invocation::{CapturedScope, Invocation, TxnId};
use craft_ext_ops::job::{JobId, JobRecord};
use craft_ext_ops::permission::{CapabilitySet, MachinePolicy, Permission};
use craft_ext_ops::principal::{OriginChain, PluginPrincipal, Principal};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Default)]
struct GrantStore {
    records: BTreeMap<(AppId, ExtensionId), GrantRecord>,
}

impl GrantLookup for GrantStore {
    fn current_grant(&self, app: &AppId, package: &ExtensionId) -> Option<GrantRecord> {
        self.records.get(&(app.clone(), package.clone())).cloned()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MockEffect {
    Ok(String),
    Fail(String),
}

struct MockHost {
    now_ms: u64,
    cancelled: bool,
    cancelled_deadlines: BTreeSet<u64>,
    fail_begin_txn: bool,
    grants: GrantStore,
    host_caps: CapabilitySet,
    policy: MachinePolicy,
    revs: BTreeMap<DocId, DocRevision>,
    next_txn: u64,
    next_job: u64,
    begin_txn_calls: usize,
    commit_txn_calls: usize,
    rollback_txn_calls: usize,
    txn_labels: Vec<String>,
    outbox_effects_run: usize,
    jobs_enqueued: usize,
    events_emitted: usize,
    timeline: Vec<String>,
}

impl MockHost {
    fn new() -> Self {
        Self {
            now_ms: 100,
            cancelled: false,
            cancelled_deadlines: BTreeSet::new(),
            fail_begin_txn: false,
            grants: GrantStore::default(),
            host_caps: CapabilitySet::from_iter([
                Permission::parse("document.read.all").unwrap(),
                Permission::parse("document.edit.all").unwrap(),
                Permission::parse("network.connect:api.example.com").unwrap(),
            ]),
            policy: MachinePolicy::default(),
            revs: BTreeMap::from([(DocId(1), DocRevision(5)), (DocId(2), DocRevision(1))]),
            next_txn: 1,
            next_job: 1,
            begin_txn_calls: 0,
            commit_txn_calls: 0,
            rollback_txn_calls: 0,
            txn_labels: Vec::new(),
            outbox_effects_run: 0,
            jobs_enqueued: 0,
            events_emitted: 0,
            timeline: Vec::new(),
        }
    }

    fn insert_grant(&mut self, pkg: &str, perms: &[&str], generation: u64, revoked: bool) {
        let app = AppId::new("filmcraft").unwrap();
        let package = ExtensionId::new(pkg).unwrap();
        self.grants.records.insert(
            (app.clone(), package.clone()),
            GrantRecord {
                app,
                package,
                source: SourceBinding::new(Tier::FirstParty, None).unwrap(),
                permissions: CapabilitySet::from_iter(perms.iter().map(|s| Permission::parse(s).unwrap())),
                generation: GrantGeneration(generation),
                granted_release: Version::new(1, 0, 0),
                granted_at: 1_700_000_000,
                revoked,
            },
        );
    }
}

impl DispatchHost for MockHost {
    type Effect = MockEffect;
    type Event = String;

    fn now_ms(&self) -> u64 {
        self.now_ms
    }

    fn is_cancelled(&self, inv: &Invocation) -> bool {
        self.cancelled || inv.deadline_ms().is_some_and(|d| self.cancelled_deadlines.contains(&d))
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

    fn begin_transaction(&mut self, label: &str, _origin: &Principal) -> Result<TxnId, OpError> {
        self.begin_txn_calls += 1;
        if self.fail_begin_txn {
            return Err(OpError::TransactionFailed("transaction store busy".to_string()));
        }
        self.txn_labels.push(label.to_string());
        self.timeline.push(format!("begin:{label}"));
        let id = TxnId(self.next_txn);
        self.next_txn += 1;
        Ok(id)
    }

    fn commit_transaction(&mut self, txn: TxnId) -> Result<(), OpError> {
        self.commit_txn_calls += 1;
        self.timeline.push(format!("commit:{}", txn.0));
        Ok(())
    }

    fn rollback_transaction(&mut self, txn: TxnId) {
        self.rollback_txn_calls += 1;
        self.timeline.push(format!("rollback:{}", txn.0));
    }

    fn run_effect(&mut self, effect: Self::Effect) -> Result<String, OpError> {
        self.outbox_effects_run += 1;
        match effect {
            MockEffect::Ok(name) => {
                self.timeline.push(format!("effect_ok:{name}"));
                Ok(name)
            }
            MockEffect::Fail(reason) => {
                self.timeline.push(format!("effect_fail:{reason}"));
                Err(OpError::ExecutionFailed(reason))
            }
        }
    }

    fn enqueue_job(&mut self, job: JobRecord) -> Result<JobId, OpError> {
        self.jobs_enqueued += 1;
        let id = JobId(self.next_job);
        self.next_job += 1;
        self.timeline.push(format!("job:{}", job.op));
        Ok(id)
    }

    fn emit_post_commit_event(&mut self, event: Self::Event) {
        self.events_emitted += 1;
        self.timeline.push(format!("event:{event}"));
    }
}

fn plugin_inv(pkg: &str, imports: &[&str], generation: u64, scope: CapturedScope) -> Invocation {
    let p = PluginPrincipal {
        app: AppId::new("filmcraft").unwrap(),
        package: ExtensionId::new(pkg).unwrap(),
        release: Version::new(1, 0, 0),
        contribution: ContributionId::new(&format!("{pkg}/tool")).unwrap(),
        style: InteractionStyle::Session,
        style_imports: CapabilitySet::from_iter(imports.iter().map(|s| Permission::parse(s).unwrap())),
        grant_generation: GrantGeneration(generation),
    };
    Invocation::new(Principal::Plugin(Box::new(p)), OriginChain::empty(), scope)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditArgs {
    doc_id: u64,
    doc_rev: u64,
    object_id: u64,
    #[serde(default)]
    explicit: bool,
}

struct MockEditJsonOp {
    desc: OpDescriptor,
    required_perm: Permission,
    available: bool,
    availability_calls: Arc<AtomicUsize>,
    handler_calls: Arc<AtomicUsize>,
    queue_effect: Option<MockEffect>,
    queue_job: bool,
    emit_event: Option<String>,
}

impl JsonOpHandler<MockHost> for MockEditJsonOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        let args: EditArgs = serde_json::from_slice(raw_args).map_err(|e| OpError::InvalidArguments(e.to_string()))?;
        let doc = DocHandle::new(DocId(args.doc_id), DocRevision(args.doc_rev));
        let obj = ObjectHandle::new(DocId(args.doc_id), args.object_id, DocRevision(args.doc_rev));
        let resolved = ResolvedRequest {
            required_caps: CapabilitySet::from_iter([self.required_perm.clone()]),
            target_docs: vec![doc],
            target_objects: vec![obj],
            explicit_targets: args.explicit,
            ..ResolvedRequest::default()
        };
        Ok((serde_json::json!({ "doc_id": args.doc_id, "object_id": args.object_id }), resolved))
    }

    fn check_availability(&self, _resolved: &ResolvedRequest) -> Result<(), OpError> {
        self.availability_calls.fetch_add(1, Ordering::SeqCst);
        if self.available { Ok(()) } else { Err(OpError::Unavailable("layer is locked".to_string())) }
    }

    fn execute_json(&self, dispatcher: &mut Dispatcher<MockHost>, inv: &Invocation, parsed: serde_json::Value) -> Result<serde_json::Value, OpError> {
        self.handler_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(ref eff) = self.queue_effect {
            dispatcher.queue_effect(eff.clone());
        }
        if self.queue_job {
            dispatcher.queue_job(JobRecord::for_invocation(
                JobId(0),
                inv,
                self.desc.id().clone(),
                vec![DocHandle::new(DocId(1), DocRevision(5))],
                vec![],
                CapabilitySet::from_iter([self.required_perm.clone()]),
            ));
        }
        if let Some(ref ev) = self.emit_event {
            dispatcher.emit_event(ev.clone());
        }
        Ok(parsed)
    }
}

#[test]
fn denial_happens_before_any_side_effect_or_availability() {
    let avail_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &["document.edit.selection"], 1, false);

    let mut dispatcher = Dispatcher::new(host);
    let edit_id = OpId::new("layer.edit").unwrap();
    let hidden_id = OpId::new("internal.only").unwrap();
    let mgmt_id = OpId::new("plugin.install").unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                edit_id.clone(),
                "Edit Layer",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: false,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: Some(MockEffect::Ok("write".to_string())),
            queue_job: true,
            emit_event: Some("edited".to_string()),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                hidden_id.clone(),
                "Internal Op",
                OpKind::Edit,
                Marking::Internal,
                Exposure { gui: false, cli: false, automation: false, plugin: false },
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                mgmt_id.clone(),
                "Install Plugin",
                OpKind::Effect,
                Marking::Management,
                Exposure::default_for(Marking::Management, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    let scope = CapturedScope {
        doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
        open_docs: BTreeSet::from([DocId(1)]),
        selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(5))]),
        ..CapturedScope::default()
    };

    // 1. Unexposed / Internal / Management ops
    let inv_ok = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 1, scope.clone());
    assert_eq!(
        dispatcher.execute_json(&inv_ok, &hidden_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#).unwrap_err(),
        OpError::Denied(DenyReason::ProtectedOperation)
    );
    assert_eq!(
        dispatcher.execute_json(&inv_ok, &mgmt_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#).unwrap_err(),
        OpError::Denied(DenyReason::ProtectedOperation)
    );

    // 2. Missing permission
    let inv_no_perm = plugin_inv("io.github.ink.grain", &[], 1, scope.clone());
    assert!(matches!(
        dispatcher.execute_json(&inv_no_perm, &edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#),
        Err(OpError::Denied(DenyReason::MissingPermissions { .. }))
    ));

    // 3. Stale grant generation
    let inv_stale_gen = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 99, scope.clone());
    assert_eq!(
        dispatcher.execute_json(&inv_stale_gen, &edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#).unwrap_err(),
        OpError::Denied(DenyReason::GrantRevokedOrStale)
    );

    // 4. Out-of-scope target (even with explicit_targets = true)
    assert_eq!(
        dispatcher.execute_json(&inv_ok, &edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":999,"explicit":true}"#).unwrap_err(),
        OpError::Denied(DenyReason::OutOfScope)
    );

    // 5. Machine policy denied_ops
    dispatcher.host_mut().policy.denied_ops.insert(edit_id.clone());
    assert_eq!(
        dispatcher.execute_json(&inv_ok, &edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#).unwrap_err(),
        OpError::Denied(DenyReason::BlockedByPolicy)
    );

    // Zero side effects, zero transactions, zero availability calls, zero handler calls!
    assert_eq!(avail_calls.load(Ordering::SeqCst), 0);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(dispatcher.host().begin_txn_calls, 0);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
    assert_eq!(dispatcher.host().jobs_enqueued, 0);
    assert_eq!(dispatcher.host().events_emitted, 0);
}

#[test]
fn oracle_free_ordering_hides_parse_stale_and_availability_from_unauthorized_callers() {
    let avail_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &["document.edit.selection"], 1, false);
    let mut dispatcher = Dispatcher::new(host);

    let mgmt_id = OpId::new("plugin.revoke").unwrap();
    let edit_id = OpId::new("layer.edit").unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                mgmt_id.clone(),
                "Revoke Plugin",
                OpKind::Effect,
                Marking::Management,
                Exposure::default_for(Marking::Management, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: false,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                edit_id.clone(),
                "Edit Layer",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: false,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    let scope = CapturedScope {
        doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
        open_docs: BTreeSet::from([DocId(1)]),
        selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(5))]),
        ..CapturedScope::default()
    };

    // 1. Unauthorized plugin passing malformed JSON to Management op gets ExitCode(4), NOT Usage(2)!
    let inv_plugin = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 1, scope.clone());
    let err_malformed = dispatcher.execute_json(&inv_plugin, &mgmt_id, b"{{not valid json").unwrap_err();
    assert_eq!(err_malformed.exit_code(), ExitCode::NotPermittedOrMissingPlugin);

    // 2. Unauthorized plugin (out-of-scope target) targeting stale doc gets ExitCode(4), NOT StaleDocument(1)!
    let err_stale_unauth = dispatcher.execute_json(&inv_plugin, &edit_id, br#"{"doc_id":1,"doc_rev":1,"object_id":999}"#).unwrap_err();
    assert_eq!(err_stale_unauth, OpError::Denied(DenyReason::OutOfScope));
    assert_eq!(err_stale_unauth.exit_code(), ExitCode::NotPermittedOrMissingPlugin);

    // 3. Authorized plugin targeting stale selected doc gets StaleDocument(1) BEFORE availability() runs!
    let err_stale_auth = dispatcher.execute_json(&inv_plugin, &edit_id, br#"{"doc_id":1,"doc_rev":1,"object_id":10}"#).unwrap_err();
    assert!(matches!(err_stale_auth, OpError::StaleDocument(_)));
    assert_eq!(err_stale_auth.exit_code(), ExitCode::Failed);
    assert_eq!(avail_calls.load(Ordering::SeqCst), 0);

    // 4. Authorized plugin with fresh revision reaches availability() and gets Unavailable(2).
    let err_unavail = dispatcher.execute_json(&inv_plugin, &edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#).unwrap_err();
    assert!(matches!(err_unavail, OpError::Unavailable(_)));
    assert_eq!(err_unavail.exit_code(), ExitCode::Usage);
    assert_eq!(avail_calls.load(Ordering::SeqCst), 1);
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
}

struct FailingNestedTypedOp {
    desc: OpDescriptor,
}

impl TypedOp<MockHost> for FailingNestedTypedOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, _dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        Err(OpError::ExecutionFailed("nested boom".to_string()))
    }
}

struct SwallowingOuterTypedOp {
    desc: OpDescriptor,
    inner: FailingNestedTypedOp,
}

impl TypedOp<MockHost> for SwallowingOuterTypedOp {
    type Args = ();
    type Result = &'static str;

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, inv: &Invocation, _args: Self::Args) -> Result<&'static str, OpError> {
        dispatcher.queue_effect(MockEffect::Ok("must-not-run".to_string()));
        dispatcher.queue_job(JobRecord::for_invocation(JobId(0), inv, self.desc.id().clone(), vec![], vec![], CapabilitySet::empty()));
        dispatcher.emit_event("must-not-emit".to_string());

        // Invoke nested Edit that fails, and deliberately SWALLOW its Err!
        let _swallowed = dispatcher.execute_typed(inv, &self.inner, ());
        Ok("outer-pretends-ok")
    }
}

#[test]
fn nested_failure_poisons_outer_transaction_even_if_swallowed() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let outer = SwallowingOuterTypedOp {
        desc: OpDescriptor::new(
            OpId::new("layer.outer").unwrap(),
            "Outer Edit",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        inner: FailingNestedTypedOp {
            desc: OpDescriptor::new(
                OpId::new("layer.inner").unwrap(),
                "Inner Edit",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        },
    };

    let gui_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());
    let err = dispatcher.execute_typed(&gui_inv, &outer, ()).unwrap_err();
    assert!(matches!(err, OpError::TransactionFailed(_)));
    assert_eq!(err.exit_code(), ExitCode::Failed);
    assert_eq!(dispatcher.host().begin_txn_calls, 1);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
    assert_eq!(dispatcher.host().jobs_enqueued, 0);
    assert_eq!(dispatcher.host().events_emitted, 0);
}

struct MidFlightRevokeOp {
    desc: OpDescriptor,
}

impl TypedOp<MockHost> for MidFlightRevokeOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap()]),
            ..ResolvedRequest::default()
        })
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        dispatcher.queue_effect(MockEffect::Ok("must-not-run-after-revoke".to_string()));
        dispatcher.emit_event("must-not-emit-after-revoke".to_string());
        // Simulate revocation happening mid-flight before commit!
        dispatcher.host_mut().insert_grant("io.github.ink.grain", &["document.edit.selection"], 2, true);
        Ok(())
    }
}

#[test]
fn pre_commit_revocation_aborts_before_commit_and_drops_outbox() {
    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &["document.edit.selection"], 1, false);
    let mut dispatcher = Dispatcher::new(host);

    let op = MidFlightRevokeOp {
        desc: OpDescriptor::new(
            OpId::new("layer.edit").unwrap(),
            "Edit Layer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
    };

    let scope = CapturedScope { doc: Some(DocHandle::new(DocId(1), DocRevision(5))), ..CapturedScope::default() };
    let inv = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 1, scope);
    let err = dispatcher.execute_typed(&inv, &op, ()).unwrap_err();
    assert_eq!(err, OpError::Denied(DenyReason::GrantRevokedOrStale));
    assert_eq!(err.exit_code(), ExitCode::NotPermittedOrMissingPlugin);
    assert_eq!(dispatcher.host().begin_txn_calls, 1);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
    assert_eq!(dispatcher.host().events_emitted, 0);
}

struct MultiOutboxOp {
    desc: OpDescriptor,
}

impl TypedOp<MockHost> for MultiOutboxOp {
    type Args = ();
    type Result = &'static str;

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<&'static str, OpError> {
        dispatcher.queue_effect(MockEffect::Ok("first".to_string()));
        dispatcher.queue_effect(MockEffect::Fail("disk full".to_string()));
        dispatcher.queue_effect(MockEffect::Ok("third-skipped".to_string()));
        dispatcher.emit_event("doc-committed".to_string());
        Ok("done")
    }
}

#[test]
fn outbox_partial_failure_keeps_commit_emits_events_and_fails_fast() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let op = MultiOutboxOp {
        desc: OpDescriptor::new(
            OpId::new("layer.export").unwrap(),
            "Export Layer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
    };
    let inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());
    let outcome = dispatcher.execute_typed(&inv, &op, ()).unwrap();

    assert!(outcome.committed);
    assert!(outcome.effects.committed);
    assert_eq!(outcome.effects.outcomes.len(), 2);
    assert_eq!(outcome.effects.outcomes[0], EffectOutcome::EffectSucceeded("first".to_string()));
    assert!(matches!(outcome.effects.outcomes[1], EffectOutcome::Failed(OpError::ExecutionFailed(_))));
    assert!(outcome.effects.halted_error.is_some());

    assert_eq!(dispatcher.host().commit_txn_calls, 1);
    assert_eq!(dispatcher.host().events_emitted, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 2);
    // Verify exact ordering: commit -> event -> effect 1 -> effect 2 fail (effect 3 never runs).
    assert_eq!(
        dispatcher.host().timeline,
        vec![
            "begin:Export Layer".to_string(),
            "commit:1".to_string(),
            "event:doc-committed".to_string(),
            "effect_ok:first".to_string(),
            "effect_fail:disk full".to_string(),
        ]
    );
}

#[test]
fn batch_executes_under_single_txn_and_rolls_back_on_step_2_failure() {
    let avail_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &["document.edit.selection"], 1, false);
    let mut dispatcher = Dispatcher::new(host);

    let edit_id = OpId::new("layer.edit").unwrap();
    let mgmt_id = OpId::new("plugin.remove").unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                edit_id.clone(),
                "Edit Layer",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: Some(MockEffect::Ok("write".to_string())),
            queue_job: true,
            emit_event: Some("edited".to_string()),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                mgmt_id.clone(),
                "Remove Plugin",
                OpKind::Effect,
                Marking::Management,
                Exposure::default_for(Marking::Management, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    let scope = CapturedScope {
        doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
        open_docs: BTreeSet::from([DocId(1)]),
        selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(5))]),
        ..CapturedScope::default()
    };
    let inv = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 1, scope);

    let step1_args = br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#;
    let step2_args = br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#;
    let err = dispatcher.execute_batch(&inv, &[(&edit_id, step1_args), (&mgmt_id, step2_args)]).unwrap_err();
    assert_eq!(err, OpError::Denied(DenyReason::ProtectedOperation));
    assert_eq!(err.exit_code(), ExitCode::NotPermittedOrMissingPlugin);

    // Step 1 ran inside the batch txn, step 2 denied -> whole batch rolled back with ZERO outbox effects/jobs/events!
    assert_eq!(handler_calls.load(Ordering::SeqCst), 1);
    assert_eq!(dispatcher.host().begin_txn_calls, 1);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
    assert_eq!(dispatcher.host().jobs_enqueued, 0);
    assert_eq!(dispatcher.host().events_emitted, 0);
}

struct TypedTransformOp {
    desc: OpDescriptor,
}

impl TypedOp<MockHost> for TypedTransformOp {
    type Args = (i32, i32);
    type Result = i32;

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, _dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, args: Self::Args) -> Result<i32, OpError> {
        Ok(args.0 + args.1)
    }
}

#[test]
fn typed_gui_hot_path_bypasses_json_and_commits_with_origin_label() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let op = TypedTransformOp {
        desc: OpDescriptor::new(
            OpId::new("layer.nudge").unwrap(),
            "Nudge Layer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, false, false),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
    };
    let inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());
    assert!(inv.trains_habit_learning());

    let outcome = dispatcher.execute_typed(&inv, &op, (10, 32)).unwrap();
    assert_eq!(outcome.value, 42);
    assert!(outcome.committed);
    assert_eq!(dispatcher.host().commit_txn_calls, 1);
    assert_eq!(dispatcher.host().txn_labels, vec!["Nudge Layer".to_string()]);
}

// --- Regression tests for independent security review findings ---

struct QueryWithSideEffectOp {
    desc: OpDescriptor,
    inner_edit_id: OpId,
}

impl JsonOpHandler<MockHost> for QueryWithSideEffectOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        dispatcher.emit_event("query-event-must-wait".to_string());
        dispatcher.queue_effect(MockEffect::Ok("query-effect-must-wait".to_string()));
        let _ = dispatcher.execute_json(inv, &self.inner_edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#)?;
        Ok(serde_json::json!({"ok": true}))
    }
}

struct SwallowingPoisonJsonOp {
    desc: OpDescriptor,
    fail_id: OpId,
}

impl JsonOpHandler<MockHost> for SwallowingPoisonJsonOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        let _swallowed = dispatcher.execute_json(inv, &self.fail_id, br#"{}"#);
        Ok(serde_json::json!({"swallowed": true}))
    }
}

struct AlwaysFailJsonOp {
    desc: OpDescriptor,
}

impl JsonOpHandler<MockHost> for AlwaysFailJsonOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        _dispatcher: &mut Dispatcher<MockHost>,
        _inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        Err(OpError::ExecutionFailed("inner fail".to_string()))
    }
}

#[test]
fn batch_keeps_step1_query_side_effects_atomic_and_short_circuits_on_poison() {
    let avail_calls = Arc::new(AtomicUsize::new(0));
    let handler_calls = Arc::new(AtomicUsize::new(0));

    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &["document.edit.selection"], 1, false);
    let mut dispatcher = Dispatcher::new(host);

    let edit_id = OpId::new("layer.edit").unwrap();
    let query_id = OpId::new("layer.inspect").unwrap();
    let mgmt_id = OpId::new("plugin.remove").unwrap();
    let swallow_id = OpId::new("layer.swallow").unwrap();
    let fail_id = OpId::new("layer.fail").unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                edit_id.clone(),
                "Edit Layer",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: Some(MockEffect::Ok("edit-effect".to_string())),
            queue_job: false,
            emit_event: Some("edit-event".to_string()),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(QueryWithSideEffectOp {
            desc: OpDescriptor::new(
                query_id.clone(),
                "Inspect Layer",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            inner_edit_id: edit_id.clone(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                mgmt_id.clone(),
                "Remove Plugin",
                OpKind::Effect,
                Marking::Management,
                Exposure::default_for(Marking::Management, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::clone(&avail_calls),
            handler_calls: Arc::clone(&handler_calls),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(SwallowingPoisonJsonOp {
            desc: OpDescriptor::new(
                swallow_id.clone(),
                "Swallow Fail",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            fail_id: fail_id.clone(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(AlwaysFailJsonOp {
            desc: OpDescriptor::new(
                fail_id.clone(),
                "Always Fail",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        }))
        .unwrap();

    let scope = CapturedScope {
        doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
        open_docs: BTreeSet::from([DocId(1)]),
        selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(5))]),
        ..CapturedScope::default()
    };
    let inv = plugin_inv("io.github.ink.grain", &["document.edit.selection"], 1, scope.clone());

    // Case A: Step 1 is a Query that emits an event, queues an effect, and calls nested Edit;
    // Step 2 is unauthorized -> NOTHING may commit or flush!
    let err = dispatcher.execute_batch(&inv, &[(&query_id, br#"{}"#), (&mgmt_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#)]).unwrap_err();
    assert_eq!(err, OpError::Denied(DenyReason::ProtectedOperation));
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
    assert_eq!(dispatcher.host().events_emitted, 0);

    // Case B: Step 1 swallows nested failure (poisoning batch txn) -> Step 2 handler MUST NOT run!
    handler_calls.store(0, Ordering::SeqCst);
    let err_poison =
        dispatcher.execute_batch(&inv, &[(&swallow_id, br#"{}"#), (&edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#)]).unwrap_err();
    assert!(matches!(err_poison, OpError::TransactionFailed(_)));
    assert_eq!(handler_calls.load(Ordering::SeqCst), 0);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
}

struct OwnStorageMidFlightPolicyOp {
    desc: OpDescriptor,
}

impl TypedOp<MockHost> for OwnStorageMidFlightPolicyOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest {
            target_files: vec![(craft_ext_ops::FileAccess::Write, craft_ext_ops::FileTarget::OwnStorage)],
            ..ResolvedRequest::default()
        })
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        dispatcher.queue_effect(MockEffect::Ok("write-own-storage".to_string()));
        // Mid-flight machine policy blocks own_storage before commit!
        dispatcher.host_mut().policy.allow_plugin_own_storage = false;
        Ok(())
    }
}

struct NestedTightDeadlineOp {
    desc: OpDescriptor,
    inner: TypedTransformOp,
}

impl TypedOp<MockHost> for NestedTightDeadlineOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        let nested_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()).with_deadline_ms(150);
        dispatcher.execute_typed(&nested_inv, &self.inner, (1, 2))?;
        // Clock advances past nested deadline (150) while outer deadline (500) is still valid!
        dispatcher.host_mut().now_ms = 200;
        dispatcher.queue_effect(MockEffect::Ok("must-not-run-after-nested-timeout".to_string()));
        Ok(())
    }
}

#[test]
fn pre_commit_rechecks_target_files_policy_and_nested_deadlines() {
    // 1. Mid-flight policy blocking OwnStorage aborts commit even when required_caps is empty.
    let mut host = MockHost::new();
    host.insert_grant("io.github.ink.grain", &[], 1, false);
    let mut dispatcher = Dispatcher::new(host);
    let op = OwnStorageMidFlightPolicyOp {
        desc: OpDescriptor::new(
            OpId::new("plugin.save").unwrap(),
            "Save Settings",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
    };
    let inv = plugin_inv("io.github.ink.grain", &[], 1, CapturedScope::default());
    let err = dispatcher.execute_typed(&inv, &op, ()).unwrap_err();
    assert_eq!(err, OpError::Denied(DenyReason::BlockedByPolicy));
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);

    // 2. Nested call with tighter deadline that expires before outer commit aborts commit with TimedOut.
    let mut dispatcher2 = Dispatcher::new(MockHost::new());
    let nested_op = NestedTightDeadlineOp {
        desc: OpDescriptor::new(
            OpId::new("layer.outer").unwrap(),
            "Outer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        inner: TypedTransformOp {
            desc: OpDescriptor::new(
                OpId::new("layer.inner").unwrap(),
                "Inner",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        },
    };
    let outer_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()).with_deadline_ms(500);
    let err_timeout = dispatcher2.execute_typed(&outer_inv, &nested_op, ()).unwrap_err();
    assert_eq!(err_timeout, OpError::TimedOut);
    assert_eq!(dispatcher2.host().commit_txn_calls, 0);
    assert_eq!(dispatcher2.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher2.host().outbox_effects_run, 0);
}

struct QuerySwallowNestedQueryFailOp {
    desc: OpDescriptor,
    fail_query_id: OpId,
}

impl JsonOpHandler<MockHost> for QuerySwallowNestedQueryFailOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        dispatcher.queue_effect(MockEffect::Ok("must-not-flush-after-query-poison".to_string()));
        let _swallowed = dispatcher.execute_json(inv, &self.fail_query_id, br#"{}"#);
        Ok(serde_json::json!({"swallowed": true}))
    }
}

struct QuerySwallowInnerBatchFailOp {
    desc: OpDescriptor,
    good_query_id: OpId,
    fail_query_id: OpId,
}

impl JsonOpHandler<MockHost> for QuerySwallowInnerBatchFailOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        // Nested batch fails at step 2; outer Query swallows error.
        let _swallowed = dispatcher.execute_batch(inv, &[(&self.good_query_id, br#"{}"#), (&self.fail_query_id, br#"{}"#)]);
        Ok(serde_json::json!({"swallowed": true}))
    }
}

struct GoodEffectQueryOp {
    desc: OpDescriptor,
}

impl JsonOpHandler<MockHost> for GoodEffectQueryOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        _inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        dispatcher.queue_effect(MockEffect::Ok("leaked-from-failed-inner-batch".to_string()));
        Ok(serde_json::json!({"queued": true}))
    }
}

#[test]
fn batch_poisons_and_drops_buffers_even_before_any_edit_txn_opens() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let fail_q = OpId::new("query.fail").unwrap();
    let swallow_q = OpId::new("query.swallow").unwrap();
    let good_q = OpId::new("query.good").unwrap();
    let inner_batch_q = OpId::new("query.inner_batch").unwrap();

    dispatcher
        .register_json(Arc::new(AlwaysFailJsonOp {
            desc: OpDescriptor::new(
                fail_q.clone(),
                "Fail Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(QuerySwallowNestedQueryFailOp {
            desc: OpDescriptor::new(
                swallow_q.clone(),
                "Swallow Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            fail_query_id: fail_q.clone(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(GoodEffectQueryOp {
            desc: OpDescriptor::new(
                good_q.clone(),
                "Good Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(QuerySwallowInnerBatchFailOp {
            desc: OpDescriptor::new(
                inner_batch_q.clone(),
                "Inner Batch Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            good_query_id: good_q.clone(),
            fail_query_id: fail_q,
        }))
        .unwrap();

    let inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());

    // Case 1: Swallowed nested Query error before any Edit opens active_txn MUST still poison the batch and drop outbox!
    let err1 = dispatcher.execute_batch(&inv, &[(&swallow_q, br#"{}"#)]).unwrap_err();
    assert!(matches!(err1, OpError::TransactionFailed(_)));
    assert_eq!(dispatcher.host().outbox_effects_run, 0);

    // Case 2: Swallowed failing inner batch MUST truncate its buffered outbox and poison the outer batch!
    let err2 = dispatcher.execute_batch(&inv, &[(&inner_batch_q, br#"{}"#), (&good_q, br#"{}"#)]).unwrap_err();
    assert!(matches!(err2, OpError::TransactionFailed(_)));
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
}

struct QuerySwallowBeginTxnFailOp {
    desc: OpDescriptor,
    edit_id: OpId,
}

impl JsonOpHandler<MockHost> for QuerySwallowBeginTxnFailOp {
    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve_json(&self, _raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError> {
        Ok((serde_json::json!({}), ResolvedRequest::default()))
    }

    fn execute_json(
        &self,
        dispatcher: &mut Dispatcher<MockHost>,
        inv: &Invocation,
        _parsed: serde_json::Value,
    ) -> Result<serde_json::Value, OpError> {
        dispatcher.queue_effect(MockEffect::Ok("must-not-flush-after-begin-txn-fail".to_string()));
        let _swallowed = dispatcher.execute_json(inv, &self.edit_id, br#"{"doc_id":1,"doc_rev":5,"object_id":10}"#);
        Ok(serde_json::json!({"swallowed": true}))
    }
}

#[test]
fn begin_transaction_failure_poisons_batch_even_when_swallowed() {
    let mut host = MockHost::new();
    host.fail_begin_txn = true;
    let mut dispatcher = Dispatcher::new(host);

    let edit_id = OpId::new("layer.rename").unwrap();
    let swallow_id = OpId::new("query.swallow_begin").unwrap();

    dispatcher
        .register_json(Arc::new(MockEditJsonOp {
            desc: OpDescriptor::new(
                edit_id.clone(),
                "Rename Layer",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            required_perm: Permission::parse("document.edit.selection").unwrap(),
            available: true,
            availability_calls: Arc::new(AtomicUsize::new(0)),
            handler_calls: Arc::new(AtomicUsize::new(0)),
            queue_effect: None,
            queue_job: false,
            emit_event: None,
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(QuerySwallowBeginTxnFailOp {
            desc: OpDescriptor::new(
                swallow_id.clone(),
                "Swallow Begin Fail",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
            edit_id,
        }))
        .unwrap();

    let inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());
    let err = dispatcher.execute_batch(&inv, &[(&swallow_id, br#"{}"#)]).unwrap_err();
    assert!(matches!(err, OpError::TransactionFailed(_)));
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
}

struct EditWithFailingNestedBatchOp {
    desc: OpDescriptor,
    fail_query_id: OpId,
    swallow: bool,
}

impl TypedOp<MockHost> for EditWithFailingNestedBatchOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        let res = dispatcher.execute_batch(inv, &[(&self.fail_query_id, br#"{}"#)]);
        if self.swallow { Ok(()) } else { res.map(|_| ()) }
    }
}

#[test]
fn standalone_edit_with_failing_nested_batch_does_not_poison_next_batch() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let fail_q = OpId::new("query.fail").unwrap();
    let good_q = OpId::new("query.good").unwrap();

    dispatcher
        .register_json(Arc::new(AlwaysFailJsonOp {
            desc: OpDescriptor::new(
                fail_q.clone(),
                "Fail Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        }))
        .unwrap();

    dispatcher
        .register_json(Arc::new(GoodEffectQueryOp {
            desc: OpDescriptor::new(
                good_q.clone(),
                "Good Query",
                OpKind::Query,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        }))
        .unwrap();

    let inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default());

    // Path 1: outer Edit propagates nested batch error -> rollback_top_level_txn.
    let edit_propagate = EditWithFailingNestedBatchOp {
        desc: OpDescriptor::new(
            OpId::new("layer.outer_propagate").unwrap(),
            "Outer Propagate",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        fail_query_id: fail_q.clone(),
        swallow: false,
    };
    assert!(dispatcher.execute_typed(&inv, &edit_propagate, ()).is_err());

    // Next unrelated execute_batch MUST succeed on the first try (no stale batch_poisoned) and deliver its outbox.
    let next1 = dispatcher.execute_batch(&inv, &[(&good_q, br#"{}"#)]).expect("subsequent unrelated batch must not see stale poison after rollback");
    assert_eq!(next1.step_results.len(), 1);
    assert!(!next1.committed);
    assert_eq!(next1.effects.outcomes, vec![EffectOutcome::EffectSucceeded("leaked-from-failed-inner-batch".to_string())]);
    assert!(next1.effects.halted_error.is_none());
    assert_eq!(dispatcher.host().outbox_effects_run, 1);

    // Path 2: outer Edit swallows nested batch error -> commit_top_level_txn poisoned rollback.
    let edit_swallow = EditWithFailingNestedBatchOp {
        desc: OpDescriptor::new(
            OpId::new("layer.outer_swallow").unwrap(),
            "Outer Swallow",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        fail_query_id: fail_q,
        swallow: true,
    };
    assert!(matches!(dispatcher.execute_typed(&inv, &edit_swallow, ()), Err(OpError::TransactionFailed(_))));

    // Next unrelated execute_batch MUST also succeed on the first try and deliver its outbox.
    let next2 =
        dispatcher.execute_batch(&inv, &[(&good_q, br#"{}"#)]).expect("subsequent unrelated batch must not see stale poison after poisoned commit");
    assert_eq!(next2.step_results.len(), 1);
    assert!(!next2.committed);
    assert_eq!(next2.effects.outcomes, vec![EffectOutcome::EffectSucceeded("leaked-from-failed-inner-batch".to_string())]);
    assert!(next2.effects.halted_error.is_none());
    assert_eq!(dispatcher.host().outbox_effects_run, 2);
}

struct NestedCancelledOp {
    desc: OpDescriptor,
    inner: TypedTransformOp,
}

impl TypedOp<MockHost> for NestedCancelledOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest::default())
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        let nested_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()).with_deadline_ms(400);
        dispatcher.execute_typed(&nested_inv, &self.inner, (1, 2))?;
        dispatcher.queue_effect(MockEffect::Ok("must-not-run-after-nested-cancel".to_string()));
        // Only the nested invocation (deadline 400) is marked cancelled before commit.
        dispatcher.host_mut().cancelled_deadlines.insert(400);
        Ok(())
    }
}

#[test]
fn cancelled_nested_invocation_rolls_back_outer_commit() {
    let mut dispatcher = Dispatcher::new(MockHost::new());
    let op = NestedCancelledOp {
        desc: OpDescriptor::new(
            OpId::new("layer.outer_cancel").unwrap(),
            "Outer Cancel",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        inner: TypedTransformOp {
            desc: OpDescriptor::new(
                OpId::new("layer.inner_cancel").unwrap(),
                "Inner Cancel",
                OpKind::Edit,
                Marking::Normal,
                Exposure::default_for(Marking::Normal, true, true, true),
                Interaction::None,
                OpVersion::new(Version::new(1, 0, 0)),
            )
            .unwrap(),
        },
    };
    let outer_inv = Invocation::new(Principal::Gui, OriginChain::empty(), CapturedScope::default()).with_deadline_ms(500);
    let err = dispatcher.execute_typed(&outer_inv, &op, ()).unwrap_err();
    assert_eq!(err, OpError::Cancelled);
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);
}

struct MidFlightNarrowHostCapsOp {
    desc: OpDescriptor,
    narrow_to_selection: bool,
    advance_rev: bool,
}

impl TypedOp<MockHost> for MidFlightNarrowHostCapsOp {
    type Args = ();
    type Result = ();

    fn descriptor(&self) -> &OpDescriptor {
        &self.desc
    }

    fn resolve(&self, _args: &Self::Args) -> Result<ResolvedRequest, OpError> {
        Ok(ResolvedRequest {
            required_caps: CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap()]),
            target_docs: vec![DocHandle::new(DocId(1), DocRevision(5))],
            target_objects: vec![ObjectHandle::new(DocId(1), 99, DocRevision(5))],
            ..ResolvedRequest::default()
        })
    }

    fn execute(&self, dispatcher: &mut Dispatcher<MockHost>, _inv: &Invocation, _args: Self::Args) -> Result<(), OpError> {
        dispatcher.queue_effect(MockEffect::Ok("narrowed-cap-effect".to_string()));
        if self.advance_rev {
            dispatcher.host_mut().revs.insert(DocId(1), DocRevision(6));
        }
        if self.narrow_to_selection {
            dispatcher.host_mut().host_caps = CapabilitySet::from_iter([Permission::parse("document.edit.selection").unwrap()]);
        }
        Ok(())
    }
}

#[test]
fn pre_commit_rechecks_document_and_object_targets_on_narrowed_host_caps() {
    let scope = CapturedScope {
        doc: Some(DocHandle::new(DocId(1), DocRevision(5))),
        open_docs: BTreeSet::from([DocId(1)]),
        selection: BTreeSet::from([ObjectHandle::new(DocId(1), 10, DocRevision(5))]),
        ..CapturedScope::default()
    };

    // Case 1: Host narrows host_caps from document.edit.current -> document.edit.selection mid-flight.
    // Object 99 is outside selection [10], so pre-commit MUST reject with OutOfScope and roll back.
    let mut host = MockHost::new();
    host.host_caps = CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]);
    host.insert_grant("io.github.ink.grain", &["document.edit.current"], 1, false);
    let mut dispatcher = Dispatcher::new(host);
    let op_narrow = MidFlightNarrowHostCapsOp {
        desc: OpDescriptor::new(
            OpId::new("layer.edit_any").unwrap(),
            "Edit Layer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            OpVersion::new(Version::new(1, 0, 0)),
        )
        .unwrap(),
        narrow_to_selection: true,
        advance_rev: false,
    };
    let inv = plugin_inv("io.github.ink.grain", &["document.edit.current"], 1, scope.clone());
    let err = dispatcher.execute_typed(&inv, &op_narrow, ()).unwrap_err();
    assert_eq!(err, OpError::Denied(DenyReason::OutOfScope));
    assert_eq!(dispatcher.host().commit_txn_calls, 0);
    assert_eq!(dispatcher.host().rollback_txn_calls, 1);
    assert_eq!(dispatcher.host().outbox_effects_run, 0);

    // Case 2: Control — when host_caps stays document.edit.current and the edit advances Doc(1)'s
    // revision from 5 to 6 inside the transaction, pre-commit MUST succeed (no spurious stale check).
    let mut host2 = MockHost::new();
    host2.host_caps = CapabilitySet::from_iter([Permission::parse("document.edit.current").unwrap()]);
    host2.insert_grant("io.github.ink.grain", &["document.edit.current"], 1, false);
    let mut dispatcher2 = Dispatcher::new(host2);
    let op_advance = MidFlightNarrowHostCapsOp { desc: op_narrow.desc.clone(), narrow_to_selection: false, advance_rev: true };
    let ok = dispatcher2.execute_typed(&inv, &op_advance, ()).expect("in-txn revision advance must still commit");
    assert!(ok.committed);
    assert_eq!(dispatcher2.host().commit_txn_calls, 1);
    assert_eq!(dispatcher2.host().outbox_effects_run, 1);
}
