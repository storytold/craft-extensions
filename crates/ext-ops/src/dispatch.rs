//! Dual-entry transactional outbox dispatcher (`docs/ARCHITECTURE.md` §7).
//!
//! Invariants:
//! - There is NO caller-less `execute(op, args)` signature; every entry point requires an [`Invocation`].
//! - Check ordering is strictly oracle-free:
//!   `Step 0 (Cancel/Deadline/Depth/Lookup) -> Step 1 (Exposure) -> Step 1.5 (Payload Guard + Pure Resolve)
//!   -> Step 2 (Authorization by ID) -> Step 2.5 (DocRevision) -> Step 3 (Availability UI hint)`.
//! - Any error inside a nested call poisons the active outer transaction so even swallowed errors
//!   force a full rollback and drop all queued Outbox effects, jobs, and post-commit events.
//! - Pre-commit re-verification catches mid-flight cancellation, timeout, policy change, or grant
//!   revocation/generation bump before `commit_transaction` runs.
//! - On commit, post-commit events are dispatched FIRST, followed by fail-fast Outbox flushing whose
//!   partial-failure details are returned in [`EffectReport`] with `committed: true`.

use crate::auth::{ResolvedRequest, authorize_resolved, check_document_targets_parts, check_exposure, check_file_targets_slice};
use crate::descriptor::{DescriptorError, OpDescriptor, OpKind};
use crate::error::{DenyReason, OpError};
use crate::grant::{GrantLookup, InteractionStyle, compute_effective_authority, effective_missing_required};
use crate::handle::{DocHandle, DocId, DocRevision, FileTarget, ObjectHandle};
use crate::id::OpId;
use crate::invocation::{Invocation, TxnId, validate_control_json};
use crate::job::{JobId, JobRecord};
use crate::permission::{CapabilitySet, FileAccess, MachinePolicy};
use crate::principal::{MAX_ORIGIN_DEPTH, Principal};
use std::collections::BTreeMap;
use std::sync::Arc;

/// An external side effect or asynchronous job deferred until top-level transaction commit.
#[derive(Clone, Debug, PartialEq)]
pub enum OutboxItem<E> {
    Effect(E),
    Job(Box<JobRecord>),
}

/// Outcome of flushing one [`OutboxItem`] after commit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EffectOutcome {
    EffectSucceeded(String),
    JobEnqueued(JobId),
    Failed(OpError),
}

/// Report of post-commit Outbox execution.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EffectReport {
    pub committed: bool,
    pub outcomes: Vec<EffectOutcome>,
    pub halted_error: Option<OpError>,
}

/// Result returned by [`Dispatcher::execute_typed`] and [`Dispatcher::execute_json`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome<T> {
    pub value: T,
    pub committed: bool,
    pub queued: bool,
    pub effects: EffectReport,
}

/// Result returned by [`Dispatcher::execute_batch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchOutcome {
    pub step_results: Vec<serde_json::Value>,
    pub committed: bool,
    pub effects: EffectReport,
}

/// Host adapter boundary implemented by each Craft application (or an in-memory mock in tests).
pub trait DispatchHost {
    type Effect;
    type Event;

    fn now_ms(&self) -> u64;
    fn is_cancelled(&self, inv: &Invocation) -> bool;
    fn grants(&self) -> &dyn GrantLookup;
    fn host_capabilities(&self) -> &CapabilitySet;
    fn machine_policy(&self) -> &MachinePolicy;
    fn current_revision(&self, doc: DocId) -> Option<DocRevision>;
    fn begin_transaction(&mut self, label: &str, origin: &Principal) -> Result<TxnId, OpError>;
    fn commit_transaction(&mut self, txn: TxnId) -> Result<(), OpError>;
    fn rollback_transaction(&mut self, txn: TxnId);
    fn run_effect(&mut self, effect: Self::Effect) -> Result<String, OpError>;
    fn enqueue_job(&mut self, job: JobRecord) -> Result<JobId, OpError>;
    fn emit_post_commit_event(&mut self, event: Self::Event);
}

/// Zero-JSON typed operation interface for the GUI hot path.
pub trait TypedOp<H: DispatchHost> {
    type Args;
    type Result;

    fn descriptor(&self) -> &OpDescriptor;
    fn resolve(&self, args: &Self::Args) -> Result<ResolvedRequest, OpError>;
    fn check_availability(&self, _resolved: &ResolvedRequest) -> Result<(), OpError> {
        Ok(())
    }
    fn execute(&self, dispatcher: &mut Dispatcher<H>, inv: &Invocation, args: Self::Args) -> Result<Self::Result, OpError>;
}

/// Control-plane JSON operation interface for CLI, MCP, automation, and plugins.
pub trait JsonOpHandler<H: DispatchHost> {
    fn descriptor(&self) -> &OpDescriptor;
    fn resolve_json(&self, raw_args: &[u8]) -> Result<(serde_json::Value, ResolvedRequest), OpError>;
    fn check_availability(&self, _resolved: &ResolvedRequest) -> Result<(), OpError> {
        Ok(())
    }
    fn execute_json(&self, dispatcher: &mut Dispatcher<H>, inv: &Invocation, parsed: serde_json::Value) -> Result<serde_json::Value, OpError>;
}

type JsonPreflight<H> = (Arc<dyn JsonOpHandler<H>>, serde_json::Value, ResolvedRequest);

#[derive(Clone)]
struct PreCommitCheck {
    invocation: Invocation,
    op_id: OpId,
    required_caps: CapabilitySet,
    target_docs: Vec<DocHandle>,
    target_objects: Vec<ObjectHandle>,
    target_files: Vec<(FileAccess, FileTarget)>,
}

struct ActiveTxn<E, Ev> {
    id: TxnId,
    poisoned: bool,
    poison_reason: Option<OpError>,
    outbox: Vec<OutboxItem<E>>,
    events: Vec<Ev>,
    commit_checks: Vec<PreCommitCheck>,
}

/// Unified operation dispatcher enforcing exposure, authorization, revision freshness,
/// availability ordering, transaction poisoning, and transactional Outbox delivery.
pub struct Dispatcher<H: DispatchHost> {
    host: H,
    json_handlers: BTreeMap<OpId, Arc<dyn JsonOpHandler<H>>>,
    active_txn: Option<ActiveTxn<H::Effect, H::Event>>,
    batch_depth: usize,
    batch_poisoned: Option<OpError>,
    batch_standalone_checks: Vec<PreCommitCheck>,
    standalone_outbox: Vec<OutboxItem<H::Effect>>,
    standalone_events: Vec<H::Event>,
}

impl<H: DispatchHost> Dispatcher<H> {
    pub fn new(host: H) -> Self {
        Self {
            host,
            json_handlers: BTreeMap::new(),
            active_txn: None,
            batch_depth: 0,
            batch_poisoned: None,
            batch_standalone_checks: Vec::new(),
            standalone_outbox: Vec::new(),
            standalone_events: Vec::new(),
        }
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    pub fn register_json(&mut self, handler: Arc<dyn JsonOpHandler<H>>) -> Result<(), DescriptorError> {
        let id = handler.descriptor().id().clone();
        if self.json_handlers.contains_key(&id) {
            return Err(DescriptorError::DuplicateOpId(id));
        }
        self.json_handlers.insert(id, handler);
        Ok(())
    }

    /// Queues an external side effect in the active transaction's Outbox (or current call's
    /// post-success buffer when no transaction is active).
    pub fn queue_effect(&mut self, effect: H::Effect) {
        if let Some(txn) = self.active_txn.as_mut() {
            txn.outbox.push(OutboxItem::Effect(effect));
        } else {
            self.standalone_outbox.push(OutboxItem::Effect(effect));
        }
    }

    /// Queues an asynchronous job in the active transaction's Outbox (or current call's
    /// post-success buffer when no transaction is active).
    pub fn queue_job(&mut self, job: JobRecord) {
        if let Some(txn) = self.active_txn.as_mut() {
            txn.outbox.push(OutboxItem::Job(Box::new(job)));
        } else {
            self.standalone_outbox.push(OutboxItem::Job(Box::new(job)));
        }
    }

    /// Buffers a post-commit event so observers only see committed state.
    pub fn emit_event(&mut self, event: H::Event) {
        if let Some(txn) = self.active_txn.as_mut() {
            txn.events.push(event);
        } else {
            self.standalone_events.push(event);
        }
    }

    /// GUI zero-JSON hot path executing a strongly typed operation through the full check pipeline.
    pub fn execute_typed<O: TypedOp<H>>(&mut self, inv: &Invocation, op: &O, args: O::Args) -> Result<Outcome<O::Result>, OpError> {
        let desc = op.descriptor();
        let pre_res = self.run_preflight_typed(inv, desc, op, &args);
        let resolved = match pre_res {
            Ok(resolved) => resolved,
            Err(err) => {
                self.poison_if_in_txn(&err);
                return Err(err);
            }
        };

        let check = Self::capture_pre_commit_check(inv, desc.id(), &resolved);
        let deferred_to_batch = self.batch_depth > 0;
        let opened_here = self.ensure_txn_if_needed(inv, desc.display_name(), desc.kind() == OpKind::Edit, check.clone())?;
        let exec_inv = self.invocation_with_active_txn(inv);
        let was_in_txn = self.active_txn.is_some();

        let standalone_outbox_mark = self.standalone_outbox.len();
        let standalone_events_mark = self.standalone_events.len();

        let exec_res = op.execute(self, &exec_inv, args);
        match exec_res {
            Ok(value) => {
                if opened_here && !deferred_to_batch {
                    let effects = self.commit_top_level_txn(inv)?;
                    Ok(Outcome { value, committed: true, queued: false, effects })
                } else if was_in_txn {
                    let queued = matches!(desc.kind(), OpKind::Effect | OpKind::Job);
                    Ok(Outcome { value, committed: false, queued, effects: EffectReport::default() })
                } else if deferred_to_batch {
                    self.batch_standalone_checks.push(check);
                    let queued = matches!(desc.kind(), OpKind::Effect | OpKind::Job);
                    Ok(Outcome { value, committed: false, queued, effects: EffectReport::default() })
                } else {
                    let effects = self.flush_standalone(inv, &check, standalone_outbox_mark, standalone_events_mark)?;
                    Ok(Outcome { value, committed: false, queued: false, effects })
                }
            }
            Err(err) => {
                self.standalone_outbox.truncate(standalone_outbox_mark);
                self.standalone_events.truncate(standalone_events_mark);
                if opened_here && !deferred_to_batch {
                    self.rollback_top_level_txn();
                } else {
                    self.poison_if_in_txn(&err);
                }
                Err(err)
            }
        }
    }

    /// Control-plane JSON entry point (CLI, MCP, automation, plugins).
    pub fn execute_json(&mut self, inv: &Invocation, op_id: &OpId, raw_args: &[u8]) -> Result<Outcome<serde_json::Value>, OpError> {
        self.execute_json_inner(inv, op_id, raw_args, self.batch_depth > 0)
    }

    /// Executes a sequence of control-plane operations under one [`Invocation`] and one shared
    /// transaction, authorizing every step individually and rolling back completely on any failure.
    pub fn execute_batch(&mut self, inv: &Invocation, steps: &[(&OpId, &[u8])]) -> Result<BatchOutcome, OpError> {
        if let Err(err) = self.check_step0(inv) {
            self.poison_if_in_txn(&err);
            return Err(err);
        }

        let owns_batch_txn = self.active_txn.is_none() && self.batch_depth == 0;
        let batch_outbox_mark = self.standalone_outbox.len();
        let batch_events_mark = self.standalone_events.len();
        let batch_checks_mark = self.batch_standalone_checks.len();

        self.batch_depth += 1;
        let mut results = Vec::with_capacity(steps.len());
        let mut step_err: Option<OpError> = None;

        for &(op_id, raw_args) in steps {
            if let Some(poison_err) = self.batch_poison_error() {
                step_err = Some(poison_err);
                break;
            }
            match self.execute_json_inner(inv, op_id, raw_args, true) {
                Ok(outcome) => results.push(outcome.value),
                Err(err) => {
                    step_err = Some(err);
                    break;
                }
            }
        }
        if step_err.is_none()
            && let Some(poison_err) = self.batch_poison_error()
        {
            step_err = Some(poison_err);
        }
        self.batch_depth -= 1;

        if let Some(err) = step_err {
            self.standalone_outbox.truncate(batch_outbox_mark);
            self.standalone_events.truncate(batch_events_mark);
            self.batch_standalone_checks.truncate(batch_checks_mark);
            if owns_batch_txn {
                self.batch_poisoned = None;
                self.rollback_top_level_txn();
            } else {
                self.poison_if_in_txn(&err);
            }
            return Err(err);
        }

        if owns_batch_txn {
            self.batch_poisoned = None;
            let buffered_outbox: Vec<OutboxItem<H::Effect>> = self.standalone_outbox.drain(batch_outbox_mark..).collect();
            let buffered_events: Vec<H::Event> = self.standalone_events.drain(batch_events_mark..).collect();
            let buffered_checks: Vec<PreCommitCheck> = self.batch_standalone_checks.drain(batch_checks_mark..).collect();

            if let Some(txn) = self.active_txn.as_mut() {
                if !buffered_outbox.is_empty() {
                    let mut combined = buffered_outbox;
                    combined.append(&mut txn.outbox);
                    txn.outbox = combined;
                }
                if !buffered_events.is_empty() {
                    let mut combined = buffered_events;
                    combined.append(&mut txn.events);
                    txn.events = combined;
                }
                txn.commit_checks.extend(buffered_checks);
                let effects = self.commit_top_level_txn(inv)?;
                Ok(BatchOutcome { step_results: results, committed: true, effects })
            } else if buffered_outbox.is_empty() && buffered_events.is_empty() {
                Ok(BatchOutcome { step_results: results, committed: false, effects: EffectReport::default() })
            } else {
                self.check_step0(inv)?;
                for check in &buffered_checks {
                    self.verify_pre_commit_check(check)?;
                }
                for event in buffered_events {
                    self.host.emit_post_commit_event(event);
                }
                let effects = self.flush_outbox_fail_fast(buffered_outbox, false);
                Ok(BatchOutcome { step_results: results, committed: false, effects })
            }
        } else {
            Ok(BatchOutcome { step_results: results, committed: false, effects: EffectReport::default() })
        }
    }

    fn execute_json_inner(
        &mut self,
        inv: &Invocation,
        op_id: &OpId,
        raw_args: &[u8],
        defer_txn_to_batch: bool,
    ) -> Result<Outcome<serde_json::Value>, OpError> {
        let pre_res = self.run_preflight_json(inv, op_id, raw_args);
        let (handler, parsed, resolved) = match pre_res {
            Ok(triple) => triple,
            Err(err) => {
                self.poison_if_in_txn(&err);
                return Err(err);
            }
        };

        let desc = handler.descriptor();
        let check = Self::capture_pre_commit_check(inv, desc.id(), &resolved);
        let need_txn = desc.kind() == OpKind::Edit || (defer_txn_to_batch && matches!(desc.kind(), OpKind::Effect | OpKind::Job));
        let label = if defer_txn_to_batch { "Batch" } else { desc.display_name() };
        let opened_here = self.ensure_txn_if_needed(inv, label, need_txn, check.clone())?;
        let exec_inv = self.invocation_with_active_txn(inv);
        let was_in_txn = self.active_txn.is_some();

        let standalone_outbox_mark = self.standalone_outbox.len();
        let standalone_events_mark = self.standalone_events.len();

        match handler.execute_json(self, &exec_inv, parsed) {
            Ok(value) => {
                if opened_here && !defer_txn_to_batch {
                    let effects = self.commit_top_level_txn(inv)?;
                    Ok(Outcome { value, committed: true, queued: false, effects })
                } else if was_in_txn {
                    let queued = matches!(desc.kind(), OpKind::Effect | OpKind::Job);
                    Ok(Outcome { value, committed: false, queued, effects: EffectReport::default() })
                } else if defer_txn_to_batch {
                    self.batch_standalone_checks.push(check);
                    let queued = matches!(desc.kind(), OpKind::Effect | OpKind::Job);
                    Ok(Outcome { value, committed: false, queued, effects: EffectReport::default() })
                } else {
                    let effects = self.flush_standalone(inv, &check, standalone_outbox_mark, standalone_events_mark)?;
                    Ok(Outcome { value, committed: false, queued: false, effects })
                }
            }
            Err(err) => {
                self.standalone_outbox.truncate(standalone_outbox_mark);
                self.standalone_events.truncate(standalone_events_mark);
                if opened_here && !defer_txn_to_batch {
                    self.rollback_top_level_txn();
                } else {
                    self.poison_if_in_txn(&err);
                }
                Err(err)
            }
        }
    }

    fn check_step0(&self, inv: &Invocation) -> Result<(), OpError> {
        if self.host.is_cancelled(inv) {
            return Err(OpError::Cancelled);
        }
        if let Some(deadline) = inv.deadline_ms()
            && self.host.now_ms() > deadline
        {
            return Err(OpError::TimedOut);
        }
        if inv.origin().len() > MAX_ORIGIN_DEPTH {
            return Err(OpError::OriginDepthExceeded { max_depth: MAX_ORIGIN_DEPTH });
        }
        Ok(())
    }

    fn verify_revisions(&self, resolved: &ResolvedRequest) -> Result<(), OpError> {
        for doc in &resolved.target_docs {
            let Some(current) = self.host.current_revision(doc.id) else {
                return Err(OpError::ExecutionFailed("target document is not open".to_string()));
            };
            doc.check_current(current)?;
        }
        for obj in &resolved.target_objects {
            let Some(current) = self.host.current_revision(obj.doc) else {
                return Err(OpError::ExecutionFailed("target document is not open".to_string()));
            };
            obj.check_current(current)?;
        }
        Ok(())
    }

    fn run_preflight_typed<O: TypedOp<H>>(&self, inv: &Invocation, desc: &OpDescriptor, op: &O, args: &O::Args) -> Result<ResolvedRequest, OpError> {
        // Step 0: Cancel / deadline / origin depth
        self.check_step0(inv)?;
        // Step 1: Exposure (before argument resolution)
        check_exposure(inv, desc)?;
        // Step 1.5: Pure syntactic resolution (zero JSON allocation)
        let resolved = op.resolve(args)?;
        // Step 2: Authorization by ID (before revision & availability)
        authorize_resolved(inv, desc, &resolved, self.host.grants(), self.host.host_capabilities(), self.host.machine_policy())?;
        // Step 2.5: Document revision freshness
        self.verify_revisions(&resolved)?;
        // Step 3: Availability (UI hint only)
        op.check_availability(&resolved)?;
        Ok(resolved)
    }

    fn run_preflight_json(&self, inv: &Invocation, op_id: &OpId, raw_args: &[u8]) -> Result<JsonPreflight<H>, OpError> {
        // Step 0: Cancel / deadline / origin depth / lookup
        self.check_step0(inv)?;
        let handler = self.json_handlers.get(op_id).cloned().ok_or_else(|| OpError::UnknownOperation(op_id.clone()))?;
        let desc = handler.descriptor();
        // Step 1: Exposure BEFORE touching raw_args (prevents parse oracles!)
        check_exposure(inv, desc)?;
        // Step 1.5: Payload size & nesting depth guard, then strict parse & pure resolve
        validate_control_json(raw_args)?;
        let (parsed, resolved) = handler.resolve_json(raw_args)?;
        // Step 2: Authorization by ID (before revision & availability)
        authorize_resolved(inv, desc, &resolved, self.host.grants(), self.host.host_capabilities(), self.host.machine_policy())?;
        // Step 2.5: Document revision freshness
        self.verify_revisions(&resolved)?;
        // Step 3: Availability (UI hint only)
        handler.check_availability(&resolved)?;
        Ok((handler, parsed, resolved))
    }

    fn capture_pre_commit_check(inv: &Invocation, op_id: &OpId, resolved: &ResolvedRequest) -> PreCommitCheck {
        PreCommitCheck {
            invocation: inv.clone(),
            op_id: op_id.clone(),
            required_caps: resolved.required_caps.clone(),
            target_docs: resolved.target_docs.clone(),
            target_objects: resolved.target_objects.clone(),
            target_files: resolved.target_files.clone(),
        }
    }

    fn verify_pre_commit_check(&self, check: &PreCommitCheck) -> Result<(), OpError> {
        if self.host.is_cancelled(&check.invocation) {
            return Err(OpError::Cancelled);
        }
        if let Some(deadline) = check.invocation.deadline_ms()
            && self.host.now_ms() > deadline
        {
            return Err(OpError::TimedOut);
        }
        let policy = self.host.machine_policy();
        if policy.denied_ops.contains(&check.op_id) {
            return Err(OpError::Denied(DenyReason::BlockedByPolicy));
        }
        let plugins = check.invocation.active_plugin_principals();
        if plugins.is_empty() {
            return Ok(());
        }
        let scope = check.invocation.scope();
        let scope_caps = scope.project_capabilities();
        let host_caps = self.host.host_capabilities();
        let grants = self.host.grants();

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
            if !check.required_caps.apply_machine_policy(policy).satisfies(&check.required_caps) {
                return Err(OpError::Denied(DenyReason::BlockedByPolicy));
            }
            let effective = compute_effective_authority(plugin.style, &plugin.style_imports, &grant, host_caps, &scope_caps, policy);
            let missing = effective_missing_required(plugin.style, &grant, &effective, &check.required_caps, policy);
            if !missing.is_empty() {
                return Err(OpError::Denied(DenyReason::missing_permissions(&plugin.app, &plugin.package, missing)));
            }
            check_file_targets_slice(scope, &check.target_files, &effective, policy)?;
            check_document_targets_parts(scope, &check.required_caps, &check.target_docs, &check.target_objects, &effective)?;
        }
        Ok(())
    }

    fn ensure_txn_if_needed(&mut self, inv: &Invocation, display_name: &str, need_txn: bool, check: PreCommitCheck) -> Result<bool, OpError> {
        if let Some(txn) = self.active_txn.as_mut() {
            txn.commit_checks.push(check);
            return Ok(false);
        }
        if !need_txn {
            return Ok(false);
        }
        let label = inv.undo_label(display_name);
        let txn_id = match self.host.begin_transaction(&label, inv.principal()) {
            Ok(id) => id,
            Err(err) => {
                self.poison_if_in_txn(&err);
                return Err(err);
            }
        };
        self.active_txn =
            Some(ActiveTxn { id: txn_id, poisoned: false, poison_reason: None, outbox: Vec::new(), events: Vec::new(), commit_checks: vec![check] });
        Ok(true)
    }

    fn invocation_with_active_txn(&self, inv: &Invocation) -> Invocation {
        match self.active_txn.as_ref() {
            Some(txn) => inv.clone().with_transaction(txn.id),
            None => inv.clone(),
        }
    }

    fn batch_poison_error(&self) -> Option<OpError> {
        if let Some(txn) = self.active_txn.as_ref()
            && txn.poisoned
        {
            let detail = txn.poison_reason.as_ref().map_or_else(|| "a nested action failed".to_string(), ToString::to_string);
            return Some(OpError::TransactionFailed(detail));
        }
        if let Some(ref err) = self.batch_poisoned {
            return Some(OpError::TransactionFailed(err.to_string()));
        }
        None
    }

    fn poison_if_in_txn(&mut self, err: &OpError) {
        if let Some(txn) = self.active_txn.as_mut() {
            txn.poisoned = true;
            if txn.poison_reason.is_none() {
                txn.poison_reason = Some(err.clone());
            }
        }
        if self.batch_depth > 0 && self.batch_poisoned.is_none() {
            self.batch_poisoned = Some(err.clone());
        }
    }

    fn rollback_top_level_txn(&mut self) {
        if let Some(txn) = self.active_txn.take() {
            self.host.rollback_transaction(txn.id);
            // txn.outbox and txn.events are dropped without executing.
        }
        if self.batch_depth == 0 {
            self.batch_poisoned = None;
        }
    }

    fn commit_top_level_txn(&mut self, inv: &Invocation) -> Result<EffectReport, OpError> {
        let Some(txn) = self.active_txn.take() else {
            return Ok(EffectReport::default());
        };
        if self.batch_depth == 0 {
            self.batch_poisoned = None;
        }

        if txn.poisoned {
            self.host.rollback_transaction(txn.id);
            let detail = txn.poison_reason.map_or_else(|| "a nested action failed".to_string(), |err| err.to_string());
            return Err(OpError::TransactionFailed(detail));
        }

        if let Err(err) = self.check_step0(inv) {
            self.host.rollback_transaction(txn.id);
            return Err(err);
        }

        for check in &txn.commit_checks {
            if let Err(err) = self.verify_pre_commit_check(check) {
                self.host.rollback_transaction(txn.id);
                return Err(err);
            }
        }

        self.host.commit_transaction(txn.id)?;

        // Emit all post-commit events FIRST so observers match committed document state even if an
        // external Outbox effect fails.
        for event in txn.events {
            self.host.emit_post_commit_event(event);
        }

        Ok(self.flush_outbox_fail_fast(txn.outbox, true))
    }

    fn flush_standalone(
        &mut self,
        inv: &Invocation,
        check: &PreCommitCheck,
        outbox_mark: usize,
        events_mark: usize,
    ) -> Result<EffectReport, OpError> {
        let outbox: Vec<OutboxItem<H::Effect>> = self.standalone_outbox.drain(outbox_mark..).collect();
        let events: Vec<H::Event> = self.standalone_events.drain(events_mark..).collect();

        if outbox.is_empty() && events.is_empty() {
            return Ok(EffectReport::default());
        }

        self.check_step0(inv)?;
        self.verify_pre_commit_check(check)?;

        for event in events {
            self.host.emit_post_commit_event(event);
        }
        Ok(self.flush_outbox_fail_fast(outbox, false))
    }

    fn flush_outbox_fail_fast(&mut self, items: Vec<OutboxItem<H::Effect>>, committed: bool) -> EffectReport {
        let mut report = EffectReport { committed, outcomes: Vec::new(), halted_error: None };
        for item in items {
            match item {
                OutboxItem::Effect(effect) => match self.host.run_effect(effect) {
                    Ok(summary) => report.outcomes.push(EffectOutcome::EffectSucceeded(summary)),
                    Err(err) => {
                        report.outcomes.push(EffectOutcome::Failed(err.clone()));
                        report.halted_error = Some(err);
                        break;
                    }
                },
                OutboxItem::Job(job) => match self.host.enqueue_job(*job) {
                    Ok(job_id) => report.outcomes.push(EffectOutcome::JobEnqueued(job_id)),
                    Err(err) => {
                        report.outcomes.push(EffectOutcome::Failed(err.clone()));
                        report.halted_error = Some(err);
                        break;
                    }
                },
            }
        }
        report
    }
}
