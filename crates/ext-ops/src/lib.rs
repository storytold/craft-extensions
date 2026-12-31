//! Operations kit for Craft applications: canonical permissions, generation-checked grants,
//! non-escalating principals, oracle-free authorization, revision-carrying handles, multi-doc
//! jobs, and transactional outbox dispatch.
//!
//! Pure data and policy logic: no file system, no network, no system clock, no threads.
//! Compiles cleanly for `wasm32-unknown-unknown`.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

pub mod auth;
pub mod descriptor;
pub mod dispatch;
pub mod error;
pub mod grant;
pub mod handle;
pub mod id;
pub mod invocation;
pub mod job;
pub mod permission;
pub mod principal;

pub use auth::{AuthDecision, ResolvedRequest, authorize, authorize_resolved, check_exposure};
pub use descriptor::{
    DescriptorError, Exposure, Interaction, Marking, OpDescriptor, OpKind, OpVersion, OperationRegistry, validate_registry_classification,
};
pub use dispatch::{BatchOutcome, DispatchHost, Dispatcher, EffectOutcome, EffectReport, JsonOpHandler, OutboxItem, Outcome, TypedOp};
pub use error::{ConsentRequest, DenyReason, ExitCode, OpError};
pub use grant::{
    ConsentCheck, GrantGeneration, GrantLookup, GrantRecord, InteractionStyle, SourceBinding, SourceBindingError, check_optional_consent,
    compute_effective_authority, effective_missing_required, effective_satisfies_required,
};
pub use handle::{ArtifactRole, DocHandle, DocId, DocRevision, FileTarget, FileToken, HandleError, ObjectHandle, StaleDocument};
pub use id::{AppScopeName, ClientId, ContributionId, ContributionName, OpId, OpsIdError};
pub use invocation::{
    CapturedScope, ControlPayloadLimits, Invocation, MAX_CONTROL_JSON_BYTES, MAX_CONTROL_JSON_DEPTH, TxnId, validate_control_json,
    validate_control_json_with_limits,
};
pub use job::{JobId, JobOutput, JobProgress, JobRecord, JobState};
pub use permission::{
    CapabilitySet, ClipboardAccess, DangerCombination, DocumentAccess, DocumentScope, Domain, FileAccess, FileScope, MachinePolicy, Permission,
    PermissionError,
};
pub use principal::{CallerKind, MAX_ORIGIN_DEPTH, OriginChain, OriginError, PluginPrincipal, Principal};
