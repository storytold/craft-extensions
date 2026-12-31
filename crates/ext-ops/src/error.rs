//! Shared CLI/MCP exit codes, denial reasons, GUI optional-consent requests, and operation errors.
//!
//! Invariants:
//! - Exit codes match `docs/ARCHITECTURE.md` §18 (`0..=5`) identically across CLI, MCP, and attached control channels.
//! - User-facing `Display` strings use plain English with no internal jargon or third-party trademarks.

use crate::handle::StaleDocument;
use crate::id::OpId;
use crate::permission::{CapabilitySet, DangerCombination};
use craft_ext_core::id::{AppId, ExtensionId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

/// Exit codes shared across CLI commands and MCP error responses (`docs/ARCHITECTURE.md` §18).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum ExitCode {
    Done = 0,
    Failed = 1,
    Usage = 2,
    InputRequired = 3,
    NotPermittedOrMissingPlugin = 4,
    Cancelled = 5,
}

impl ExitCode {
    pub fn code(self) -> u8 {
        self as u8
    }
}

/// Structured reason an operation was denied before any side effect occurred.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DenyReason {
    ProtectedOperation,
    ManagementApprovalRequired,
    NotExposedToCaller,
    StyleCannotInvokeOperations,
    GrantRevokedOrStale,
    MissingPermissions { missing: CapabilitySet, fix_command: String },
    OutOfScope,
    ClipboardRequiresUserAction,
    BlockedByPolicy,
}

impl DenyReason {
    /// Formats a deterministic CLI grant command for the missing permissions.
    pub fn format_fix_command(app: &AppId, package: &ExtensionId, missing: &CapabilitySet) -> String {
        let perms: BTreeSet<String> = missing.iter().map(ToString::to_string).collect();
        if perms.is_empty() {
            return format!("{app} plugin permissions {package}");
        }
        let mut out = format!("{app} plugin grant {package}");
        for perm in perms {
            out.push(' ');
            out.push_str(&perm);
        }
        out
    }

    pub fn missing_permissions(app: &AppId, package: &ExtensionId, missing: CapabilitySet) -> Self {
        let fix_command = Self::format_fix_command(app, package, &missing);
        Self::MissingPermissions { missing, fix_command }
    }
}

impl fmt::Display for DenyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DenyReason::ProtectedOperation => f.write_str("this action is protected and plugins cannot run it"),
            DenyReason::ManagementApprovalRequired => {
                f.write_str("this management action needs approval inside the app before an attached client can run it")
            }
            DenyReason::NotExposedToCaller => f.write_str("this action is not available to this caller"),
            DenyReason::StyleCannotInvokeOperations => f.write_str("this kind of plugin cannot run app actions"),
            DenyReason::GrantRevokedOrStale => f.write_str("this plugin's access was revoked or changed; reload or re-enable it"),
            DenyReason::MissingPermissions { fix_command, .. } => {
                write!(f, "this plugin does not have permission for this action; grant it with: {fix_command}")
            }
            DenyReason::OutOfScope => f.write_str("this action targets an item outside the allowed scope"),
            DenyReason::ClipboardRequiresUserAction => f.write_str("clipboard access is only allowed during a direct user action"),
            DenyReason::BlockedByPolicy => f.write_str("this action is blocked by machine policy"),
        }
    }
}

/// Optional-permission prompt request produced solely by the GUI preflight helper, never by `Dispatcher`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRequest {
    pub app: AppId,
    pub package: ExtensionId,
    pub requested: CapabilitySet,
    pub dangers: Vec<DangerCombination>,
}

/// Unified operation failure type mapped directly to [`ExitCode`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpError {
    UnknownOperation(OpId),
    InvalidArguments(String),
    PayloadTooLarge { limit_bytes: usize, actual_bytes: usize },
    PayloadTooDeep { max_depth: usize },
    Unavailable(String),
    InputRequired(Vec<String>),
    Denied(DenyReason),
    PluginMissing { package: ExtensionId, fix_command: String },
    Cancelled,
    TimedOut,
    StaleDocument(StaleDocument),
    TransactionFailed(String),
    OriginDepthExceeded { max_depth: usize },
    ExecutionFailed(String),
}

impl OpError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            OpError::UnknownOperation(_)
            | OpError::InvalidArguments(_)
            | OpError::PayloadTooLarge { .. }
            | OpError::PayloadTooDeep { .. }
            | OpError::Unavailable(_) => ExitCode::Usage,
            OpError::InputRequired(_) => ExitCode::InputRequired,
            OpError::Denied(_) | OpError::PluginMissing { .. } => ExitCode::NotPermittedOrMissingPlugin,
            OpError::Cancelled | OpError::TimedOut => ExitCode::Cancelled,
            OpError::StaleDocument(_) | OpError::TransactionFailed(_) | OpError::OriginDepthExceeded { .. } | OpError::ExecutionFailed(_) => {
                ExitCode::Failed
            }
        }
    }
}

impl From<StaleDocument> for OpError {
    fn from(value: StaleDocument) -> Self {
        Self::StaleDocument(value)
    }
}

impl fmt::Display for OpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpError::UnknownOperation(op) => write!(f, "unknown action '{op}'"),
            OpError::InvalidArguments(msg) => write!(f, "invalid input: {msg}"),
            OpError::PayloadTooLarge { limit_bytes, actual_bytes } => {
                write!(f, "input is too large ({actual_bytes} bytes exceeds the {limit_bytes}-byte limit)")
            }
            OpError::PayloadTooDeep { max_depth } => {
                write!(f, "input is nested too deeply (maximum depth is {max_depth})")
            }
            OpError::Unavailable(reason) => write!(f, "action is currently unavailable: {reason}"),
            OpError::InputRequired(fields) => {
                write!(f, "more input is needed before this action can run: {}", fields.join(", "))
            }
            OpError::Denied(reason) => write!(f, "{reason}"),
            OpError::PluginMissing { package, fix_command } => {
                write!(f, "required plugin '{package}' is not installed; install it with: {fix_command}")
            }
            OpError::Cancelled => f.write_str("the action was cancelled"),
            OpError::TimedOut => f.write_str("the action took too long and was stopped"),
            OpError::StaleDocument(stale) => write!(f, "{stale}"),
            OpError::TransactionFailed(reason) => write!(f, "the change could not be completed and was rolled back: {reason}"),
            OpError::OriginDepthExceeded { max_depth } => {
                write!(f, "chained actions exceeded the maximum call depth of {max_depth}")
            }
            OpError::ExecutionFailed(reason) => write!(f, "the action failed: {reason}"),
        }
    }
}

impl std::error::Error for OpError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::{DocId, DocRevision, StaleDocument};
    use crate::id::OpId;
    use crate::permission::{CapabilitySet, DangerCombination, Domain, Permission};
    use craft_ext_core::id::{AppId, ExtensionId};

    #[test]
    fn exit_codes_match_architecture_section_18() {
        assert_eq!(ExitCode::Done.code(), 0);
        assert_eq!(ExitCode::Failed.code(), 1);
        assert_eq!(ExitCode::Usage.code(), 2);
        assert_eq!(ExitCode::InputRequired.code(), 3);
        assert_eq!(ExitCode::NotPermittedOrMissingPlugin.code(), 4);
        assert_eq!(ExitCode::Cancelled.code(), 5);

        let op = OpId::new("layer.transform").unwrap();
        let pkg = ExtensionId::new("io.github.ink.grain").unwrap();
        let stale = StaleDocument { doc: DocId(1), expected: DocRevision(2), current: DocRevision(3) };

        let cases = [
            (OpError::UnknownOperation(op), ExitCode::Usage),
            (OpError::InvalidArguments("bad parameter".to_string()), ExitCode::Usage),
            (OpError::PayloadTooLarge { limit_bytes: 1024, actual_bytes: 2048 }, ExitCode::Usage),
            (OpError::PayloadTooDeep { max_depth: 32 }, ExitCode::Usage),
            (OpError::Unavailable("no layer selected".to_string()), ExitCode::Usage),
            (OpError::InputRequired(vec!["radius".to_string()]), ExitCode::InputRequired),
            (OpError::Denied(DenyReason::ProtectedOperation), ExitCode::NotPermittedOrMissingPlugin),
            (
                OpError::PluginMissing { package: pkg, fix_command: "filmcraft plugin install io.github.ink.grain".to_string() },
                ExitCode::NotPermittedOrMissingPlugin,
            ),
            (OpError::Cancelled, ExitCode::Cancelled),
            (OpError::TimedOut, ExitCode::Cancelled),
            (OpError::from(stale), ExitCode::Failed),
            (OpError::TransactionFailed("rolled back".to_string()), ExitCode::Failed),
            (OpError::OriginDepthExceeded { max_depth: 8 }, ExitCode::Failed),
            (OpError::ExecutionFailed("internal error".to_string()), ExitCode::Failed),
        ];

        for (err, expected) in cases {
            assert_eq!(err.exit_code(), expected, "wrong exit code for {err:?}");
        }
    }

    #[test]
    fn missing_permissions_generates_deterministic_fix_command() {
        let app = AppId::new("filmcraft").unwrap();
        let pkg = ExtensionId::new("io.github.ink.grain").unwrap();
        let missing = CapabilitySet::from_iter([
            Permission::parse("network.connect:api.example.com").unwrap(),
            Permission::parse("document.read.selection").unwrap(),
        ]);
        let cmd = DenyReason::format_fix_command(&app, &pkg, &missing);
        assert_eq!(cmd, "filmcraft plugin grant io.github.ink.grain document.read.selection network.connect:api.example.com");

        let reason = DenyReason::missing_permissions(&app, &pkg, missing.clone());
        assert_eq!(reason, DenyReason::MissingPermissions { missing, fix_command: cmd });
    }

    #[test]
    fn error_display_messages_are_plain_english() {
        let app = AppId::new("filmcraft").unwrap();
        let pkg = ExtensionId::new("io.github.ink.grain").unwrap();
        let op = OpId::new("layer.transform").unwrap();
        let missing = CapabilitySet::from_iter([Permission::parse("document.read.selection").unwrap()]);

        let reasons = [
            DenyReason::ProtectedOperation,
            DenyReason::ManagementApprovalRequired,
            DenyReason::NotExposedToCaller,
            DenyReason::StyleCannotInvokeOperations,
            DenyReason::GrantRevokedOrStale,
            DenyReason::missing_permissions(&app, &pkg, missing.clone()),
            DenyReason::OutOfScope,
            DenyReason::ClipboardRequiresUserAction,
            DenyReason::BlockedByPolicy,
        ];

        let mut messages: Vec<String> = reasons.iter().map(ToString::to_string).collect();
        for reason in reasons {
            messages.push(OpError::Denied(reason).to_string());
        }
        messages.extend([
            OpError::UnknownOperation(op).to_string(),
            OpError::InvalidArguments("bad input".to_string()).to_string(),
            OpError::PayloadTooLarge { limit_bytes: 1024, actual_bytes: 2048 }.to_string(),
            OpError::PayloadTooDeep { max_depth: 32 }.to_string(),
            OpError::Unavailable("nothing selected".to_string()).to_string(),
            OpError::InputRequired(vec!["radius".to_string(), "angle".to_string()]).to_string(),
            OpError::PluginMissing { package: pkg.clone(), fix_command: "filmcraft plugin install io.github.ink.grain".to_string() }.to_string(),
            OpError::Cancelled.to_string(),
            OpError::TimedOut.to_string(),
            OpError::StaleDocument(StaleDocument { doc: DocId(1), expected: DocRevision(1), current: DocRevision(2) }).to_string(),
            OpError::TransactionFailed("could not commit".to_string()).to_string(),
            OpError::OriginDepthExceeded { max_depth: 8 }.to_string(),
            OpError::ExecutionFailed("something went wrong".to_string()).to_string(),
        ]);

        let consent = ConsentRequest {
            app,
            package: pkg,
            requested: missing,
            dangers: vec![DangerCombination::DocumentReadAndNetwork { domains: vec![Domain::new("api.example.com").unwrap()] }],
        };
        assert_eq!(consent.dangers.len(), 1);

        for msg in messages {
            let lower = msg.to_lowercase();
            for forbidden in ["namespace", "tier", "feature", "struct", "enum", "panic", "photoshop", "adobe", "premiere"] {
                assert!(!lower.contains(forbidden), "forbidden word {forbidden:?} in {msg:?}");
            }
        }
    }
}
