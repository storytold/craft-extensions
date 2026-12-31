//! Call principals and capped, non-escalating origin chains.
//!
//! Invariants:
//! - Every invocation carries a `Principal` and a full-snapshot `OriginChain` capped at [`MAX_ORIGIN_DEPTH`].
//! - Deserializing an `OriginChain` enforces the same depth cap so hostile data cannot construct an over-deep chain.

use crate::error::{DenyReason, OpError};
use crate::grant::{GrantGeneration, InteractionStyle};
use crate::id::{ClientId, ContributionId};
use crate::permission::CapabilitySet;
use craft_ext_core::id::{AppId, ExtensionId};
use craft_ext_core::version::Version;
use serde::{Deserialize, Serialize};
use std::fmt;

/// Maximum depth allowed for chained invocations (`docs/ARCHITECTURE.md` §7).
pub const MAX_ORIGIN_DEPTH: usize = 8;

/// High-level caller surface used for operation exposure checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CallerKind {
    Gui,
    Cli,
    Automation,
    Plugin,
}

/// Full identity snapshot of a plugin principal, including its load-time contract imports and grant generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginPrincipal {
    pub app: AppId,
    pub package: ExtensionId,
    pub release: Version,
    pub contribution: ContributionId,
    pub style: InteractionStyle,
    pub style_imports: CapabilitySet,
    pub grant_generation: GrantGeneration,
}

/// Who initiated or forwarded an operation invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Principal {
    Gui,
    Cli,
    Automation { client: ClientId, management_approved: bool },
    Plugin(Box<PluginPrincipal>),
}

impl Principal {
    pub fn caller_kind(&self) -> CallerKind {
        match self {
            Principal::Gui => CallerKind::Gui,
            Principal::Cli => CallerKind::Cli,
            Principal::Automation { .. } => CallerKind::Automation,
            Principal::Plugin(_) => CallerKind::Plugin,
        }
    }

    pub fn as_plugin(&self) -> Option<&PluginPrincipal> {
        match self {
            Principal::Plugin(plugin) => Some(plugin),
            _ => None,
        }
    }

    /// Formats the undo-step label carrying the caller's origin (`"Halftone · io.github.ink.grain/halftone"`).
    pub fn undo_label(&self, op_display_name: &str) -> String {
        match self {
            Principal::Gui | Principal::Cli => op_display_name.to_string(),
            Principal::Automation { client, .. } => format!("{op_display_name} · {client}"),
            Principal::Plugin(plugin) => format!("{op_display_name} · {}", plugin.contribution),
        }
    }
}

/// Errors when constructing or extending an [`OriginChain`] or creating a replay invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OriginError {
    DepthExceeded { max_depth: usize },
    ReplayNotAllowedForCaller,
}

impl fmt::Display for OriginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OriginError::DepthExceeded { max_depth } => {
                write!(f, "chained actions exceeded the maximum call depth of {max_depth}")
            }
            OriginError::ReplayNotAllowedForCaller => f.write_str("only a direct person in the app or command line may replay a recorded action"),
        }
    }
}

impl std::error::Error for OriginError {}

impl From<OriginError> for OpError {
    fn from(value: OriginError) -> Self {
        match value {
            OriginError::DepthExceeded { max_depth } => OpError::OriginDepthExceeded { max_depth },
            OriginError::ReplayNotAllowedForCaller => OpError::Denied(DenyReason::ProtectedOperation),
        }
    }
}

/// Ordered chain of ancestor [`Principal`] snapshots, strictly bounded by [`MAX_ORIGIN_DEPTH`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct OriginChain(Vec<Principal>);

impl OriginChain {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn from_vec(entries: Vec<Principal>) -> Result<Self, OriginError> {
        if entries.len() > MAX_ORIGIN_DEPTH {
            return Err(OriginError::DepthExceeded { max_depth: MAX_ORIGIN_DEPTH });
        }
        Ok(Self(entries))
    }

    pub fn push(&mut self, principal: Principal) -> Result<(), OriginError> {
        if self.0.len() >= MAX_ORIGIN_DEPTH {
            return Err(OriginError::DepthExceeded { max_depth: MAX_ORIGIN_DEPTH });
        }
        self.0.push(principal);
        Ok(())
    }

    pub fn with_pushed(&self, principal: Principal) -> Result<Self, OriginError> {
        let mut next = self.clone();
        next.push(principal)?;
        Ok(next)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, Principal> {
        self.0.iter()
    }

    pub fn contains_plugin(&self) -> bool {
        self.0.iter().any(|p| matches!(p, Principal::Plugin(_)))
    }
}

impl<'de> Deserialize<'de> for OriginChain {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let entries = Vec::<Principal>::deserialize(d)?;
        OriginChain::from_vec(entries).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::{GrantGeneration, InteractionStyle};
    use crate::id::{ClientId, ContributionId};
    use crate::permission::CapabilitySet;
    use craft_ext_core::id::{AppId, ExtensionId};
    use craft_ext_core::version::Version;

    fn sample_plugin(pkg: &str, contrib: &str) -> Principal {
        Principal::Plugin(Box::new(PluginPrincipal {
            app: AppId::new("filmcraft").unwrap(),
            package: ExtensionId::new(pkg).unwrap(),
            release: Version::new(1, 0, 0),
            contribution: ContributionId::new(&format!("{pkg}/{contrib}")).unwrap(),
            style: InteractionStyle::Session,
            style_imports: CapabilitySet::empty(),
            grant_generation: GrantGeneration(1),
        }))
    }

    #[test]
    fn origin_chain_enforces_max_depth_of_8() {
        let mut chain = OriginChain::empty();
        for _ in 0..MAX_ORIGIN_DEPTH {
            assert!(chain.push(Principal::Gui).is_ok());
        }
        assert_eq!(chain.len(), 8);
        assert_eq!(chain.push(Principal::Gui), Err(OriginError::DepthExceeded { max_depth: MAX_ORIGIN_DEPTH }));

        // Deserialization must also refuse chains longer than MAX_ORIGIN_DEPTH.
        let too_deep_json = serde_json::to_string(&vec![Principal::Gui; 9]).unwrap();
        assert!(serde_json::from_str::<OriginChain>(&too_deep_json).is_err());
    }

    #[test]
    fn principal_caller_kinds_and_undo_labels() {
        assert_eq!(Principal::Gui.caller_kind(), CallerKind::Gui);
        assert_eq!(Principal::Cli.caller_kind(), CallerKind::Cli);
        let auto = Principal::Automation { client: ClientId::new("mcp-client").unwrap(), management_approved: false };
        assert_eq!(auto.caller_kind(), CallerKind::Automation);
        let plugin = sample_plugin("io.github.ink.grain", "halftone");
        assert_eq!(plugin.caller_kind(), CallerKind::Plugin);

        assert_eq!(Principal::Gui.undo_label("Halftone"), "Halftone");
        assert_eq!(Principal::Cli.undo_label("Halftone"), "Halftone");
        assert_eq!(auto.undo_label("Halftone"), "Halftone · mcp-client");
        assert_eq!(plugin.undo_label("Halftone"), "Halftone · io.github.ink.grain/halftone");
    }

    #[test]
    fn messages_are_plain_language() {
        for err in [OriginError::DepthExceeded { max_depth: 8 }, OriginError::ReplayNotAllowedForCaller] {
            let text = err.to_string().to_lowercase();
            for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
                assert!(!text.contains(jargon), "jargon {jargon} in {text}");
            }
        }
    }
}
