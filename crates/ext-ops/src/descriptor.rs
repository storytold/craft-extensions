//! Operation descriptors, classification markings, exposure rules, and registry validation.
//!
//! Invariants:
//! - Any operation marked `Management`, `Core`, or `Internal` can NEVER have `exposure.plugin == true`;
//!   both [`OpDescriptor::new`] and `Deserialize` enforce this structurally.
//! - Default exposure (`docs/ARCHITECTURE.md` §7): an operation exposed to CLI or automation is exposed
//!   to plugins unless it is `Management`, `Core`, or `Internal`.

use crate::id::OpId;
use crate::principal::CallerKind;
use craft_ext_core::text::{Lines, validate_text};
use craft_ext_core::version::Version;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const MAX_DISPLAY_NAME_CHARS: usize = 128;

/// Execution shape of an operation (`docs/ARCHITECTURE.md` §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum OpKind {
    Query,
    Edit,
    Job,
    Effect,
}

/// Security classification marking of an operation (`docs/ARCHITECTURE.md` §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Marking {
    Normal,
    Management,
    Core,
    Internal,
}

/// Interactive input requirement of an operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Interaction {
    None,
    Optional,
    Required,
}

/// Which caller surfaces an operation is exposed to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Exposure {
    pub gui: bool,
    pub cli: bool,
    pub automation: bool,
    pub plugin: bool,
}

impl Exposure {
    /// Computes the default exposure rule from `docs/ARCHITECTURE.md` §7:
    /// an operation exposed to CLI or automation is exposed to plugins unless it is `Management`,
    /// `Core`, or `Internal`.
    pub fn default_for(marking: Marking, gui: bool, cli: bool, automation: bool) -> Self {
        let plugin = marking == Marking::Normal && (cli || automation);
        Self { gui, cli, automation, plugin }
    }

    pub fn allows(self, caller: CallerKind) -> bool {
        match caller {
            CallerKind::Gui => self.gui,
            CallerKind::Cli => self.cli,
            CallerKind::Automation => self.automation,
            CallerKind::Plugin => self.plugin,
        }
    }
}

/// Version metadata carried on an [`OpDescriptor`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct OpVersion {
    pub version: Version,
    #[serde(default)]
    pub deprecated: bool,
}

impl OpVersion {
    pub fn new(version: Version) -> Self {
        Self { version, deprecated: false }
    }
}

/// Why an [`OpDescriptor`] or registry failed validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DescriptorError {
    ProtectedMarkingExposedToPlugin,
    InvalidDisplayName,
    DuplicateOpId(OpId),
}

impl fmt::Display for DescriptorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DescriptorError::ProtectedMarkingExposedToPlugin => f.write_str("a protected action cannot be exposed to plugins"),
            DescriptorError::InvalidDisplayName => f.write_str("the action display name is not valid"),
            DescriptorError::DuplicateOpId(id) => write!(f, "action '{id}' is registered more than once"),
        }
    }
}

impl std::error::Error for DescriptorError {}

/// Immutable, validated descriptor for one registered operation.
///
/// Unknown fields are ignored during deserialization for forward compatibility, while structural
/// invariants (`marking != Normal => !exposure.plugin`, valid `display_name`) are always enforced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct OpDescriptor {
    id: OpId,
    display_name: String,
    kind: OpKind,
    marking: Marking,
    exposure: Exposure,
    interaction: Interaction,
    version: OpVersion,
}

impl OpDescriptor {
    pub fn new(
        id: OpId,
        display_name: impl Into<String>,
        kind: OpKind,
        marking: Marking,
        exposure: Exposure,
        interaction: Interaction,
        version: OpVersion,
    ) -> Result<Self, DescriptorError> {
        let display_name = display_name.into();
        if validate_text(&display_name, MAX_DISPLAY_NAME_CHARS, Lines::One).is_err() {
            return Err(DescriptorError::InvalidDisplayName);
        }
        if marking != Marking::Normal && exposure.plugin {
            return Err(DescriptorError::ProtectedMarkingExposedToPlugin);
        }
        Ok(Self { id, display_name, kind, marking, exposure, interaction, version })
    }

    pub fn id(&self) -> &OpId {
        &self.id
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn kind(&self) -> OpKind {
        self.kind
    }

    pub fn marking(&self) -> Marking {
        self.marking
    }

    pub fn exposure(&self) -> Exposure {
        self.exposure
    }

    pub fn interaction(&self) -> Interaction {
        self.interaction
    }

    pub fn version(&self) -> OpVersion {
        self.version
    }
}

#[derive(Deserialize)]
struct RawOpDescriptor {
    id: OpId,
    display_name: String,
    kind: OpKind,
    marking: Marking,
    exposure: Exposure,
    interaction: Interaction,
    version: OpVersion,
}

impl<'de> Deserialize<'de> for OpDescriptor {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let raw = RawOpDescriptor::deserialize(d)?;
        OpDescriptor::new(raw.id, raw.display_name, raw.kind, raw.marking, raw.exposure, raw.interaction, raw.version)
            .map_err(serde::de::Error::custom)
    }
}

/// Validates that a collection of operation descriptors has unique IDs and obeys every exposure invariant.
pub fn validate_registry_classification<'a>(descriptors: impl IntoIterator<Item = &'a OpDescriptor>) -> Result<(), DescriptorError> {
    let mut seen = BTreeSet::new();
    for desc in descriptors {
        if desc.marking != Marking::Normal && desc.exposure.plugin {
            return Err(DescriptorError::ProtectedMarkingExposedToPlugin);
        }
        if !seen.insert(desc.id.clone()) {
            return Err(DescriptorError::DuplicateOpId(desc.id.clone()));
        }
    }
    Ok(())
}

/// Deterministic lookup registry of validated [`OpDescriptor`] entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OperationRegistry {
    ops: BTreeMap<OpId, OpDescriptor>,
}

impl OperationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, descriptor: OpDescriptor) -> Result<(), DescriptorError> {
        if self.ops.contains_key(descriptor.id()) {
            return Err(DescriptorError::DuplicateOpId(descriptor.id().clone()));
        }
        self.ops.insert(descriptor.id().clone(), descriptor);
        Ok(())
    }

    pub fn get(&self, id: &OpId) -> Option<&OpDescriptor> {
        self.ops.get(id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &OpDescriptor> {
        self.ops.values()
    }

    pub fn validate(&self) -> Result<(), DescriptorError> {
        validate_registry_classification(self.iter())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::OpId;
    use crate::principal::CallerKind;
    use craft_ext_core::version::Version;

    #[test]
    fn descriptor_forbids_plugin_exposure_on_protected_markings() {
        let op = OpId::new("plugin.install").unwrap();
        let ver = OpVersion::new(Version::new(1, 0, 0));

        for protected in [Marking::Management, Marking::Core, Marking::Internal] {
            let bad_exp = Exposure { gui: true, cli: true, automation: true, plugin: true };
            assert_eq!(
                OpDescriptor::new(op.clone(), "Install Plugin", OpKind::Effect, protected, bad_exp, Interaction::None, ver),
                Err(DescriptorError::ProtectedMarkingExposedToPlugin)
            );

            // Deserialization must also enforce the structural invariant!
            let json = serde_json::json!({
                "id": "plugin.install",
                "display_name": "Install Plugin",
                "kind": "effect",
                "marking": protected,
                "exposure": { "gui": true, "cli": true, "automation": true, "plugin": true },
                "interaction": "none",
                "version": { "version": "1.0.0", "deprecated": false },
                "future_field": 123
            });
            assert!(serde_json::from_value::<OpDescriptor>(json).is_err(), "serde must reject plugin exposure on {protected:?}");

            // default_for never enables plugin on protected markings.
            let def = Exposure::default_for(protected, true, true, true);
            assert!(!def.plugin);
        }

        // Normal marking with CLI or Automation enables plugin by default.
        assert!(Exposure::default_for(Marking::Normal, true, true, false).plugin);
        assert!(Exposure::default_for(Marking::Normal, false, false, true).plugin);
        assert!(!Exposure::default_for(Marking::Normal, true, false, false).plugin);

        // Valid descriptor deserializes and ignores unknown fields.
        let ok_json = serde_json::json!({
            "id": "layer.transform",
            "display_name": "Transform Layer",
            "kind": "edit",
            "marking": "normal",
            "exposure": { "gui": true, "cli": true, "automation": true, "plugin": true },
            "interaction": "optional",
            "version": { "version": "1.0.0" },
            "unknown_future_key": "ignored"
        });
        let desc: OpDescriptor = serde_json::from_value(ok_json).unwrap();
        assert_eq!(desc.id().as_str(), "layer.transform");
        assert!(desc.exposure().allows(CallerKind::Plugin));

        // Registry validation catches duplicates and accepts clean sets.
        let d1 = OpDescriptor::new(
            OpId::new("layer.transform").unwrap(),
            "Transform Layer",
            OpKind::Edit,
            Marking::Normal,
            Exposure::default_for(Marking::Normal, true, true, true),
            Interaction::None,
            ver,
        )
        .unwrap();
        let d2 = OpDescriptor::new(
            OpId::new("plugin.install").unwrap(),
            "Install Plugin",
            OpKind::Effect,
            Marking::Management,
            Exposure::default_for(Marking::Management, true, true, true),
            Interaction::None,
            ver,
        )
        .unwrap();
        assert_eq!(validate_registry_classification([&d1, &d2]), Ok(()));
        assert_eq!(validate_registry_classification([&d1, &d1]), Err(DescriptorError::DuplicateOpId(d1.id().clone())));
    }

    #[test]
    fn messages_are_plain_language() {
        for err in [
            DescriptorError::ProtectedMarkingExposedToPlugin,
            DescriptorError::InvalidDisplayName,
            DescriptorError::DuplicateOpId(OpId::new("layer.move").unwrap()),
        ] {
            let text = err.to_string().to_lowercase();
            for jargon in ["namespace", "tier", "feature", "struct", "enum", "panic"] {
                assert!(!text.contains(jargon), "jargon {jargon} in {text}");
            }
        }
    }
}
