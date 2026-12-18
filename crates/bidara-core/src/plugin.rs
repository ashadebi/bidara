//! Plugin API base.
//!
//! Stage 1 ships the contract only: a manifest, a registry, and the hook
//! surface. Plugins will later run as sandboxed WASM components
//! (wasmtime, Component Model) implementing this same contract, so no
//! native `.so` ABI is exposed. Every plugin capability must be visible
//! and manageable from the dashboard (frontend-visibility SOP): menu
//! entries, settings, and permissions are declared in the manifest and
//! rendered by the host, never hidden in backend-only config.

use serde::{Deserialize, Serialize};

/// What a plugin is allowed to hook into. Declared in the manifest and
/// shown in Plugin Management before activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Hook {
    /// Add sidebar menu entries / pages.
    Menu,
    /// Provide a data input method for the poller.
    DataInput,
    /// Provide a graph type / renderer.
    GraphType,
    /// Add settings fields (rendered by host in Settings).
    Settings,
    /// React to poller cycle events (e.g. threshold alerts).
    PollerEvent,
    /// Add user permission realms.
    Permission,
}

/// Plugin manifest (`plugin.toml` next to the `.wasm` component).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    /// Unique slug, e.g. `mikrotik`.
    pub name: String,
    pub display_name: String,
    pub version: String,
    pub author: String,
    #[serde(default)]
    pub hooks: Vec<Hook>,
    /// Menu entries the plugin adds: (section, title, route suffix).
    #[serde(default)]
    pub menu: Vec<PluginMenuEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PluginMenuEntry {
    pub section: String,
    pub title: String,
    pub route: String,
}

impl PluginManifest {
    /// Validate the manifest. Returns a human-readable error for the
    /// Plugin Management page; never panics on bad plugin input.
    ///
    /// # Errors
    /// Returns `Err` when the name is not a slug, the version is empty,
    /// or a menu entry is declared without the [`Hook::Menu`] hook.
    pub fn validate(&self) -> Result<(), String> {
        let slug_ok = !self.name.is_empty()
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !slug_ok {
            return Err(format!("invalid plugin name slug: {:?}", self.name));
        }
        if self.version.trim().is_empty() {
            return Err("plugin version must not be empty".to_owned());
        }
        if !self.menu.is_empty() && !self.hooks.contains(&Hook::Menu) {
            return Err("menu entries require the `menu` hook".to_owned());
        }
        Ok(())
    }
}

/// Lifecycle state shown in Plugin Management (mirrors Cacti PIA status:
/// 1 = active, 4 = installed but not active).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginState {
    Installed,
    Active,
    Disabled,
}

/// In-memory registry of discovered plugins. Persistence lives in the
/// `plugins` table (bidara-db); this is the runtime view.
#[derive(Debug, Default)]
pub struct PluginRegistry {
    entries: Vec<(PluginManifest, PluginState)>,
}

impl PluginRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a discovered plugin after manifest validation.
    ///
    /// # Errors
    /// Returns `Err` on an invalid manifest or a duplicate name.
    pub fn register(&mut self, manifest: PluginManifest) -> Result<(), String> {
        manifest.validate()?;
        if self.entries.iter().any(|(m, _)| m.name == manifest.name) {
            return Err(format!("plugin already registered: {}", manifest.name));
        }
        self.entries.push((manifest, PluginState::Installed));
        Ok(())
    }

    pub fn set_state(&mut self, name: &str, state: PluginState) -> bool {
        if let Some((_, s)) = self.entries.iter_mut().find(|(m, _)| m.name == name) {
            *s = state;
            true
        } else {
            false
        }
    }

    /// Menu entries contributed by active plugins, for the sidebar.
    #[must_use]
    pub fn active_menu(&self) -> Vec<&PluginMenuEntry> {
        self.entries
            .iter()
            .filter(|(_, s)| *s == PluginState::Active)
            .flat_map(|(m, _)| m.menu.iter())
            .collect()
    }

    #[must_use]
    pub fn list(&self) -> &[(PluginManifest, PluginState)] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest() -> PluginManifest {
        PluginManifest {
            name: "mikrotik".to_owned(),
            display_name: "MikroTik Tools".to_owned(),
            version: "0.1.0".to_owned(),
            author: "Bidara".to_owned(),
            hooks: vec![Hook::Menu, Hook::DataInput],
            menu: vec![PluginMenuEntry {
                section: "Management".to_owned(),
                title: "MikroTik".to_owned(),
                route: "/plugins/mikrotik".to_owned(),
            }],
        }
    }

    #[test]
    fn valid_manifest_registers_and_activates() {
        let mut reg = PluginRegistry::new();
        assert!(reg.register(manifest()).is_ok());
        assert!(reg.active_menu().is_empty());
        assert!(reg.set_state("mikrotik", PluginState::Active));
        assert_eq!(reg.active_menu().len(), 1);
    }

    #[test]
    fn duplicate_rejected() {
        let mut reg = PluginRegistry::new();
        assert!(reg.register(manifest()).is_ok());
        assert!(reg.register(manifest()).is_err());
    }

    #[test]
    fn menu_without_hook_rejected() {
        let mut m = manifest();
        m.hooks = vec![Hook::DataInput];
        assert!(m.validate().is_err());
    }

    #[test]
    fn bad_slug_rejected() {
        let mut m = manifest();
        m.name = "Mikro Tik!".to_owned();
        assert!(m.validate().is_err());
    }
}
