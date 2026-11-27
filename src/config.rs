// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! The allow-list: which object types a plan owns and how each is keyed.

use serde::Deserialize;
use std::collections::BTreeMap;

/// Fields the server sets by itself. Dropped at any depth unless the config
/// gives its own `volatile` list.
pub const DEFAULT_VOLATILE: &[&str] = &[
    "createdAt",
    "updatedAt",
    "usedDiskQuota",
    "emailAddress",
    "dnsZoneFile",
    "lastRenewal",
    "nextTransitionAt",
    "publicKey",
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Replaces the built-in volatile field list when present.
    pub volatile: Option<Vec<String>>,
    /// Object types with many instances (upsert).
    #[serde(default)]
    pub collections: BTreeMap<String, TypeCfg>,
    /// Types with exactly one instance per server (update).
    #[serde(default)]
    pub singletons: BTreeMap<String, TypeCfg>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeCfg {
    /// Fields that identify an object (collections only).
    #[serde(default, rename = "match")]
    pub match_on: Vec<String>,
    /// Dotted field paths removed from every object of the type.
    #[serde(default)]
    pub omit: Vec<String>,
    /// Dotted path of a secret-bearing field -> secret name template.
    /// `{field}` inserts a match field, `{key}` the whole key (both slugged).
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        let cfg: Config = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &std::path::Path) -> Result<Config, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read config {}: {e}", path.display()))?;
        Config::parse(&text)
    }

    fn validate(&self) -> Result<(), String> {
        for (ty, tc) in &self.collections {
            check_type_name(ty)?;
            if tc.match_on.is_empty() {
                return Err(format!("config: collection {ty} needs a non-empty `match`"));
            }
            if self.singletons.contains_key(ty) {
                return Err(format!("config: {ty} is both a collection and a singleton"));
            }
        }
        for (ty, tc) in &self.singletons {
            check_type_name(ty)?;
            if !tc.match_on.is_empty() {
                return Err(format!("config: singleton {ty} must not have `match`"));
            }
        }
        Ok(())
    }

    pub fn volatile_set(&self) -> std::collections::HashSet<String> {
        match &self.volatile {
            Some(v) => v.iter().cloned().collect(),
            None => DEFAULT_VOLATILE.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// Type names become file names, so keep them plain.
pub fn check_type_name(ty: &str) -> Result<(), String> {
    if !ty.is_empty() && ty.chars().all(|c| c.is_ascii_alphanumeric()) {
        Ok(())
    } else {
        Err(format!("invalid type name {ty:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_validates() {
        let c = Config::parse(
            "[collections.Domain]\nmatch=[\"name\"]\n[singletons.Metrics]\nomit=[\"x\"]\n",
        )
        .unwrap();
        assert_eq!(c.collections["Domain"].match_on, ["name"]);
        assert!(c.volatile_set().contains("createdAt"));
    }

    #[test]
    fn rejects_bad_configs() {
        assert!(Config::parse("[collections.Domain]\n").is_err());
        assert!(Config::parse("[singletons.A]\nmatch=[\"x\"]\n").is_err());
        assert!(Config::parse("[collections.\"../x\"]\nmatch=[\"a\"]\n").is_err());
        assert!(Config::parse("bogus = 1\n").is_err());
        assert!(Config::parse("[collections.A]\nmatch=[\"a\"]\n[singletons.A]\n").is_err());
    }
}
