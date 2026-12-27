// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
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
    /// Partial ownership (collections only). When not empty, the plan owns only
    /// the objects whose key (the match fields joined with `|`) starts with one
    /// of these prefixes. The others are the product's own seeded objects, for
    /// example Stalwart's default spam rules and tags: they are counted as
    /// ignored and neither written to the plan nor compared by `diff`.
    #[serde(default)]
    pub prefix: Vec<String>,
    /// Part of a map-valued property is not the plan's (another plan owns it): `"<dotted path of the map>.<name prefix>"`
    /// drops, at any depth, every key under that path whose name starts with the prefix. Example: `"enabledPermissions.davCal"`
    /// leaves the calendar permissions of a role to the calendar plan. It is read by `normalize` and `diff` like `omit`; a
    /// property with such a gap is never written by `render` (see `Config::partial_properties`).
    #[serde(default)]
    pub omit_prefix: Vec<String>,
}

impl TypeCfg {
    /// Does an `omit_prefix` entry drop the key `key` found under the dotted path `parent` ("" = top level)?
    pub fn omits_prefixed(&self, parent: &str, key: &str) -> bool {
        self.omit_prefix.iter().any(|e| {
            let (path, prefix) = e.rsplit_once('.').unwrap_or(("", e));
            path == parent && key.starts_with(prefix)
        })
    }

    /// The top-level properties of this type that the plan holds only in part: the first segment of every dotted `omit` path
    /// and of every `omit_prefix` path. Their plan value is not the whole server value, so writing it would erase the rest.
    pub fn partial_properties(&self) -> std::collections::BTreeSet<String> {
        let dotted_omit = self
            .omit
            .iter()
            .filter(|o| o.contains('.'))
            .map(String::as_str);
        let prefixed = self.omit_prefix.iter().map(String::as_str);
        dotted_omit
            .chain(prefixed)
            .map(|p| p.split('.').next().unwrap_or(p).to_string())
            .collect()
    }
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
            if tc.prefix.iter().any(|p| p.is_empty()) {
                return Err(format!("config: collection {ty} has an empty `prefix`"));
            }
            check_omit_prefix(ty, tc)?;
        }
        for (ty, tc) in &self.singletons {
            check_type_name(ty)?;
            if !tc.match_on.is_empty() {
                return Err(format!("config: singleton {ty} must not have `match`"));
            }
            if !tc.prefix.is_empty() {
                return Err(format!("config: singleton {ty} must not have `prefix`"));
            }
            check_omit_prefix(ty, tc)?;
        }
        Ok(())
    }

    /// `Some(description)` when any type leaves something to another owner: an `omit`, an `omit_prefix` or a collection `prefix`.
    /// A plan of such a type is not the whole of what is on the server.
    pub fn partial_ownership(&self) -> Option<String> {
        let mut what = Vec::new();
        for (ty, tc) in self.collections.iter().chain(self.singletons.iter()) {
            for (key, present) in [
                ("omit", !tc.omit.is_empty()),
                ("omit_prefix", !tc.omit_prefix.is_empty()),
                ("prefix", !tc.prefix.is_empty()),
            ] {
                if present {
                    what.push(format!("{ty}.{key}"));
                }
            }
        }
        (!what.is_empty()).then(|| what.join(", "))
    }

    pub fn volatile_set(&self) -> std::collections::HashSet<String> {
        match &self.volatile {
            Some(v) => v.iter().cloned().collect(),
            None => DEFAULT_VOLATILE.iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// An `omit_prefix` entry is `<path>.<prefix>` with a non-empty path and a non-empty prefix.
fn check_omit_prefix(ty: &str, tc: &TypeCfg) -> Result<(), String> {
    for e in &tc.omit_prefix {
        match e.rsplit_once('.') {
            Some((path, prefix)) if !path.is_empty() && !prefix.is_empty() => {}
            _ => {
                return Err(format!(
                    "config: {ty} `omit_prefix` entry {e:?} must be \"<path>.<name prefix>\""
                ))
            }
        }
    }
    Ok(())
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
        assert!(Config::parse("[singletons.A]\nprefix=[\"x\"]\n").is_err());
        assert!(Config::parse("[collections.A]\nmatch=[\"a\"]\nprefix=[\"\"]\n").is_err());
        for bad in ["noDot", ".x", "a.", ""] {
            let c = format!("[singletons.A]\nomit_prefix=[{bad:?}]\n");
            assert!(Config::parse(&c).is_err(), "{bad}");
        }
    }

    #[test]
    fn omit_prefix_matches_keys_under_its_path_only() {
        let c = Config::parse(
            "[collections.Role]\nmatch=[\"description\"]\nomit_prefix=[\"enabledPermissions.davCal\", \"enabledPermissions.calendar\", \"a.b.x\"]\n",
        )
        .unwrap();
        let tc = &c.collections["Role"];
        assert!(tc.omits_prefixed("enabledPermissions", "davCalGet"));
        assert!(tc.omits_prefixed("enabledPermissions", "calendarAlarmsSend"));
        assert!(!tc.omits_prefixed("enabledPermissions", "davCardGet"));
        assert!(!tc.omits_prefixed("disabledPermissions", "davCalGet"));
        assert!(!tc.omits_prefixed("", "davCalGet"));
        assert!(tc.omits_prefixed("a.b", "xyz"));
    }

    #[test]
    fn partial_ownership_names_what_is_left_to_others() {
        let c = Config::parse("[collections.A]\nmatch=[\"a\"]\n[singletons.B]\n").unwrap();
        assert_eq!(c.partial_ownership(), None);
        let c = Config::parse(
            "[collections.A]\nmatch=[\"a\"]\nprefix=[\"X_\"]\nomit=[\"p\"]\n[singletons.B]\nomit_prefix=[\"m.k\"]\n",
        )
        .unwrap();
        assert_eq!(
            c.partial_ownership().unwrap(),
            "A.omit, A.prefix, B.omit_prefix"
        );
    }

    #[test]
    fn partial_properties_are_the_first_segments_of_dotted_omits() {
        let c = Config::parse(
            "[singletons.SystemSettings]\nomit=[\"services.caldav\", \"plain\"]\n[collections.Role]\nmatch=[\"description\"]\nomit_prefix=[\"enabledPermissions.davCal\", \"disabledPermissions.davCal\"]\n",
        )
        .unwrap();
        assert_eq!(
            c.singletons["SystemSettings"]
                .partial_properties()
                .into_iter()
                .collect::<Vec<_>>(),
            ["services"]
        );
        assert_eq!(
            c.collections["Role"]
                .partial_properties()
                .into_iter()
                .collect::<Vec<_>>(),
            ["disabledPermissions", "enabledPermissions"]
        );
    }
}
