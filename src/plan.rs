// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! The canonical plan directory: one `<Type>.json` file per owned type.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

/// What a plan says about one object type.
#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    /// Many objects, identified by their match key (sorted).
    Collection {
        match_on: Vec<String>,
        items: BTreeMap<String, Value>,
    },
    /// One object per server.
    Singleton(Value),
}

/// All owned types, by type name.
pub type Plan = BTreeMap<String, Entry>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanFile {
    object: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    singleton: bool,
    #[serde(default, rename = "matchOn", skip_serializing_if = "Vec::is_empty")]
    match_on: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    items: Option<BTreeMap<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<Value>,
}

/// The pretty, key-sorted text of one plan file (ends with a newline).
pub fn file_text(ty: &str, entry: &Entry) -> String {
    let pf = match entry {
        Entry::Collection { match_on, items } => PlanFile {
            object: ty.to_string(),
            singleton: false,
            match_on: match_on.clone(),
            items: Some(items.clone()),
            value: None,
        },
        Entry::Singleton(v) => PlanFile {
            object: ty.to_string(),
            singleton: true,
            match_on: vec![],
            items: None,
            value: Some(v.clone()),
        },
    };
    // serde_json maps are sorted (no `preserve_order`), so this is canonical.
    let mut text = serde_json::to_string_pretty(&pf).expect("plan serializes");
    text.push('\n');
    text
}

pub fn write_dir(dir: &Path, plan: &Plan) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    for (ty, entry) in plan {
        crate::config::check_type_name(ty)?;
        let path = dir.join(format!("{ty}.json"));
        std::fs::write(&path, file_text(ty, entry))
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn read_dir(dir: &Path) -> Result<Plan, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("cannot read {}: {e}", dir.display()))?;
    let mut plan = Plan::new();
    for ent in rd {
        let path = ent.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let (ty, entry) = parse_file(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem != ty {
            return Err(format!(
                "{}: file name does not match object {ty}",
                path.display()
            ));
        }
        plan.insert(ty, entry);
    }
    Ok(plan)
}

pub fn parse_file(text: &str) -> Result<(String, Entry), String> {
    let pf: PlanFile = serde_json::from_str(text).map_err(|e| e.to_string())?;
    crate::config::check_type_name(&pf.object)?;
    let entry = if pf.singleton {
        Entry::Singleton(pf.value.ok_or("singleton without `value`")?)
    } else {
        if pf.match_on.is_empty() {
            return Err("collection without `matchOn`".into());
        }
        Entry::Collection {
            match_on: pf.match_on,
            items: pf.items.ok_or("collection without `items`")?,
        }
    };
    Ok((pf.object, entry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_roundtrip_and_sorted() {
        let mut items = BTreeMap::new();
        items.insert("b".to_string(), json!({"z": 1, "a": 2}));
        items.insert("a".to_string(), json!({}));
        let e = Entry::Collection {
            match_on: vec!["name".into()],
            items,
        };
        let text = file_text("Domain", &e);
        assert!(text.find("\"a\"").unwrap() < text.find("\"b\"").unwrap());
        assert!(text.ends_with("}\n"));
        let (ty, back) = parse_file(&text).unwrap();
        assert_eq!((ty.as_str(), back), ("Domain", e));
    }

    #[test]
    fn singleton_roundtrip() {
        let e = Entry::Singleton(json!({"k": true}));
        let (ty, back) = parse_file(&file_text("Metrics", &e)).unwrap();
        assert_eq!((ty.as_str(), back), ("Metrics", e));
    }

    #[test]
    fn rejects_incomplete_files() {
        assert!(parse_file(r#"{"object":"A"}"#).is_err());
        assert!(parse_file(r#"{"object":"A","singleton":true}"#).is_err());
        assert!(parse_file(r#"{"object":"A","matchOn":["x"]}"#).is_err());
        assert!(parse_file(r#"{"object":"../A","singleton":true,"value":{}}"#).is_err());
    }
}
