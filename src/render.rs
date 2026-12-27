// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! Plan -> NDJSON for `stalwart-cli apply --stdin`.
//!
//! Objects are emitted in layers so that every object comes after the
//! objects it refers to (domains before accounts, groups before members).
//! Collections are `upsert` (never `reconcile`: v0 prunes nothing),
//! singletons are `update`. `<secret:NAME>` is filled from the secret source.

use crate::config::Config;
use crate::plan::{Entry, Plan};
use crate::{parse_ref, valid_name, SECRET_ENV_PREFIX};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

/// Where secret values come from: environment first, then a directory of
/// files named after the secret.
pub struct Secrets {
    pub env: HashMap<String, String>,
    pub dir: Option<PathBuf>,
}

/// The environment variable that carries secret `name`.
pub fn env_name(name: &str) -> String {
    let tail: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("{SECRET_ENV_PREFIX}{tail}")
}

impl Secrets {
    pub fn lookup(&self, name: &str) -> Option<String> {
        if !valid_name(name) {
            return None;
        }
        if let Some(v) = self.env.get(&env_name(name)) {
            return Some(v.clone());
        }
        let text = std::fs::read_to_string(self.dir.as_ref()?.join(name)).ok()?;
        let text = text.strip_suffix('\n').unwrap_or(&text);
        Some(text.strip_suffix('\r').unwrap_or(text).to_string())
    }
}

#[derive(Debug, PartialEq)]
pub struct Rendered {
    pub lines: Vec<String>,
    pub upserts: usize,
    pub updates: usize,
    pub uses_secrets: bool,
}

struct Node<'a> {
    ty: &'a str,
    body: &'a Value,
    match_on: &'a [String],
}

type NodeId = (String, String);

fn collect_refs(v: &Value, out: &mut Vec<NodeId>) {
    match v {
        Value::String(s) => {
            if let Some((t, k)) = parse_ref(s) {
                out.push((t.into(), k.into()));
            }
        }
        Value::Array(a) => a.iter().for_each(|x| collect_refs(x, out)),
        Value::Object(m) => {
            for (k, x) in m {
                if let Some((t, kk)) = parse_ref(k) {
                    out.push((t.into(), kk.into()));
                }
                collect_refs(x, out);
            }
        }
        _ => {}
    }
}

fn layer_of(
    id: &NodeId,
    nodes: &BTreeMap<NodeId, Node>,
    memo: &mut HashMap<NodeId, usize>,
    stack: &mut Vec<NodeId>,
) -> Result<usize, String> {
    if let Some(l) = memo.get(id) {
        return Ok(*l);
    }
    if stack.contains(id) {
        return Err(format!("reference cycle through {} {}", id.0, id.1));
    }
    stack.push(id.clone());
    let node = &nodes[id];
    let mut deps = Vec::new();
    collect_refs(node.body, &mut deps);
    let mut layer = 0;
    for dep in deps {
        if !nodes.contains_key(&dep) {
            return Err(format!(
                "{} {} refers to {} {}, which is not in the plan",
                id.0, id.1, dep.0, dep.1
            ));
        }
        layer = layer.max(layer_of(&dep, nodes, memo, stack)? + 1);
    }
    stack.pop();
    memo.insert(id.clone(), layer);
    Ok(layer)
}

struct Fill<'a> {
    cids: &'a HashMap<NodeId, String>,
    secrets: &'a Secrets,
    missing: BTreeSet<String>,
    used: bool,
}

impl Fill<'_> {
    fn text(&mut self, s: &str) -> Result<String, String> {
        if let Some((t, k)) = parse_ref(s) {
            let cid = self
                .cids
                .get(&(t.to_string(), k.to_string()))
                .ok_or(format!("reference {s} is not in the plan"))?;
            return Ok(format!("#{cid}"));
        }
        let mut out = String::new();
        let mut rest = s;
        while let Some(i) = rest.find("<secret:") {
            let after = &rest[i + 8..];
            let Some(j) = after.find('>').filter(|&j| valid_name(&after[..j])) else {
                out.push_str(&rest[..i + 8]);
                rest = after;
                continue;
            };
            out.push_str(&rest[..i]);
            self.used = true;
            match self.secrets.lookup(&after[..j]) {
                Some(v) => out.push_str(&v),
                None => {
                    self.missing.insert(after[..j].to_string());
                }
            }
            rest = &after[j + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn value(&mut self, v: &Value) -> Result<Value, String> {
        Ok(match v {
            Value::String(s) => Value::String(self.text(s)?),
            Value::Array(a) => {
                Value::Array(a.iter().map(|x| self.value(x)).collect::<Result<_, _>>()?)
            }
            Value::Object(m) => {
                let mut out = Map::new();
                for (k, x) in m {
                    out.insert(self.text(k)?, self.value(x)?);
                }
                Value::Object(out)
            }
            other => other.clone(),
        })
    }
}

/// The plan without the properties it holds only in part (the config's `omit` paths and `omit_prefix` entries: another plan owns the
/// rest of that property). A map-valued property is written whole, so writing the plan's part would erase the other plan's part on the
/// server; the property is left out instead and its owners apply it. Returns the plan to render and one note per type that lost a property.
pub fn without_partial(plan: &Plan, cfg: &Config) -> (Plan, Vec<String>) {
    let mut out = Plan::new();
    let mut notes = Vec::new();
    for (ty, entry) in plan {
        let tc = cfg.collections.get(ty).or_else(|| cfg.singletons.get(ty));
        let props = tc.map(|t| t.partial_properties()).unwrap_or_default();
        if props.is_empty() {
            out.insert(ty.clone(), entry.clone());
            continue;
        }
        let strip = |v: &Value| match v {
            Value::Object(m) => Value::Object(
                m.iter()
                    .filter(|(k, _)| !props.contains(*k))
                    .map(|(k, x)| (k.clone(), x.clone()))
                    .collect(),
            ),
            other => other.clone(),
        };
        let names: Vec<_> = props.iter().cloned().collect();
        notes.push(format!(
            "{ty}: not written, another plan owns part of: {}",
            names.join(", ")
        ));
        match entry {
            Entry::Collection { match_on, items } => {
                let items = items.iter().map(|(k, v)| (k.clone(), strip(v))).collect();
                out.insert(
                    ty.clone(),
                    Entry::Collection {
                        match_on: match_on.clone(),
                        items,
                    },
                );
            }
            Entry::Singleton(v) => {
                // nothing left to write: no update at all
                if strip(v).as_object().is_some_and(|m| !m.is_empty()) {
                    out.insert(ty.clone(), Entry::Singleton(strip(v)));
                }
            }
        }
    }
    (out, notes)
}

pub fn render(plan: &Plan, secrets: &Secrets) -> Result<Rendered, String> {
    let mut nodes: BTreeMap<NodeId, Node> = BTreeMap::new();
    let mut singles: Vec<(&String, &Value)> = Vec::new();
    for (ty, e) in plan {
        match e {
            Entry::Collection { match_on, items } => {
                for (k, body) in items {
                    nodes.insert((ty.clone(), k.clone()), Node { ty, body, match_on });
                }
            }
            Entry::Singleton(v) => singles.push((ty, v)),
        }
    }
    let mut memo = HashMap::new();
    let mut order: Vec<(usize, &NodeId)> = Vec::new();
    for id in nodes.keys() {
        order.push((layer_of(id, &nodes, &mut memo, &mut Vec::new())?, id));
    }
    order.sort();

    // Client ids are numbered per type in emission order.
    let mut cids: HashMap<NodeId, String> = HashMap::new();
    let mut counters: HashMap<&str, usize> = HashMap::new();
    for (_, id) in &order {
        let n = counters.entry(id.0.as_str()).or_default();
        *n += 1;
        cids.insert(
            (*id).clone(),
            format!("{}-{}", id.0.to_ascii_lowercase(), n),
        );
    }

    let mut fill = Fill {
        cids: &cids,
        secrets,
        missing: BTreeSet::new(),
        used: false,
    };
    let mut lines = Vec::new();
    let (mut upserts, mut updates) = (0, 0);
    let mut i = 0;
    while i < order.len() {
        let (layer, first) = order[i];
        let mut value = Map::new();
        let mut j = i;
        while j < order.len() && order[j].0 == layer && order[j].1 .0 == first.0 {
            let node = &nodes[order[j].1];
            value.insert(cids[order[j].1].clone(), fill.value(node.body)?);
            j += 1;
        }
        let n = &nodes[first];
        lines.push(
            json!({"@type": "upsert", "object": n.ty, "matchOn": n.match_on, "value": value})
                .to_string(),
        );
        upserts += 1;
        i = j;
    }
    for (ty, body) in singles {
        lines
            .push(json!({"@type": "update", "object": ty, "value": fill.value(body)?}).to_string());
        updates += 1;
    }
    if !fill.missing.is_empty() {
        let names: Vec<_> = fill
            .missing
            .iter()
            .map(|n| format!("{n} ({})", env_name(n)))
            .collect();
        return Err(format!("missing secrets: {}", names.join(", ")));
    }
    Ok(Rendered {
        lines,
        upserts,
        updates,
        uses_secrets: fill.used,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secrets(pairs: &[(&str, &str)]) -> Secrets {
        Secrets {
            env: pairs
                .iter()
                .map(|(k, v)| (env_name(k), v.to_string()))
                .collect(),
            dir: None,
        }
    }

    fn plan() -> Plan {
        let mut p = Plan::new();
        let items =
            |v: &[(&str, Value)]| v.iter().map(|(k, b)| (k.to_string(), b.clone())).collect();
        p.insert(
            "Account".into(),
            Entry::Collection {
                match_on: vec!["name".into(), "domainId".into()],
                items: items(&[
                    ("alice|example.org", json!({"name":"alice","domainId":"<ref:Domain:example.org>",
                        "memberGroupIds":{"<ref:Account:team|example.org>":true}})),
                    ("team|example.org", json!({"@type":"Group","name":"team","domainId":"<ref:Domain:example.org>"})),
                ]),
            },
        );
        p.insert(
            "Domain".into(),
            Entry::Collection {
                match_on: vec!["name".into()],
                items: items(&[("example.org", json!({"name":"example.org"}))]),
            },
        );
        p.insert(
            "Metrics".into(),
            Entry::Singleton(json!({"prometheus":{"authSecret":{"@type":"Value","secret":"<secret:metrics-password>"}}})),
        );
        p
    }

    fn parsed(r: &Rendered) -> Vec<Value> {
        r.lines
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn orders_by_references_and_picks_operations() {
        let r = render(&plan(), &secrets(&[("metrics-password", "s3")])).unwrap();
        let v = parsed(&r);
        let names: Vec<_> = v
            .iter()
            .map(|l| (l["@type"].as_str().unwrap(), l["object"].as_str().unwrap()))
            .collect();
        // Domain, then the group, then the member, then the singleton.
        assert_eq!(
            names,
            [
                ("upsert", "Domain"),
                ("upsert", "Account"),
                ("upsert", "Account"),
                ("update", "Metrics")
            ]
        );
        assert!(v[1]["value"].get("account-1").is_some());
        assert_eq!(v[1]["value"]["account-1"]["name"], "team");
        assert_eq!(v[2]["value"]["account-2"]["name"], "alice");
        assert_eq!(v[2]["matchOn"], json!(["name", "domainId"]));
        assert_eq!(v[2]["value"]["account-2"]["domainId"], "#domain-1");
        assert_eq!(
            v[2]["value"]["account-2"]["memberGroupIds"],
            json!({"#account-1": true})
        );
        assert!(v[3].get("matchOn").is_none());
        assert_eq!((r.upserts, r.updates), (3, 1));
    }

    #[test]
    fn secrets_come_from_env_or_directory() {
        let r = render(&plan(), &secrets(&[("metrics-password", "from-env")])).unwrap();
        assert!(r.uses_secrets);
        assert!(r.lines[3].contains("from-env") && !r.lines[3].contains("<secret:"));

        let dir = std::env::temp_dir().join(format!("cmlp-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("metrics-password"), "from-file\n").unwrap();
        let s = Secrets {
            env: HashMap::new(),
            dir: Some(dir.clone()),
        };
        let r = render(&plan(), &s).unwrap();
        assert!(r.lines[3].contains("\"from-file\""));
        std::fs::remove_file(dir.join("metrics-password")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn missing_secret_is_refused_and_named() {
        let err = render(&plan(), &secrets(&[])).unwrap_err();
        assert!(err.contains("metrics-password") && err.contains("CMLP_SECRET_METRICS_PASSWORD"));
    }

    #[test]
    fn dangerous_secret_names_are_not_looked_up() {
        let dir = std::env::temp_dir();
        let s = Secrets {
            env: HashMap::new(),
            dir: Some(dir),
        };
        assert_eq!(s.lookup("../etc/passwd"), None);
    }

    #[test]
    fn dangling_reference_and_cycle_are_errors() {
        let mut p = plan();
        if let Some(Entry::Collection { items, .. }) = p.get_mut("Domain") {
            items.insert(
                "b.example.org".into(),
                json!({"name":"b","directoryId":"<ref:Directory:x>"}),
            );
        }
        let err = render(&p, &secrets(&[("metrics-password", "x")])).unwrap_err();
        assert!(err.contains("not in the plan"));

        let mut c = Plan::new();
        c.insert(
            "Account".into(),
            Entry::Collection {
                match_on: vec!["name".into()],
                items: [
                    ("a".to_string(), json!({"g": {"<ref:Account:b>": true}})),
                    ("b".to_string(), json!({"g": {"<ref:Account:a>": true}})),
                ]
                .into_iter()
                .collect(),
            },
        );
        assert!(render(&c, &secrets(&[])).unwrap_err().contains("cycle"));
    }

    #[test]
    fn partially_owned_properties_are_not_written() {
        let cfg = Config::parse(
            "[collections.Role]\nmatch=[\"description\"]\nomit_prefix=[\"enabledPermissions.davCal\"]\n[singletons.SystemSettings]\nomit=[\"services.caldav\"]\n[singletons.Only]\nomit=[\"services.caldav\"]\n[singletons.Metrics]\nomit=[\"top\"]\n",
        )
        .unwrap();
        let mut p = Plan::new();
        p.insert(
            "Role".into(),
            Entry::Collection {
                match_on: vec!["description".into()],
                items: [(
                    "User".to_string(),
                    json!({"description":"User","enabledPermissions":{"emailSend":true},"disabledPermissions":{},"roleIds":{}}),
                )]
                .into_iter()
                .collect(),
            },
        );
        p.insert(
            "SystemSettings".into(),
            Entry::Singleton(
                json!({"defaultHostname":"mx","services":{"imap":{"cleartext":false}}}),
            ),
        );
        p.insert(
            "Only".into(),
            Entry::Singleton(json!({"services":{"imap":{}}})),
        );
        p.insert("Metrics".into(), Entry::Singleton(json!({"a":1})));
        let (q, notes) = without_partial(&p, &cfg);
        // the Role keeps what is whole (its match key, the other properties); the permission map the config marks is only partly the plan's
        let Entry::Collection { items, .. } = &q["Role"] else {
            panic!()
        };
        assert_eq!(
            items["User"],
            json!({"description":"User","disabledPermissions":{},"roleIds":{}})
        );
        // SystemSettings keeps the property that is whole; a singleton with nothing left is not rendered at all
        assert_eq!(
            q["SystemSettings"],
            Entry::Singleton(json!({"defaultHostname":"mx"}))
        );
        assert!(!q.contains_key("Only"));
        // an `omit` of a whole top-level property is no gap: nothing changes
        assert_eq!(q["Metrics"], p["Metrics"]);
        assert_eq!(notes.len(), 3);
        assert!(notes
            .iter()
            .any(|n| n.starts_with("Role:") && n.contains("enabledPermissions")));
        let r = render(&q, &secrets(&[])).unwrap();
        assert!(r
            .lines
            .iter()
            .all(|l| !l.contains("emailSend") && !l.contains("imap")));
    }

    #[test]
    fn plans_without_secrets_render_without_any_source() {
        let mut p = plan();
        p.remove("Metrics");
        let r = render(&p, &secrets(&[])).unwrap();
        assert!(!r.uses_secrets);
        assert_eq!(r.lines.len(), 3);
    }
}
