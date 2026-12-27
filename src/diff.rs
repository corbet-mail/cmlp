// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! Drift between a plan and a normalized server snapshot.
//!
//! Both sides hold only `<secret:NAME>` placeholders, never secret values,
//! so nothing printed here can leak one. The flip side: a changed secret
//! value on the server cannot be seen, because the server masks it.

use crate::plan::{Entry, Plan};
use serde_json::Value;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq)]
pub struct FieldChange {
    pub path: String,
    /// Value in the plan (`None` = absent).
    pub plan: Option<Value>,
    /// Value on the server (`None` = absent).
    pub server: Option<Value>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    OnlyInPlan,
    OnlyOnServer,
    Changed(Vec<FieldChange>),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Drift {
    pub ty: String,
    /// Match key; empty for a singleton.
    pub key: String,
    pub kind: Kind,
}

/// Compare `plan` (desired) with `server` (observed).
pub fn diff(plan: &Plan, server: &Plan) -> Vec<Drift> {
    let types: BTreeSet<&String> = plan.keys().chain(server.keys()).collect();
    let mut out = Vec::new();
    for ty in types {
        match (plan.get(ty), server.get(ty)) {
            (Some(Entry::Singleton(a)), Some(Entry::Singleton(b))) => {
                push_changed(&mut out, ty, "", a, b);
            }
            (Some(Entry::Singleton(_)), None) => out.push(d(ty, "", Kind::OnlyInPlan)),
            (None, Some(Entry::Singleton(_))) => out.push(d(ty, "", Kind::OnlyOnServer)),
            (a, b) => {
                let empty = Default::default();
                let pa = items_of(a, &empty);
                let sb = items_of(b, &empty);
                let keys: BTreeSet<&String> = pa.keys().chain(sb.keys()).collect();
                for k in keys {
                    match (pa.get(k), sb.get(k)) {
                        (Some(_), None) => out.push(d(ty, k, Kind::OnlyInPlan)),
                        (None, Some(_)) => out.push(d(ty, k, Kind::OnlyOnServer)),
                        (Some(x), Some(y)) => push_changed(&mut out, ty, k, x, y),
                        (None, None) => unreachable!(),
                    }
                }
            }
        }
    }
    out
}

type Items = std::collections::BTreeMap<String, Value>;

fn items_of<'a>(e: Option<&'a Entry>, empty: &'a Items) -> &'a Items {
    match e {
        Some(Entry::Collection { items, .. }) => items,
        _ => empty,
    }
}

fn d(ty: &str, key: &str, kind: Kind) -> Drift {
    Drift {
        ty: ty.into(),
        key: key.into(),
        kind,
    }
}

fn push_changed(out: &mut Vec<Drift>, ty: &str, key: &str, plan: &Value, server: &Value) {
    let mut changes = Vec::new();
    field_diff("", Some(plan), Some(server), &mut changes);
    if !changes.is_empty() {
        out.push(d(ty, key, Kind::Changed(changes)));
    }
}

fn field_diff(path: &str, a: Option<&Value>, b: Option<&Value>, out: &mut Vec<FieldChange>) {
    match (a, b) {
        (Some(Value::Object(x)), Some(Value::Object(y))) => {
            let keys: BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let p = if path.is_empty() {
                    k.to_string()
                } else {
                    format!("{path}.{k}")
                };
                field_diff(&p, x.get(k), y.get(k), out);
            }
        }
        (x, y) if x == y => {}
        (x, y) => out.push(FieldChange {
            path: path.to_string(),
            plan: x.cloned(),
            server: y.cloned(),
        }),
    }
}

/// The human report, one block per drifting object.
pub fn report(drift: &[Drift]) -> String {
    if drift.is_empty() {
        return "no drift\n".into();
    }
    let show = |v: &Option<Value>| v.as_ref().map_or("(absent)".to_string(), |v| v.to_string());
    let mut s = String::new();
    for x in drift {
        let name = if x.key.is_empty() {
            x.ty.clone()
        } else {
            format!("{} {}", x.ty, x.key)
        };
        match &x.kind {
            Kind::OnlyInPlan => s.push_str(&format!("only in plan:   {name}\n")),
            Kind::OnlyOnServer => s.push_str(&format!("only on server: {name}\n")),
            Kind::Changed(cs) => {
                s.push_str(&format!("changed:        {name}\n"));
                for c in cs {
                    let path = if c.path.is_empty() {
                        "(value)"
                    } else {
                        &c.path
                    };
                    s.push_str(&format!(
                        "  {path}: plan={} server={}\n",
                        show(&c.plan),
                        show(&c.server)
                    ));
                }
            }
        }
    }
    s.push_str(&format!("drift: {} object(s)\n", drift.len()));
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn coll(items: &[(&str, Value)]) -> Entry {
        Entry::Collection {
            match_on: vec!["name".into()],
            items: items
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        }
    }

    fn plan(entries: Vec<(&str, Entry)>) -> Plan {
        entries
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect()
    }

    #[test]
    fn identical_plans_have_no_drift() {
        let p = plan(vec![
            ("Domain", coll(&[("a", json!({"x": 1}))])),
            ("Metrics", Entry::Singleton(json!({"k": true}))),
        ]);
        assert!(diff(&p, &p.clone()).is_empty());
        assert_eq!(report(&[]), "no drift\n");
    }

    #[test]
    fn only_in_plan_and_only_on_server() {
        let p = plan(vec![(
            "Domain",
            coll(&[("a", json!({})), ("b", json!({}))]),
        )]);
        let s = plan(vec![(
            "Domain",
            coll(&[("b", json!({})), ("c", json!({}))]),
        )]);
        let dr = diff(&p, &s);
        assert_eq!(
            dr,
            vec![
                d("Domain", "a", Kind::OnlyInPlan),
                d("Domain", "c", Kind::OnlyOnServer)
            ]
        );
    }

    #[test]
    fn changed_fields_show_old_and_new_paths() {
        let p = plan(vec![(
            "Domain",
            coll(&[("a", json!({"x": 1, "n": {"y": 2}, "gone": true}))]),
        )]);
        let s = plan(vec![(
            "Domain",
            coll(&[("a", json!({"x": 2, "n": {"y": 2}, "new": 1}))]),
        )]);
        let dr = diff(&p, &s);
        let Kind::Changed(cs) = &dr[0].kind else {
            panic!()
        };
        let paths: Vec<_> = cs.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["gone", "new", "x"]);
        assert_eq!(cs[2].plan, Some(json!(1)));
        assert_eq!(cs[2].server, Some(json!(2)));
        assert_eq!(cs[0].server, None);
        let text = report(&dr);
        assert!(text.contains("x: plan=1 server=2"));
        assert!(text.contains("gone: plan=true server=(absent)"));
        assert!(text.ends_with("drift: 1 object(s)\n"));
    }

    #[test]
    fn singleton_changes_and_absence() {
        let p = plan(vec![("Metrics", Entry::Singleton(json!({"a": 1})))]);
        let s = plan(vec![("Metrics", Entry::Singleton(json!({"a": 2})))]);
        assert_eq!(diff(&p, &s).len(), 1);
        assert_eq!(
            diff(&p, &Plan::new()),
            vec![d("Metrics", "", Kind::OnlyInPlan)]
        );
        assert_eq!(
            diff(&Plan::new(), &p),
            vec![d("Metrics", "", Kind::OnlyOnServer)]
        );
    }

    #[test]
    fn missing_type_on_one_side_counts_each_object() {
        let p = plan(vec![(
            "Domain",
            coll(&[("a", json!({})), ("b", json!({}))]),
        )]);
        assert_eq!(diff(&p, &Plan::new()).len(), 2);
        assert_eq!(diff(&Plan::new(), &p).len(), 2);
    }

    #[test]
    fn secret_placeholders_are_compared_as_text_only() {
        let p = plan(vec![(
            "Metrics",
            Entry::Singleton(json!({"s": {"secret": "<secret:a>"}})),
        )]);
        let s = plan(vec![(
            "Metrics",
            Entry::Singleton(json!({"s": {"secret": "<secret:b>"}})),
        )]);
        let text = report(&diff(&p, &s));
        assert!(text.contains("<secret:a>") && text.contains("<secret:b>"));
    }
}
