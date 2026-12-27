// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! `stalwart-cli snapshot` NDJSON -> canonical plan.
//!
//! * only types on the allow-list are kept; the rest is counted,
//! * client ids (`#domain-b`) become `<ref:Type:key>` using the match key,
//! * secrets (masked, absent or plaintext) become `<secret:NAME>`,
//! * volatile and omitted fields (`omit`, and the keys under a path that start with an `omit_prefix`) are dropped,
//! * everything is key-sorted.

use crate::config::{Config, TypeCfg};
use crate::plan::{Entry, Plan};
use crate::{ref_text, secret_placeholder, slug, valid_name};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

/// What `normalize` kept and what it ignored.
#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub owned: BTreeMap<String, usize>,
    pub ignored: BTreeMap<String, usize>,
    /// Secrets that had no configured name and got a generated one.
    pub generated_secret_names: usize,
}

struct Op {
    kind: String,
    object: String,
    value: Value,
    line: usize,
}

struct Obj {
    ty: String,
    body: Map<String, Value>,
}

fn parse_ops(input: &str) -> Result<Vec<Op>, String> {
    let mut ops = Vec::new();
    for (i, line) in input.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(line).map_err(|e| format!("snapshot line {n}: {e}"))?;
        let get = |k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
        let kind = get("@type").ok_or(format!("snapshot line {n}: missing @type"))?;
        let object = get("object").ok_or(format!("snapshot line {n}: missing object"))?;
        let object = object.strip_prefix("x:").unwrap_or(&object).to_string();
        let value = v.get("value").cloned().unwrap_or(Value::Null);
        ops.push(Op {
            kind,
            object,
            value,
            line: n,
        });
    }
    Ok(ops)
}

/// A client id as the CLI writes it: `#` plus letters, digits and dashes.
fn looks_like_id(s: &str) -> bool {
    s.len() > 1
        && s.starts_with('#')
        && s[1..].contains('-')
        && s[1..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-')
}

struct Scope<'a> {
    ty: &'a str,
    key_slug: String,
    volatile: &'a HashSet<String>,
    tc: &'a TypeCfg,
    /// Match field -> slugged component value.
    fields: BTreeMap<String, String>,
}

struct Cx<'a> {
    ids: &'a HashMap<String, Obj>,
    cfg: &'a Config,
    memo: HashMap<String, String>,
    visiting: HashSet<String>,
    generated: usize,
}

impl<'a> Cx<'a> {
    fn key_of(&mut self, id: &str) -> Result<String, String> {
        if let Some(k) = self.memo.get(id) {
            return Ok(k.clone());
        }
        let comps = self.components(id)?;
        let key = comps
            .into_iter()
            .map(|(_, c)| c)
            .collect::<Vec<_>>()
            .join("|");
        self.memo.insert(id.to_string(), key.clone());
        Ok(key)
    }

    /// The (match field, resolved value) pairs of the object behind `id`.
    fn components(&mut self, id: &str) -> Result<Vec<(String, String)>, String> {
        let ids = self.ids;
        let obj = ids.get(id).ok_or(format!("unknown reference {id}"))?;
        let cfg = self.cfg;
        let tc = cfg.collections.get(&obj.ty).ok_or(format!(
            "{id} is a {}, which is not on the allow-list, so it cannot be referenced by key",
            obj.ty
        ))?;
        if !self.visiting.insert(id.to_string()) {
            return Err(format!("match keys of {id} depend on themselves"));
        }
        let mut out = Vec::new();
        for f in &tc.match_on {
            let v = obj
                .body
                .get(f)
                .ok_or(format!("{} {id}: missing match field {f}", obj.ty))?;
            out.push((f.clone(), self.component(v, &obj.ty, f)?));
        }
        self.visiting.remove(id);
        Ok(out)
    }

    fn component(&mut self, v: &Value, ty: &str, field: &str) -> Result<String, String> {
        match v {
            Value::String(s) if self.ids.contains_key(s.as_str()) => self.key_of(s),
            Value::String(s) => Ok(s.clone()),
            Value::Number(n) => Ok(n.to_string()),
            Value::Bool(b) => Ok(b.to_string()),
            // A set of values, e.g. certificate names: sorted and joined.
            Value::Object(m) => {
                let mut parts = Vec::new();
                for k in m.keys() {
                    parts.push(self.component(&Value::String(k.clone()), ty, field)?);
                }
                parts.sort();
                Ok(parts.join(","))
            }
            _ => Err(format!("{ty}: match field {field} has no usable value")),
        }
    }

    fn resolve_ref(&mut self, s: &str) -> Result<Option<String>, String> {
        if let Some(obj) = self.ids.get(s) {
            let ty = obj.ty.clone();
            let key = self.key_of(s)?;
            Ok(Some(ref_text(&ty, &key)))
        } else if looks_like_id(s) {
            Err(format!(
                "unresolved reference {s} (snapshot lacks its target)"
            ))
        } else {
            Ok(None)
        }
    }

    fn fallback_name(&mut self, sc: &Scope, path: &str) -> String {
        self.generated += 1;
        let mut parts = vec![slug(sc.ty)];
        if !sc.key_slug.is_empty() {
            parts.push(sc.key_slug.clone());
        }
        if !path.is_empty() {
            parts.push(slug(path));
        }
        parts.join("-")
    }

    fn walk(&mut self, v: Value, path: &str, sc: &Scope) -> Result<Value, String> {
        match v {
            Value::String(s) if s == "****" => {
                let name = self.fallback_name(sc, path);
                Ok(Value::String(secret_placeholder(&name)))
            }
            Value::String(s) => Ok(Value::String(self.resolve_ref(&s)?.unwrap_or(s))),
            Value::Array(a) => a
                .into_iter()
                .map(|x| self.walk(x, path, sc))
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            Value::Object(m) => {
                let mut out = Map::new();
                let mut secret: Option<String> = None;
                for (k, val) in m {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    if sc.volatile.contains(&k)
                        || sc.tc.omit.contains(&p)
                        || sc.tc.omits_prefixed(path, &k)
                    {
                        continue;
                    }
                    if k == "secret" {
                        if let Value::String(s) = &val {
                            secret = Some(s.clone());
                            continue;
                        }
                    }
                    let nk = self.resolve_ref(&k)?.unwrap_or(k);
                    let nv = self.walk(val, &p, sc)?;
                    out.insert(nk, nv);
                }
                let ty = out.get("@type").and_then(Value::as_str);
                let wants = secret.is_some() || matches!(ty, Some("Text" | "Value"));
                let name = match (sc.tc.secrets.get(path), &secret) {
                    (Some(t), _) if wants => Some(template(t, sc)?),
                    (None, Some(s)) => match crate::parse_secret(s) {
                        Some(n) => Some(n.to_string()),
                        None => Some(self.fallback_name(sc, path)),
                    },
                    _ => None,
                };
                if let Some(n) = name {
                    out.insert("secret".into(), Value::String(secret_placeholder(&n)));
                }
                Ok(Value::Object(out))
            }
            other => Ok(other),
        }
    }
}

fn template(t: &str, sc: &Scope) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let j = rest[i..]
            .find('}')
            .ok_or(format!("secret template {t:?}: unclosed {{"))?
            + i;
        let name = &rest[i + 1..j];
        let val = if name == "key" {
            Some(&sc.key_slug)
        } else {
            sc.fields.get(name)
        };
        out.push_str(val.ok_or(format!(
            "secret template {t:?}: unknown field {name:?} for {}",
            sc.ty
        ))?);
        rest = &rest[j + 1..];
    }
    out.push_str(rest);
    if !valid_name(&out) {
        return Err(format!("secret template {t:?} gives invalid name {out:?}"));
    }
    Ok(out)
}

/// Normalize a snapshot into a plan, keeping only the types of `cfg`.
pub fn normalize(input: &str, cfg: &Config) -> Result<(Plan, Summary), String> {
    let ops = parse_ops(input)?;
    let mut summary = Summary::default();
    let mut ids: HashMap<String, Obj> = HashMap::new();
    let mut owned_ids: Vec<String> = Vec::new();
    let mut singles: BTreeMap<String, Value> = BTreeMap::new();

    for op in &ops {
        let owned = cfg.collections.contains_key(&op.object);
        let owned_single = cfg.singletons.contains_key(&op.object);
        if op.kind == "update" {
            if owned {
                return Err(format!(
                    "line {}: {} is a collection in the config but an update in the snapshot",
                    op.line, op.object
                ));
            }
            if owned_single {
                if singles
                    .insert(op.object.clone(), op.value.clone())
                    .is_some()
                {
                    return Err(format!("line {}: {} appears twice", op.line, op.object));
                }
            } else {
                *summary.ignored.entry(op.object.clone()).or_default() += 1;
            }
            continue;
        }
        if owned_single {
            return Err(format!(
                "line {}: {} is a singleton in the config but a {} in the snapshot",
                op.line, op.object, op.kind
            ));
        }
        let Value::Object(map) = &op.value else {
            continue;
        };
        for (cid, body) in map {
            let Value::Object(body) = body else {
                if owned {
                    return Err(format!(
                        "line {}: {} {cid}: body is not an object",
                        op.line, op.object
                    ));
                }
                continue;
            };
            let id = format!("#{cid}");
            let obj = Obj {
                ty: op.object.clone(),
                body: body.clone(),
            };
            if ids.insert(id.clone(), obj).is_some() {
                return Err(format!("line {}: client id {cid} appears twice", op.line));
            }
            if owned {
                owned_ids.push(id);
            } else {
                *summary.ignored.entry(op.object.clone()).or_default() += 1;
            }
        }
    }

    let volatile = cfg.volatile_set();
    let mut cx = Cx {
        ids: &ids,
        cfg,
        memo: HashMap::new(),
        visiting: HashSet::new(),
        generated: 0,
    };
    let mut plan = Plan::new();
    for (ty, tc) in &cfg.collections {
        plan.insert(
            ty.clone(),
            Entry::Collection {
                match_on: tc.match_on.clone(),
                items: BTreeMap::new(),
            },
        );
    }
    for id in &owned_ids {
        let obj = &ids[id];
        let tc = &cfg.collections[&obj.ty];
        let key = cx.key_of(id)?;
        // partial ownership: an object outside the owned prefixes is a seeded one, counted and left alone
        if !tc.prefix.is_empty() && !tc.prefix.iter().any(|p| key.starts_with(p.as_str())) {
            *summary.ignored.entry(obj.ty.clone()).or_default() += 1;
            continue;
        }
        let fields = cx
            .components(id)?
            .into_iter()
            .map(|(f, c)| (f, slug(&c)))
            .collect();
        let sc = Scope {
            ty: &obj.ty,
            key_slug: slug(&key),
            volatile: &volatile,
            tc,
            fields,
        };
        let body = cx.walk(Value::Object(obj.body.clone()), "", &sc)?;
        let Some(Entry::Collection { items, .. }) = plan.get_mut(&obj.ty) else {
            unreachable!()
        };
        if items.insert(key.clone(), body).is_some() {
            return Err(format!(
                "{}: two objects share the match key {key:?}",
                obj.ty
            ));
        }
    }
    for (ty, tc) in &cfg.singletons {
        if let Some(v) = singles.remove(ty) {
            let sc = Scope {
                ty,
                key_slug: String::new(),
                volatile: &volatile,
                tc,
                fields: BTreeMap::new(),
            };
            let body = cx.walk(v, "", &sc)?;
            plan.insert(ty.clone(), Entry::Singleton(body));
        }
    }
    summary.generated_secret_names = cx.generated;
    for (ty, e) in &plan {
        let n = match e {
            Entry::Collection { items, .. } => items.len(),
            Entry::Singleton(_) => 1,
        };
        summary.owned.insert(ty.clone(), n);
    }
    Ok((plan, summary))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CFG: &str = r#"
[collections.Domain]
match = ["name"]
[collections.Account]
match = ["name", "domainId"]
omit = ["credentials"]
[collections.DkimSignature]
match = ["selector", "domainId"]
secrets = { privateKey = "dkim-{domainId}-{selector}" }
[singletons.Metrics]
secrets = { "prometheus.authSecret" = "metrics-password" }
[singletons.Authentication]
"#;

    fn cfg() -> Config {
        Config::parse(CFG).unwrap()
    }

    fn run(lines: &[Value]) -> Result<(Plan, Summary), String> {
        let text = lines
            .iter()
            .map(|l| l.to_string())
            .collect::<Vec<_>>()
            .join("\n");
        normalize(&text, &cfg())
    }

    fn domains() -> Value {
        json!({"@type":"upsert","object":"Domain","value":{
            "domain-z":{"name":"zeta.example.org","enable":true},
            "domain-a":{"name":"alpha.example.org","enable":true}}})
    }

    fn items<'p>(p: &'p Plan, ty: &str) -> &'p BTreeMap<String, Value> {
        match &p[ty] {
            Entry::Collection { items, .. } => items,
            _ => panic!("not a collection"),
        }
    }

    #[test]
    fn orders_by_key_not_by_snapshot_order() {
        let (p, s) = run(&[domains()]).unwrap();
        let keys: Vec<_> = items(&p, "Domain").keys().cloned().collect();
        assert_eq!(keys, ["alpha.example.org", "zeta.example.org"]);
        assert_eq!(s.owned["Domain"], 2);
    }

    #[test]
    fn replaces_ids_by_match_keys() {
        let acc = json!({"@type":"upsert","object":"Account","value":{
            "account-1":{"@type":"User","name":"alice","domainId":"#domain-a","memberGroupIds":{"#account-2":true}},
            "account-2":{"@type":"Group","name":"team-billing","domainId":"#domain-z"}}});
        let (p, _) = run(&[domains(), acc]).unwrap();
        let a = &items(&p, "Account")["alice|alpha.example.org"];
        assert_eq!(a["domainId"], "<ref:Domain:alpha.example.org>");
        assert_eq!(
            a["memberGroupIds"],
            json!({"<ref:Account:team-billing|zeta.example.org>": true})
        );
        assert!(!p.values().any(|e| format!("{e:?}").contains("#domain")));
    }

    #[test]
    fn volatile_and_omitted_fields_are_dropped() {
        let acc = json!({"@type":"upsert","object":"Account","value":{
            "account-1":{"name":"alice","domainId":"#domain-a","usedDiskQuota":42,
                "createdAt":"2026-01-01T00:00:00Z","credentials":{"0":{"@type":"AppPassword"}},
                "nested":{"emailAddress":"x@y"}}}});
        let (p, _) = run(&[domains(), acc]).unwrap();
        let a = &items(&p, "Account")["alice|alpha.example.org"];
        assert!(a.get("usedDiskQuota").is_none());
        assert!(a.get("createdAt").is_none());
        assert!(a.get("credentials").is_none());
        assert_eq!(a["nested"], json!({}));
    }

    #[test]
    fn masked_and_absent_secrets_become_named_placeholders() {
        let dkim = json!({"@type":"upsert","object":"DkimSignature","value":{
            "dkim-1":{"@type":"Dkim1RsaSha256","selector":"v1-rsa","domainId":"#domain-a",
                      "privateKey":{"@type":"Text"}},
            "dkim-2":{"@type":"Dkim1RsaSha256","selector":"v1-rsa","domainId":"#domain-z",
                      "privateKey":{"@type":"Text","secret":"****"}}}});
        let metrics = json!({"@type":"update","object":"Metrics","value":{
            "prometheus":{"@type":"Enabled","authUsername":"m","authSecret":{"@type":"Value"}}}});
        let (p, s) = run(&[domains(), dkim, metrics]).unwrap();
        let d = items(&p, "DkimSignature");
        assert_eq!(
            d["v1-rsa|alpha.example.org"]["privateKey"]["secret"],
            "<secret:dkim-alpha-example-org-v1-rsa>"
        );
        assert_eq!(
            d["v1-rsa|zeta.example.org"]["privateKey"]["secret"],
            "<secret:dkim-zeta-example-org-v1-rsa>"
        );
        let Entry::Singleton(m) = &p["Metrics"] else {
            panic!()
        };
        assert_eq!(
            m["prometheus"]["authSecret"]["secret"],
            "<secret:metrics-password>"
        );
        assert_eq!(s.generated_secret_names, 0);
    }

    #[test]
    fn plaintext_and_unconfigured_secrets_never_survive() {
        let cfg = Config::parse("[collections.Domain]\nmatch=[\"name\"]\n").unwrap();
        let snap = json!({"@type":"upsert","object":"Domain","value":{
            "d-1":{"name":"example.org","token":{"@type":"Value","secret":"hunter2"},"other":"****"}}});
        let (p, s) = normalize(&snap.to_string(), &cfg).unwrap();
        let text = format!("{p:?}");
        assert!(!text.contains("hunter2") && !text.contains("****"));
        assert_eq!(s.generated_secret_names, 2);
        assert!(text.contains("<secret:domain-example-org-token>"));
        assert!(text.contains("<secret:domain-example-org-other>"));
    }

    #[test]
    fn ignored_types_are_counted_not_kept() {
        let rules = json!({"@type":"upsert","object":"SpamRule","value":{"r-1":{"name":"a"},"r-2":{"name":"b"}}});
        let http = json!({"@type":"update","object":"Http","value":{"x":1}});
        let (p, s) = run(&[domains(), rules, http]).unwrap();
        assert!(!p.contains_key("SpamRule") && !p.contains_key("Http"));
        assert_eq!(s.ignored["SpamRule"], 2);
        assert_eq!(s.ignored["Http"], 1);
    }

    #[test]
    fn prefix_owns_part_of_a_collection() {
        let cfg = Config::parse(
            "[collections.SpamRule]\nmatch=[\"name\"]\nprefix=[\"OWN_\"]\n[collections.SpamTag]\nmatch=[\"tag\"]\nprefix=[\"OWN_\", \"MINE_\"]\n",
        )
        .unwrap();
        let snap = |extra: &str| {
            let rules = json!({"@type":"upsert","object":"SpamRule","value":{
                "r-1":{"name":"STWT_A","enable":true},
                "r-2":{"name":"OWN_B","enable":true},
                "r-3":{"name":extra,"enable":true}}});
            let tags = json!({"@type":"upsert","object":"SpamTag","value":{
                "t-1":{"@type":"Score","tag":"SEEDED","score":1.0},
                "t-2":{"@type":"Score","tag":"MINE_X","score":2.0},
                "t-3":{"@type":"Score","tag":"OWN_Y","score":3.0}}});
            format!("{rules}\n{tags}")
        };
        let (p, s) = normalize(&snap("STWT_C"), &cfg).unwrap();
        assert_eq!(items(&p, "SpamRule").keys().collect::<Vec<_>>(), ["OWN_B"]);
        assert_eq!(
            items(&p, "SpamTag").keys().collect::<Vec<_>>(),
            ["MINE_X", "OWN_Y"]
        );
        assert_eq!((s.owned["SpamRule"], s.ignored["SpamRule"]), (1, 2));
        assert_eq!((s.owned["SpamTag"], s.ignored["SpamTag"]), (2, 1));
        // a seeded object that appears, changes or disappears is no drift; an owned one that changes is
        let (q, _) = normalize(&snap("STWT_NEW"), &cfg).unwrap();
        assert!(crate::diff::diff(&p, &q).is_empty());
        let changed = snap("STWT_C").replace("\"score\":2.0", "\"score\":2.5");
        let (r, _) = normalize(&changed, &cfg).unwrap();
        let d = crate::diff::diff(&p, &r);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].key, "MINE_X");
    }

    #[test]
    fn omit_prefix_and_dotted_omit_leave_a_part_of_a_property_to_another_plan() {
        // The calendar plan owns the calendar permissions of roles and three of the services; this plan owns the rest of both.
        let cfg = Config::parse(
            r#"
[collections.Role]
match = ["description"]
omit_prefix = ["enabledPermissions.calendar", "enabledPermissions.davCal", "disabledPermissions.calendar", "disabledPermissions.davCal"]
[singletons.SystemSettings]
omit = ["services.caldav", "services.carddav", "services.webdav"]
"#,
        )
        .unwrap();
        let snap = |perms: &str, caldav: &str| {
            format!(
                "{}\n{}\n",
                json!({"@type":"upsert","object":"Role","value":{"r-1":{"description":"User",
                    "enabledPermissions":serde_json::from_str::<Value>(perms).unwrap(),"disabledPermissions":{"davCalPut":true,"emailSend":true}}}}),
                json!({"@type":"update","object":"SystemSettings","value":{"defaultHostname":"mx",
                    "services":{"imap":{"cleartext":false},"caldav":{"cleartext":caldav == "true"},"carddav":{},"webdav":{}}}})
            )
        };
        let base = snap(
            r#"{"emailSend":true,"davCardGet":true,"davCalGet":true,"calendarAlarmsSend":true}"#,
            "false",
        );
        let (p, _) = normalize(&base, &cfg).unwrap();
        // the foreign keys stay, davCard* is not a davCal* name, the owned-elsewhere ones are gone, in both maps
        assert_eq!(
            items(&p, "Role")["User"],
            json!({"description":"User","enabledPermissions":{"emailSend":true,"davCardGet":true},"disabledPermissions":{"emailSend":true}})
        );
        let Entry::Singleton(settings) = &p["SystemSettings"] else {
            panic!()
        };
        assert_eq!(settings["services"], json!({"imap":{"cleartext":false}}));
        // a change in the other plan's part is no drift here; a change in this plan's part is
        let (q, _) = normalize(&snap(r#"{"emailSend":true,"davCardGet":true,"davCalGet":true,"davCalPut":true,"calendarAlarmsSend":true}"#, "true"), &cfg).unwrap();
        assert!(crate::diff::diff(&p, &q).is_empty());
        let (r, _) = normalize(&snap(r#"{"emailSend":true,"davCardGet":true,"davCalGet":true,"calendarAlarmsSend":true,"emailReceive":true}"#, "false"), &cfg).unwrap();
        let d = crate::diff::diff(&p, &r);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].key, "User");
    }

    #[test]
    fn errors_are_reported() {
        // unresolved reference
        let acc = json!({"@type":"upsert","object":"Account","value":{"a":{"name":"x","domainId":"#domain-missing"}}});
        assert!(run(&[acc]).unwrap_err().contains("unresolved reference"));
        // reference to a type that is not owned
        let other =
            json!({"@type":"upsert","object":"Role","value":{"role-1":{"description":"r"}}});
        let auth =
            json!({"@type":"update","object":"Authentication","value":{"r":{"#role-1":true}}});
        assert!(run(&[other, auth])
            .unwrap_err()
            .contains("not on the allow-list"));
        // duplicate key
        let d =
            json!({"@type":"upsert","object":"Domain","value":{"a":{"name":"x"},"b":{"name":"x"}}});
        assert!(run(&[d]).unwrap_err().contains("share the match key"));
        // missing match field
        let d = json!({"@type":"upsert","object":"Domain","value":{"a":{"enable":true}}});
        assert!(run(&[d]).unwrap_err().contains("missing match field"));
        assert!(normalize("not json", &cfg()).is_err());
    }

    #[test]
    fn set_valued_match_keys_are_sorted() {
        let cfg = Config::parse("[collections.Certificate]\nmatch=[\"subjectAlternativeNames\"]\n")
            .unwrap();
        let snap = json!({"@type":"upsert","object":"Certificate","value":{
            "c-1":{"subjectAlternativeNames":{"b.example.org":true,"a.example.org":true}}}});
        let (p, _) = normalize(&snap.to_string(), &cfg).unwrap();
        assert!(items(&p, "Certificate").contains_key("a.example.org,b.example.org"));
    }

    #[test]
    fn x_prefix_and_blank_lines_are_accepted() {
        let line =
            json!({"@type":"upsert","object":"x:Domain","value":{"d":{"name":"example.org"}}});
        let text = format!("\n{line}\n\n");
        let (p, _) = normalize(&text, &cfg()).unwrap();
        assert_eq!(items(&p, "Domain").len(), 1);
    }
}
