// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! The HTTP settings applier against a stub server, and the reading of the allow-list (invented addresses).

use cmlp_jobs::drift::types;
use cmlp_jobs::http::{Server, allow_list, run};
use serde_json::{Value, json};

struct Stub {
    have: Vec<&'static str>,
    current: Value,
    refuse: bool,
    refuse_reloads: u32,
    warning: Option<&'static str>,
    log: Vec<String>,
}

impl Server for Stub {
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String> {
        self.log.push(method.to_owned());
        Ok(match method {
            "x:AllowedIp/query" => json!({ "ids": (0..self.have.len()).collect::<Vec<_>>() }),
            "x:AllowedIp/get" => {
                let list: Vec<Value> = self.have.iter().map(|a| json!({ "address": a })).collect();
                json!({ "list": list })
            }
            "x:AllowedIp/set" if self.refuse => {
                json!({ "notCreated": { "a0": { "type": "invalid", "properties": ["address"] } } })
            }
            "x:AllowedIp/set" => json!({ "created": args["create"] }),
            "x:Http/get" => json!({ "list": [self.current] }),
            "x:Http/set" => json!({ "updated": { "singleton": null } }),
            "x:Action/set" if self.refuse_reloads > 0 => {
                self.refuse_reloads -= 1;
                json!({ "notCreated": { "r": { "type": "serverFail" } } })
            }
            "x:Action/set" => {
                let warnings: serde_json::Map<_, _> = self
                    .warning
                    .iter()
                    .map(|w| (w.to_string(), json!(true)))
                    .collect();
                json!({ "created": { "r": { "warnings": warnings } } })
            }
            other => panic!("unexpected {other}"),
        })
    }
}

fn apply(stub: &mut Stub) -> (Result<(), String>, String) {
    let allow =
        allow_list(r#"[["192.0.2.1", "node one"], ["2001:db8::/64", "node one v6"]]"#).unwrap();
    let mut out = Vec::new();
    let result = run(stub, &allow, &mut out);
    (result, String::from_utf8(out).unwrap())
}

fn stub(have: &[&'static str], current: Value, refuse: bool) -> Stub {
    Stub {
        have: have.to_vec(),
        current,
        refuse,
        refuse_reloads: 0,
        warning: None,
        log: Vec::new(),
    }
}

const ALL: [&str; 4] = ["127.0.0.1", "::1", "192.0.2.1", "2001:db8::/64"];

fn wanted() -> Value {
    json!({ "clientIpSource": "xForwardedFor", "forwardedHops": 1 })
}

#[test]
fn everything_present_changes_nothing() {
    let mut s = stub(&ALL, wanted(), false);
    let (result, out) = apply(&mut s);
    assert_eq!(result, Ok(()));
    assert_eq!(out, "http: unchanged\n");
    assert_eq!(
        s.log,
        [
            "x:AllowedIp/query",
            "x:AllowedIp/get",
            "x:Http/get",
            "x:Action/set"
        ]
    );
}

#[test]
fn the_allow_list_is_written_before_the_header_source() {
    let mut s = stub(&["127.0.0.1"], json!({}), false);
    let (result, out) = apply(&mut s);
    assert_eq!(result, Ok(()));
    assert!(
        out.starts_with("http: allow-list created 3 entries\n"),
        "{out}"
    );
    let at = |m: &str| s.log.iter().position(|x| x == m).unwrap();
    assert!(at("x:AllowedIp/set") < at("x:Http/set"));
    assert_eq!(s.log.iter().filter(|m| *m == "x:Action/set").count(), 1);
    assert_eq!(s.log.last().unwrap(), "x:Action/set");
}

#[test]
fn a_refused_entry_leaves_the_header_source() {
    let mut s = stub(&[], json!({}), true);
    let (result, _) = apply(&mut s);
    assert_eq!(
        result.unwrap_err(),
        r#"http: allow-list not created: {"type":"invalid","properties":["address"]}; the header source is NOT changed"#
    );
    assert!(!s.log.iter().any(|m| m == "x:Http/set"));
}

#[test]
fn the_types_of_the_allow_list() {
    let config = "[collections.Domain]\nkey = \"name\"\n[singletons.Http]\n[collections.Account]\n[other.X]\n# [singletons.No]\n";
    assert_eq!(types(config), ["Domain", "Http", "Account"]);
}

#[test]
fn an_entry_the_server_spells_differently_is_there() {
    let mut s = stub(
        &[
            "127.0.0.1",
            "::1",
            "2001:db8::1/64",
            "192.0.2.7/24",
            "192.0.2.9",
        ],
        wanted(),
        false,
    );
    let allow = allow_list(
        r#"[["2001:DB8:0:0::1/64", "v6"], ["192.0.2.7/24", "net"], ["192.0.2.9/32", "one"]]"#,
    )
    .unwrap();
    let mut out = Vec::new();
    run(&mut s, &allow, &mut out).unwrap();
    assert_eq!(out, b"http: unchanged\n");
}

#[test]
fn a_refused_reload_is_made_up_for_by_the_next_run() {
    let mut s = stub(&ALL, wanted(), false);
    s.refuse_reloads = 1;
    let (result, _) = apply(&mut s);
    assert!(
        result
            .unwrap_err()
            .starts_with("http: ReloadSettings refused:")
    );
    s.log.clear();
    let (result, out) = apply(&mut s);
    assert_eq!(result, Ok(()));
    assert_eq!(out, "http: unchanged\n");
    assert_eq!(s.log.last().unwrap(), "x:Action/set");
    assert!(
        !s.log
            .iter()
            .any(|m| m.ends_with("AllowedIp/set") || m == "x:Http/set")
    );
}

#[test]
fn a_reload_that_lost_the_sign_in_provider_is_a_failure() {
    for (warning, fails) in [
        ("Directory: Network error: no answer", true),
        ("License: expired", false),
    ] {
        let mut s = stub(&ALL, wanted(), false);
        s.warning = Some(warning);
        let (result, _) = apply(&mut s);
        assert_eq!(result.is_err_and(|e| e.contains(warning)), fails);
    }
}
