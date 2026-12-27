// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! Declares which address Stalwart logs, counts and bans for a web (HTTP/JMAP) client: the right-most entry of
//! `X-Forwarded-For` (`Http.clientIpSource = xForwardedFor`, `Http.forwardedHops = 1`), and the callers exempt
//! from the ban. Order: the allow-list first, then the header source; a run that cannot write the allow-list
//! stops before it touches the header setting. A change takes effect only after `ReloadSettings`, which ends
//! every run, also one that changed nothing: a reload refused before is made up for by the next run.

use serde_json::{Map, Value, json};
use std::io::Write;
use std::net::IpAddr;

const SOURCE: &str = "xForwardedFor";
const HOPS: f64 = 1.0;

pub trait Server {
    /// One method call; an error answer of the server is an error with its `http:` line.
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String>;
}

/// The callers exempt from the ban: loopback, then `extra`, a JSON list of `[address-or-prefix, description]`.
pub fn allow_list(extra: &str) -> Result<Vec<(Value, Value)>, String> {
    let extra: Vec<(Value, Value)> = serde_json::from_str(extra).map_err(|e| {
        format!("http: HTTP_ALLOW_EXTRA is not a JSON list of [address, description]: {e}")
    })?;
    let loopback = [
        (
            "127.0.0.1",
            "loopback: in-cluster appliers and drift report",
        ),
        ("::1", "loopback"),
    ];
    Ok(loopback
        .into_iter()
        .map(|(a, why)| (a.into(), why.into()))
        .chain(extra)
        .collect())
}

/// An address or prefix as the server writes it (`2001:DB8:0::1/64` is kept as `2001:db8::1/64`), so that an
/// entry already there is found whatever its spelling: also a prefix of the full length, which means the address
/// alone. Anything else stays as it is.
fn spelled(value: &Value) -> Value {
    let Some(text) = value.as_str() else {
        return value.clone();
    };
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    match (address.parse::<IpAddr>(), prefix) {
        (Ok(address), Some(prefix)) => {
            let full = if address.is_ipv4() { "32" } else { "128" };
            if prefix == full {
                address.to_string().into()
            } else {
                format!("{address}/{prefix}").into()
            }
        }
        (Ok(address), None) => address.to_string().into(),
        (Err(_), _) => value.clone(),
    }
}

fn reload(server: &mut impl Server) -> Result<(), String> {
    let answer = server.call(
        "x:Action/set",
        json!({ "create": { "r": { "@type": "ReloadSettings" } } }),
    )?;
    if let Some(done) = answer["created"].get("r") {
        // A sign-in provider that is away does not stop a reload: it goes through, and until the next one nobody
        // can sign in with that provider.
        let warnings = done["warnings"].as_object();
        let lost = warnings.and_then(|w| w.keys().find(|k| k.starts_with("Directory:")));
        return lost.map_or(Ok(()), |w| {
            Err(format!(
                "http: reloaded without the sign-in provider, run again when it answers: {w}"
            ))
        });
    }
    Err(format!(
        "http: ReloadSettings refused: {}",
        answer["notCreated"]["r"]
    ))
}

fn list<'a>(answer: &'a Value, key: &str) -> Result<&'a Vec<Value>, String> {
    answer[key]
        .as_array()
        .ok_or_else(|| format!("http: an answer lacks `{key}`"))
}

pub fn run(
    server: &mut impl Server,
    allow: &[(Value, Value)],
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut say = |line: String| writeln!(out, "{line}").map_err(|e| format!("http: {e}"));
    let found = server.call("x:AllowedIp/query", json!({}))?;
    let ids = list(&found, "ids")?;
    let mut have = Vec::new();
    if !ids.is_empty() {
        let got = server.call("x:AllowedIp/get", json!({ "ids": ids }))?;
        have = list(&got, "list")?
            .iter()
            .map(|r| spelled(&r["address"]))
            .collect();
    }
    let missing: Vec<_> = allow
        .iter()
        .filter(|(a, _)| !have.contains(&spelled(a)))
        .collect();
    if !missing.is_empty() {
        let create: Map<String, Value> = missing
            .iter()
            .enumerate()
            .map(|(n, (address, why))| {
                (
                    format!("a{n}"),
                    json!({ "address": address, "reason": why }),
                )
            })
            .collect();
        let answer = server.call("x:AllowedIp/set", json!({ "create": create }))?;
        if let Some(error) = answer["notCreated"]
            .as_object()
            .and_then(|o| o.values().next())
        {
            return Err(format!(
                "http: allow-list not created: {error}; the header source is NOT changed"
            ));
        }
        let entries = if missing.len() == 1 { "y" } else { "ies" };
        say(format!(
            "http: allow-list created {} entr{entries}",
            missing.len()
        ))?;
    }
    let got = server.call("x:Http/get", json!({ "ids": ["singleton"] }))?;
    let Some(current) = list(&got, "list")?.first() else {
        return Err("http: the singleton x:Http does not exist".into());
    };
    if current["clientIpSource"] == SOURCE && current["forwardedHops"].as_f64() == Some(HOPS) {
        reload(server)?;
        return say("http: unchanged".into());
    }
    let answer = server.call(
        "x:Http/set",
        json!({ "update": { "singleton": { "clientIpSource": SOURCE, "forwardedHops": 1 } } }),
    )?;
    if answer["updated"].get("singleton").is_none() {
        return Err(format!(
            "http: not updated: {}",
            answer["notUpdated"]["singleton"]
        ));
    }
    reload(server)?;
    say("http: updated (clientIpSource xForwardedFor, forwardedHops 1)".into())
}
