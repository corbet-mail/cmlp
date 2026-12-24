// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! Declares which address Stalwart logs, counts and bans for a web (HTTP/JMAP) client: the right-most entry of
//! `X-Forwarded-For` (`Http.clientIpSource = xForwardedFor`, `Http.forwardedHops = 1`), and the callers exempt
//! from the ban. Order: the allow-list first, then the header source; a run that cannot write the allow-list
//! stops before it touches the header setting. A change takes effect only after `ReloadSettings`.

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
/// entry already there is found whatever its spelling. Anything else stays as it is.
fn spelled(value: &Value) -> Value {
    let Some(text) = value.as_str() else {
        return value.clone();
    };
    let (address, prefix) = match text.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (text, None),
    };
    match (address.parse::<IpAddr>(), prefix) {
        (Ok(address), Some(prefix)) => format!("{address}/{prefix}").into(),
        (Ok(address), None) => address.to_string().into(),
        (Err(_), _) => value.clone(),
    }
}

/// A value of a refusal as the message shows it: text as it is, nothing for a missing one.
fn shown(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Array(a) => format!(
            "[{}]",
            a.iter()
                .map(|v| format!("'{}'", shown(v)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => other.to_string(),
    }
}

fn kind(error: &Value) -> String {
    match &error["type"] {
        Value::Null => "None".into(),
        other => shown(other),
    }
}

fn reload(server: &mut impl Server) -> Result<(), String> {
    let answer = server.call(
        "x:Action/set",
        json!({ "create": { "r": { "@type": "ReloadSettings" } } }),
    )?;
    if answer["created"].get("r").is_some() {
        return Ok(());
    }
    let error = &answer["notCreated"]["r"];
    Err(format!(
        "http: ReloadSettings refused: {} {}",
        kind(error),
        shown(&error["description"])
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
                "http: allow-list not created: {} {} {}; the header source is NOT changed",
                kind(error),
                shown(&error["description"]),
                shown(&error["properties"])
            ));
        }
        let entries = if missing.len() == 1 { "y" } else { "ies" };
        say(format!(
            "http: allow-list created {} entr{entries}",
            missing.len()
        ))?;
        reload(server)?;
    }
    let got = server.call("x:Http/get", json!({ "ids": ["singleton"] }))?;
    let Some(current) = list(&got, "list")?.first() else {
        return Err("http: the singleton x:Http does not exist".into());
    };
    if current["clientIpSource"] == SOURCE && current["forwardedHops"].as_f64() == Some(HOPS) {
        return say("http: unchanged".into());
    }
    let answer = server.call(
        "x:Http/set",
        json!({ "update": { "singleton": { "clientIpSource": SOURCE, "forwardedHops": 1 } } }),
    )?;
    if answer["updated"].get("singleton").is_none() {
        let error = &answer["notUpdated"]["singleton"];
        return Err(format!(
            "http: not updated: {} {} {}",
            kind(error),
            shown(&error["description"]),
            shown(&error["properties"])
        ));
    }
    reload(server)?;
    say("http: updated (clientIpSource xForwardedFor, forwardedHops 1)".into())
}
