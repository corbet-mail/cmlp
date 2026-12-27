// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! `cmlp-http-apply`: declares the client address settings of a Stalwart server (see `cmlp_jobs::http`).
//!
//! Environment: `STALWART_URL`, `STALWART_RECOVERY_ADMIN` (`user:password`), `HTTP_ALLOW_EXTRA` (a JSON list of
//! `[address-or-prefix, description]`), `STALWART_CA` (default `/ca/ca.crt`). Prints `http: unchanged` or
//! `http: updated`; exit code 1 on any error.

#![forbid(unsafe_code)]

use cmll::{Call, Client, Login, Secret};
use cmlp_jobs::http::{Server, allow_list, run};
use serde_json::Value;
use std::process::ExitCode;
use std::time::Duration;

/// Below the 30 seconds after which the mail server gives up on a sign-in provider that is away and goes on without
/// it: a reload that is given up before that leaves the running settings as they were.
const TIMEOUT: Duration = Duration::from_secs(20);

struct Live(Client);

impl Server for Live {
    fn call(&mut self, method: &str, args: Value) -> Result<Value, String> {
        const USING: [&str; 2] = [cmll::capability::CORE, cmll::capability::STALWART];
        let failed = |e: cmll::Error| match e {
            cmll::Error::Method(m) => format!(
                "http: {method} failed: {} {}",
                m.kind,
                m.description().unwrap_or_default()
            ),
            other => format!("http: {method} failed: {other}"),
        };
        let mut answers = self
            .0
            .call(&USING, &[Call::new(method, args, "0")])
            .map_err(failed)?;
        answers.swap_remove(0).into_result().map_err(failed)
    }
}

fn var(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("http: {name} is not set"))
}

fn apply() -> Result<(), String> {
    let base = var("STALWART_URL")?.trim_end_matches('/').to_owned();
    let allow = allow_list(&var("HTTP_ALLOW_EXTRA")?)?;
    let admin = var("STALWART_RECOVERY_ADMIN")?;
    if admin.is_empty() {
        return Err("http: the admin credential is empty".into());
    }
    let (user, password) = admin.split_once(':').unwrap_or((&admin, ""));
    // The server names its public address in the session; the requests stay on the one given here.
    let mut login = Login::basic(
        &format!("{base}/.well-known/jmap"),
        user,
        Secret::new(password),
    )
    .keep_origin()
    .timeout(TIMEOUT)
    .retry(0, Duration::ZERO);
    let path = std::env::var("STALWART_CA").unwrap_or_else(|_| "/ca/ca.crt".into());
    if !path.is_empty() {
        let pem = std::fs::read(&path)
            .map_err(|e| format!("http: cannot read the CA file {path}: {}", e.kind()))?;
        login = login.ca_pem(pem);
    }
    let client = Client::connect(&login).map_err(|e| format!("http: cannot sign in: {e}"))?;
    run(&mut Live(client), &allow, &mut std::io::stdout())
}

fn main() -> ExitCode {
    match apply() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
