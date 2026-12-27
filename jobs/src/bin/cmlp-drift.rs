// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! `cmlp-drift`: the drift report of the declared mail plan. READ ONLY: one `stalwart-cli snapshot` of the types
//! the allow-list owns, then one offline `cmlp diff` of that snapshot against the plan. Both programs are taken
//! from `PATH`.
//!
//! Environment: `STALWART_RECOVERY_ADMIN` (`user:password`) and `STALWART_URL`, both required; `CMLP_CONFIG`
//! (`/code/cmlp.toml`), `PLAN_DIR` (`/plan`), `CMLP_DRIFT_CA` (`/ca/ca.crt`), `CMLP_DRIFT_SNAPSHOT`
//! (`/tmp/snapshot.ndjson`).
//!
//! Exit code: 0 no drift, 1 the server differs from the plan, 2 an error.

#![forbid(unsafe_code)]

use cmlp_jobs::drift::types;
use std::ffi::OsString;
use std::os::unix::process::ExitStatusExt;
use std::process::{Command, ExitCode, ExitStatus};

fn var(name: &str, or: &str) -> OsString {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| or.into())
}

/// The exit code a shell would report for the program.
fn code(status: std::io::Result<ExitStatus>) -> u8 {
    match status {
        Ok(status) => status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0)) as u8,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 127,
        Err(_) => 126,
    }
}

fn report() -> Result<u8, String> {
    let required = |name: &str, what: &str| match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => Err((1, format!("plan-drift: {name}: {what}"))),
    };
    let admin = required("STALWART_RECOVERY_ADMIN", "the admin credential is not set");
    let url = required(
        "STALWART_URL",
        "the management API URL of the server is not set",
    );
    let (admin, url) = match (admin, url) {
        (Ok(admin), Ok(url)) => (admin, url),
        (Err((_, e)), _) | (_, Err((_, e))) => return Err(e),
    };
    let (user, password) = admin.split_once(':').unwrap_or((&admin, &admin));

    let config = var("CMLP_CONFIG", "/code/cmlp.toml");
    let plan = var("PLAN_DIR", "/plan");
    let shown = config.to_string_lossy().into_owned();
    let text = match std::fs::read(&config) {
        Ok(text) => String::from_utf8_lossy(&text).into_owned(),
        Err(e) => {
            eprintln!("plan-drift: cannot read {shown}: {}", e.kind());
            return Ok(2);
        }
    };
    let types = types(&text);
    if types.is_empty() {
        eprintln!("plan-drift: {shown} names no type");
        return Ok(2);
    }

    let snapshot = var("CMLP_DRIFT_SNAPSHOT", "/tmp/snapshot.ndjson");
    let child = |program: &str| {
        let mut command = Command::new(program);
        command
            .env("STALWART_URL", &url)
            .env("STALWART_USER", user)
            .env("STALWART_PASSWORD", password)
            .env_remove("STALWART_RECOVERY_ADMIN")
            .env("SSL_CERT_FILE", var("CMLP_DRIFT_CA", "/ca/ca.crt"))
            .env("HOME", "/tmp");
        command
    };
    // The owned types point at types the plan does not own; the CLI refuses a snapshot with such a dangling
    // reference unless the type is named here, and drops the reference.
    let taken = code(
        child("stalwart-cli")
            .args(["snapshot", "--quiet", "--allow-unresolved"])
            .args(["Tenant,AcmeProvider,DnsServer,PublicKey", "--output"])
            .arg(&snapshot)
            .args(&types)
            .status(),
    );
    if taken != 0 {
        eprintln!("plan-drift: the snapshot of the server failed");
        return Ok(2);
    }

    let rc = code(
        child("cmlp")
            .args(["diff", "-c"])
            .args([&config, &plan, &snapshot])
            .status(),
    );
    match rc {
        0 => println!("plan-drift: no drift"),
        1 => eprintln!(
            "plan-drift: DRIFT: the server differs from the plan in git (report above); the plan is the declaration, the server is what runs"
        ),
        _ => eprintln!("plan-drift: error (cmlp exit {rc})"),
    }
    Ok(rc)
}

fn main() -> ExitCode {
    match report() {
        Ok(rc) => ExitCode::from(rc),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
