// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! `cmlp-drift` with stub `stalwart-cli` and `cmlp` programs on `PATH` (one test: a stub is written, then run).

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

fn stub(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn every_outcome_of_the_drift_report() {
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("drift-{}", std::process::id()));
    let at = |name: &str| work.join(name).to_str().unwrap().to_owned();
    std::fs::create_dir_all(&work).unwrap();
    stub(
        &work,
        "stalwart-cli",
        r#"echo "$@" > "$STUB_DIR/cli-args"
echo "$STALWART_USER|$STALWART_PASSWORD|$STALWART_URL|${STALWART_RECOVERY_ADMIN-unset}" > "$STUB_DIR/cli-env"
exit "${STUB_CLI_RC:-0}""#,
    );
    stub(
        &work,
        "cmlp",
        r#"echo "$@" > "$STUB_DIR/cmlp-args"
exit "${STUB_CMLP_RC:-0}""#,
    );
    std::fs::write(
        at("cmlp.toml"),
        "[collections.Domain]\nkey = \"name\"\n[singletons.Http]\n[collections.Account]\n",
    )
    .unwrap();
    std::fs::write(at("empty.toml"), "").unwrap();

    let run = |change: &[(&str, &str)]| -> Output {
        let path = format!("{}:{}", work.display(), std::env::var("PATH").unwrap());
        Command::new(env!("CARGO_BIN_EXE_cmlp-drift"))
            .env_clear()
            .env("PATH", path)
            .env("STUB_DIR", &work)
            .env("STALWART_URL", "https://mail.example.invalid:8443")
            .env("STALWART_RECOVERY_ADMIN", "admin:p:a:ss")
            .env("CMLP_CONFIG", at("cmlp.toml"))
            .env("PLAN_DIR", at("plan"))
            .env("CMLP_DRIFT_SNAPSHOT", at("snap"))
            .envs(change.iter().copied())
            .output()
            .unwrap()
    };
    let text = |o: &Output| {
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    };
    let check = |change: &[(&str, &str)], code: i32, line: &str| {
        let out = run(change);
        assert_eq!(out.status.code(), Some(code), "{}", text(&out));
        assert!(text(&out).contains(line), "{}", text(&out));
        assert!(!text(&out).contains("p:a:ss"));
    };

    check(&[], 0, "plan-drift: no drift");
    let read = |name: &str| std::fs::read_to_string(at(name)).unwrap();
    assert_eq!(
        read("cli-args"),
        format!(
            "snapshot --quiet --allow-unresolved Tenant,AcmeProvider,DnsServer,PublicKey --output {} Domain Http Account\n",
            at("snap")
        )
    );
    assert_eq!(
        read("cli-env"),
        "admin|p:a:ss|https://mail.example.invalid:8443|unset\n"
    );
    assert_eq!(
        read("cmlp-args"),
        format!(
            "diff -c {} {} {}\n",
            at("cmlp.toml"),
            at("plan"),
            at("snap")
        )
    );
    check(&[("STUB_CMLP_RC", "1")], 1, "plan-drift: DRIFT:");
    check(&[("STUB_CMLP_RC", "2")], 2, "error (cmlp exit 2)");
    check(
        &[("STUB_CLI_RC", "1")],
        2,
        "the snapshot of the server failed",
    );
    check(&[("CMLP_CONFIG", &at("empty.toml"))], 2, "names no type");
    check(&[("STALWART_URL", "")], 1, "STALWART_URL");
    check(
        &[("STALWART_RECOVERY_ADMIN", "")],
        1,
        "STALWART_RECOVERY_ADMIN",
    );
    std::fs::remove_dir_all(&work).unwrap();
}
