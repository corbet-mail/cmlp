// SPDX-License-Identifier: LGPL-3.0-or-later
// Copyright (C) 2026 Julian Corbet

//! End to end on a synthetic snapshot: normalize -> render -> simulated
//! apply (the rendered NDJSON read back as a snapshot) -> diff.

use cmlp::{config::Config, diff, normalize::normalize, plan, render};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const SNAPSHOT: &str = include_str!("fixtures/snapshot.ndjson");
const CONFIG: &str = include_str!("../examples/cmlp.toml");

fn cfg() -> Config {
    Config::parse(CONFIG).unwrap()
}

fn secrets() -> render::Secrets {
    let env = HashMap::from([
        (render::env_name("metrics-password"), "dummy-1".to_string()),
        (
            render::env_name("dkim-example-org-v1-rsa-20260101"),
            "dummy-2".to_string(),
        ),
        (
            render::env_name("dkim-example-net-v1-rsa-20260101"),
            "dummy-3".to_string(),
        ),
    ]);
    render::Secrets { env, dir: None }
}

fn scratch(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn normalize_render_apply_diff_has_no_drift() {
    let (plan_a, summary) = normalize(SNAPSHOT, &cfg()).unwrap();
    assert_eq!(summary.owned["Account"], 3);
    assert_eq!(summary.owned["DkimSignature"], 2);
    assert_eq!(summary.ignored["SpamRule"], 2);
    assert_eq!(summary.ignored["Http"], 1);
    assert_eq!(summary.generated_secret_names, 0);

    // The plan survives a trip through the directory format.
    let dir = scratch("e2e-plan");
    plan::write_dir(&dir, &plan_a).unwrap();
    let plan_b = plan::read_dir(&dir).unwrap();
    assert_eq!(plan_a, plan_b);

    // Rendering fills the secrets; the plan itself never holds one.
    let rendered = render::render(&plan_b, &secrets()).unwrap();
    assert!(rendered.uses_secrets);
    let all: String = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| std::fs::read_to_string(e.unwrap().path()).unwrap())
        .collect();
    assert!(!all.contains("dummy-"));
    assert!(rendered.lines.iter().any(|l| l.contains("dummy-2")));

    // Simulated apply: the server now holds exactly what was rendered.
    let (applied, _) = normalize(&rendered.lines.join("\n"), &cfg()).unwrap();
    let drift = diff::diff(&plan_b, &applied);
    assert!(drift.is_empty(), "{}", diff::report(&drift));
}

#[test]
fn fixture_normalizes_with_expected_shape() {
    let (p, _) = normalize(SNAPSHOT, &cfg()).unwrap();
    let plan::Entry::Collection { items, .. } = &p["Account"] else {
        panic!()
    };
    let keys: Vec<_> = items.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "alice|example.org",
            "bob|example.net",
            "team-billing|example.org"
        ]
    );
    let alice = &items["alice|example.org"];
    assert_eq!(
        alice["memberGroupIds"],
        serde_json::json!({"<ref:Account:team-billing|example.org>": true})
    );
    assert!(alice.get("credentials").is_none());
    let plan::Entry::Collection { items, .. } = &p["Domain"] else {
        panic!()
    };
    assert!(items["example.org"].get("dnsZoneFile").is_none());
}

#[test]
fn binary_exit_codes_and_secret_handling() {
    let bin = env!("CARGO_BIN_EXE_cmlp");
    let root = scratch("cli");
    let cfg_path = root.join("cmlp.toml");
    let snap = root.join("snapshot.ndjson");
    let plan_dir = root.join("plan");
    std::fs::write(&cfg_path, CONFIG).unwrap();
    std::fs::write(&snap, SNAPSHOT).unwrap();

    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env_remove("CMLP_CONFIG")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let s = |p: &PathBuf| p.to_str().unwrap().to_string();

    let out = run(&[
        "normalize",
        "-c",
        &s(&cfg_path),
        "-o",
        &s(&plan_dir),
        &s(&snap),
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // No drift: exit 0.
    let out = run(&["diff", "-c", &s(&cfg_path), &s(&plan_dir), &s(&snap)]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "no drift\n");

    // Drift: exit 1.
    let changed = SNAPSHOT.replace("\"maxAppPasswords\":5", "\"maxAppPasswords\":7");
    let snap2 = root.join("snapshot2.ndjson");
    std::fs::write(&snap2, changed).unwrap();
    let out = run(&["diff", "-c", &s(&cfg_path), &s(&plan_dir), &s(&snap2)]);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("maxAppPasswords: plan=5 server=7"));

    // Error: exit 2 (unreadable snapshot, bad plan directory).
    let out = run(&[
        "diff",
        "-c",
        &s(&cfg_path),
        &s(&plan_dir),
        &s(&root.join("nope")),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(&[
        "diff",
        "-c",
        &s(&cfg_path),
        &s(&root.join("no-plan")),
        &s(&snap),
    ]);
    assert_eq!(out.status.code(), Some(2));

    // Render refuses without secrets and prints nothing.
    let out = run(&["render", &s(&plan_dir)]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("missing secrets"));

    // With a secrets directory it renders; the file only appears with --output.
    let sdir = root.join("secrets");
    std::fs::create_dir_all(&sdir).unwrap();
    for n in [
        "metrics-password",
        "dkim-example-org-v1-rsa-20260101",
        "dkim-example-net-v1-rsa-20260101",
    ] {
        std::fs::write(sdir.join(n), "dummy\n").unwrap();
    }
    let outfile = root.join("rendered.ndjson");
    let _ = std::fs::remove_file(&outfile);
    let out = run(&["render", &s(&plan_dir), "--secrets-dir", &s(&sdir)]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!outfile.exists());
    assert!(String::from_utf8_lossy(&out.stdout).contains("\"secret\":\"dummy\""));
    let out = run(&[
        "render",
        &s(&plan_dir),
        "--secrets-dir",
        &s(&sdir),
        "-o",
        &s(&outfile),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    assert!(std::fs::read_to_string(&outfile).unwrap().contains("dummy"));
}

#[test]
fn render_with_a_config_leaves_out_a_property_another_plan_owns_part_of() {
    let bin = env!("CARGO_BIN_EXE_cmlp");
    let root = scratch("render-partial");
    let snap = root.join("snapshot.ndjson");
    let plan_dir = root.join("plan");
    std::fs::write(&snap, SNAPSHOT).unwrap();
    let cfg_path = root.join("cmlp.toml");
    std::fs::write(&cfg_path, CONFIG).unwrap();
    let run = |args: &[&str]| {
        Command::new(bin)
            .args(args)
            .env_remove("CMLP_CONFIG")
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let path = |p: &PathBuf| p.to_str().unwrap().to_string();
    let out = run(&[
        "normalize",
        "-c",
        &path(&cfg_path),
        "-o",
        &path(&plan_dir),
        &path(&snap),
    ]);
    assert_eq!(out.status.code(), Some(0));

    // Another plan owns mailExchangers.0: this plan's config says so, and render then does not write the property.
    let partial = root.join("partial.toml");
    std::fs::write(
        &partial,
        CONFIG.replace(
            "[singletons.SystemSettings]\n",
            "[singletons.SystemSettings]\nomit = [\"mailExchangers.0\"]\n",
        ),
    )
    .unwrap();
    let sdir = root.join("secrets");
    std::fs::create_dir_all(&sdir).unwrap();
    for n in [
        "metrics-password",
        "dkim-example-org-v1-rsa-20260101",
        "dkim-example-net-v1-rsa-20260101",
    ] {
        std::fs::write(sdir.join(n), "dummy\n").unwrap();
    }
    let plain = run(&["render", &path(&plan_dir), "--secrets-dir", &path(&sdir)]);
    assert!(String::from_utf8_lossy(&plain.stdout).contains("mailExchangers"));
    let cut = run(&[
        "render",
        &path(&plan_dir),
        "-c",
        &path(&partial),
        "--secrets-dir",
        &path(&sdir),
    ]);
    assert_eq!(
        cut.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cut.stderr)
    );
    let text = String::from_utf8_lossy(&cut.stdout);
    assert!(!text.contains("mailExchangers") && text.contains("defaultHostname"));
    assert!(String::from_utf8_lossy(&cut.stderr)
        .contains("SystemSettings: not written, another plan owns part of: mailExchangers"));
}
