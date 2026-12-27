// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use cmlp::{config::Config, diff, normalize, plan, render, SECRET_ENV_PREFIX};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Mail plan tool: keeps Stalwart's registry state declared in git.
///
/// cmlp never talks to the server and never runs stalwart-cli; pipe the CLI
/// through it: `stalwart-cli snapshot ... | cmlp diff plan/` and
/// `cmlp render plan/ | stalwart-cli apply --stdin`.
#[derive(Parser)]
#[command(name = "cmlp", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a canonical plan directory from a `stalwart-cli snapshot`.
    Normalize {
        /// Allow-list config (TOML).
        #[arg(short, long, env = "CMLP_CONFIG")]
        config: PathBuf,
        /// Plan directory to write.
        #[arg(short, long)]
        out: PathBuf,
        /// Snapshot NDJSON file; standard input when omitted or `-`.
        snapshot: Option<PathBuf>,
    },
    /// Report drift between a plan directory and a snapshot.
    /// Exit code 0 = no drift, 1 = drift, 2 = error.
    Diff {
        /// Allow-list config (TOML).
        #[arg(short, long, env = "CMLP_CONFIG")]
        config: PathBuf,
        /// Plan directory.
        plan: PathBuf,
        /// Snapshot NDJSON file; standard input when omitted or `-`.
        snapshot: Option<PathBuf>,
    },
    /// Render a plan directory as NDJSON for `stalwart-cli apply --stdin`.
    ///
    /// Secrets come from CMLP_SECRET_<NAME> variables or from files named
    /// <NAME> in --secrets-dir. Output with secrets goes to a file only when
    /// --output is given, and is never printed to a terminal.
    Render {
        /// Plan directory.
        plan: PathBuf,
        /// Allow-list config (TOML). A property that the plan holds only in part (an `omit` path below the top
        /// level, an `omit_prefix`) is left out: another plan owns the rest, and a property is written whole.
        /// Required when PLAN_DIR holds a cmlp.toml that declares partial ownership (`omit`, `omit_prefix`,
        /// `prefix`): without the config those properties would be written from a plan that is only part of them.
        #[arg(short, long, env = "CMLP_CONFIG")]
        config: Option<PathBuf>,
        /// Directory of secret files, one file per secret name.
        #[arg(long)]
        secrets_dir: Option<PathBuf>,
        /// Write the NDJSON to this file (mode 0600) instead of stdout.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("cmlp: {e}");
            ExitCode::from(2)
        }
    }
}

fn read_input(path: &Option<PathBuf>) -> Result<String, String> {
    let mut text = String::new();
    match path {
        Some(p) if p != Path::new("-") => {
            text = std::fs::read_to_string(p)
                .map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        }
        _ => {
            std::io::stdin()
                .read_to_string(&mut text)
                .map_err(|e| format!("cannot read standard input: {e}"))?;
        }
    }
    Ok(text)
}

fn run(cli: Cli) -> Result<u8, String> {
    match cli.cmd {
        Cmd::Normalize {
            config,
            out,
            snapshot,
        } => {
            let cfg = Config::load(&config)?;
            let (p, summary) = normalize::normalize(&read_input(&snapshot)?, &cfg)?;
            plan::write_dir(&out, &p)?;
            let owned: usize = summary.owned.values().sum();
            let ignored: usize = summary.ignored.values().sum();
            println!(
                "owned: {owned} object(s) in {} type(s)",
                summary.owned.len()
            );
            for (ty, n) in &summary.owned {
                println!("  {ty}: {n}");
            }
            println!(
                "ignored: {ignored} object(s) in {} type(s)",
                summary.ignored.len()
            );
            for (ty, n) in &summary.ignored {
                println!("  {ty}: {n}");
            }
            if summary.generated_secret_names > 0 {
                println!(
                    "note: {} secret(s) had no configured name; add them under `secrets` in the config",
                    summary.generated_secret_names
                );
            }
            Ok(0)
        }
        Cmd::Diff {
            config,
            plan: dir,
            snapshot,
        } => {
            let cfg = Config::load(&config)?;
            let want = plan::read_dir(&dir)?;
            let (have, _) = normalize::normalize(&read_input(&snapshot)?, &cfg)?;
            let drift = diff::diff(&want, &have);
            print!("{}", diff::report(&drift));
            Ok(u8::from(!drift.is_empty()))
        }
        Cmd::Render {
            plan: dir,
            config,
            secrets_dir,
            output,
        } => {
            let mut want = plan::read_dir(&dir)?;
            if config.is_none() {
                // The plan directory may carry its own allow-list (the deploy ConfigMaps put cmlp.toml beside the plan files).
                let beside = dir.join("cmlp.toml");
                if beside.is_file() {
                    let cfg = Config::load(&beside)?;
                    if let Some(what) = cfg.partial_ownership() {
                        return Err(format!(
                            "{} declares partial ownership ({what}): render needs it as -c (or CMLP_CONFIG), or the plan is written as if it were the whole",
                            beside.display()
                        ));
                    }
                }
            }
            if let Some(path) = config {
                let (whole, notes) = render::without_partial(&want, &Config::load(&path)?);
                for n in notes {
                    eprintln!("cmlp: {n}");
                }
                want = whole;
            }
            let secrets = render::Secrets {
                env: std::env::vars()
                    .filter(|(k, _)| k.starts_with(SECRET_ENV_PREFIX))
                    .collect(),
                dir: secrets_dir,
            };
            let r = render::render(&want, &secrets)?;
            let mut text = r.lines.join("\n");
            text.push('\n');
            match output {
                Some(path) => write_private(&path, &text)?,
                None => {
                    if r.uses_secrets && std::io::stdout().is_terminal() {
                        return Err("refusing to print secrets to a terminal; pipe the output or use --output".into());
                    }
                    std::io::stdout()
                        .write_all(text.as_bytes())
                        .map_err(|e| e.to_string())?;
                }
            }
            eprintln!(
                "rendered {} line(s): {} upsert, {} update",
                r.lines.len(),
                r.upserts,
                r.updates
            );
            Ok(0)
        }
    }
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    f.write_all(text.as_bytes()).map_err(|e| e.to_string())
}
