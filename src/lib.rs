// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! cmlp: the mail plan tool. It turns a `stalwart-cli snapshot` into a
//! canonical plan directory (`normalize`), compares a plan with a fresh
//! snapshot (`diff`) and renders a plan into the NDJSON that
//! `stalwart-cli apply --stdin` expects (`render`).
//!
//! The library never touches the network and never starts a process.

#![forbid(unsafe_code)]

pub mod config;
pub mod diff;
pub mod normalize;
pub mod plan;
pub mod render;

/// Prefix of the environment variables that carry secret values.
pub const SECRET_ENV_PREFIX: &str = "CMLP_SECRET_";

/// A secret or reference name is restricted to a safe alphabet, so it is
/// usable as a file name and as an environment variable suffix.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// Lowercase, every run of other characters becomes one `-`.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// The placeholder text for a secret name.
pub fn secret_placeholder(name: &str) -> String {
    format!("<secret:{name}>")
}

/// `Some(name)` when `s` is exactly one secret placeholder.
pub fn parse_secret(s: &str) -> Option<&str> {
    s.strip_prefix("<secret:")?
        .strip_suffix('>')
        .filter(|n| valid_name(n))
}

/// The reference text for an object of `ty` with match key `key`.
pub fn ref_text(ty: &str, key: &str) -> String {
    format!("<ref:{ty}:{key}>")
}

/// `Some((type, key))` when `s` is exactly one reference.
pub fn parse_ref(s: &str) -> Option<(&str, &str)> {
    s.strip_prefix("<ref:")?.strip_suffix('>')?.split_once(':')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_slugs() {
        assert!(valid_name("dkim-example-org-v1"));
        assert!(!valid_name("../x"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name(""));
        assert_eq!(slug("Example.ORG"), "example-org");
        assert_eq!(slug("a|b  c"), "a-b-c");
    }

    #[test]
    fn placeholders_roundtrip() {
        assert_eq!(parse_secret(&secret_placeholder("a-b")), Some("a-b"));
        assert_eq!(parse_secret("<secret:../x>"), None);
        assert_eq!(
            parse_ref(&ref_text("Domain", "example.org")),
            Some(("Domain", "example.org"))
        );
        assert_eq!(parse_ref("plain"), None);
    }
}
