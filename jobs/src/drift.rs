// SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
// Copyright (C) 2026 Julian Corbet

//! Which types the drift report snapshots.

/// The types the allow-list owns: its `[collections.X]` and `[singletons.X]` lines, in their order.
pub fn types(config: &str) -> Vec<&str> {
    config
        .split('\n')
        .filter_map(|line| {
            let table = line.strip_prefix('[')?.strip_suffix(']')?;
            let name = table
                .strip_prefix("collections.")
                .or_else(|| table.strip_prefix("singletons."))?;
            let plain = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric());
            plain.then_some(name)
        })
        .collect()
}
