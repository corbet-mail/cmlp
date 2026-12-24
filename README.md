# cmlp

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

The mail plan tool. Stalwart keeps almost all of its configuration in its
database as typed registry objects. The upstream `stalwart-cli` can export
that state (`snapshot`) and apply an idempotent plan (`apply`), but it cannot
tell you what drifted and it has no place for secrets. cmlp is the thin piece
around it: three offline commands that turn the registry into a diff-friendly
plan in git and back.

```
stalwart-cli snapshot ... | cmlp normalize -c cmlp.toml -o plan/     # server -> git
stalwart-cli snapshot ... | cmlp diff      -c cmlp.toml plan/        # drift report
cmlp render -c cmlp.toml plan/ --secrets-dir /run/secrets/mail | stalwart-cli apply --stdin   # git -> server
```

cmlp never talks to the server and never runs `stalwart-cli`. It reads
standard input or files and writes standard output or files, so it is tested
offline and needs no credentials of its own. A deploy job does the piping.

## Commands

### `cmlp normalize -c CONFIG -o PLAN_DIR [SNAPSHOT]`

Reads a `stalwart-cli snapshot` (NDJSON, from a file or standard input) and
writes one canonical JSON file per object type the config owns
(`PLAN_DIR/Account.json`, `Domain.json`, ...).

* Only types on the allow-list (see Config) are kept. Everything else is
  ignored and counted in the summary the command prints.
* Objects are keyed by their match key, sorted, and written with sorted
  fields, so a git diff shows real changes only.
* Server-generated ids (`#domain-b`) become references by key:
  `<ref:Domain:example.org>`. A reference to a type that is not on the
  allow-list is an error.
* Secrets never reach the plan. The server masks them (`****`) or the CLI
  omits them; either way they become `<secret:NAME>`. A secret value that
  does arrive in plaintext is replaced too.
* Volatile fields (usage counters, timestamps, server-set addresses) are
  dropped.

A plan file for a collection (`Domain.json`, abridged):

```json
{
  "object": "Domain",
  "matchOn": ["name"],
  "items": {
    "example.org": { "name": "example.org", "enable": true, "...": "..." }
  }
}
```

A DKIM signature carries a named secret instead of a key:

```json
"privateKey": { "@type": "Text", "secret": "<secret:dkim-example-org-v1-rsa-20260101>" }
```

### `cmlp diff -c CONFIG PLAN_DIR [SNAPSHOT]`

Normalizes a fresh snapshot the same way and compares it with the plan
directory. Output on synthetic data:

```
only in plan:   Account bob|example.net
only on server: Account carol|example.net
changed:        Authentication
  maxAppPasswords: plan=5 server=7
drift: 3 object(s)
```

Exit code `0` means no drift (the output is `no drift`), `1` means drift,
`2` means an error (unreadable input, broken plan, bad config). Only
placeholders are compared and printed, so a secret value can never show up
in the report. The reverse also holds: a changed secret value on the server
is invisible, because the server masks it.

### `cmlp render PLAN_DIR [-c CONFIG] [--secrets-dir DIR] [-o FILE]`

Writes the NDJSON that `stalwart-cli apply --stdin` expects.

* Objects come in layers so that references point backwards: domains before
  accounts, groups before their members.
* Collections are `upsert` with the `matchOn` from the plan; singletons are
  `update`. v0 never emits `reconcile`, `create` or `destroy`.
* `<secret:NAME>` is filled from the environment variable
  `CMLP_SECRET_<NAME>` (upper case, every other character `_`), or from a
  file called `NAME` in `--secrets-dir`. The environment wins.
* `-c CONFIG` (or `CMLP_CONFIG`, as for `diff`) leaves out a property that the config marks as only partly the plan's (`omit` below the top level, `omit_prefix`).
  Without a config, a plan directory that holds a `cmlp.toml` declaring partial ownership (`omit`, `omit_prefix`, `prefix`) is refused (exit 2): pass `-c`.
* If any referenced secret is missing, nothing is written and the exit code
  is `2`; the error names every missing secret.
* Output that contains secrets goes to standard output, or to the file named
  by `--output` (created with mode 0600). It is never printed to a terminal.

## Config

The allow-list is a TOML file (`examples/cmlp.toml` is a complete, synthetic
example):

```toml
[collections.Account]
match = ["name", "domainId"]   # fields that identify an object
omit = ["credentials"]         # dotted paths dropped from every object

[collections.DkimSignature]
match = ["selector", "domainId"]
secrets = { privateKey = "dkim-{domainId}-{selector}" }

[singletons.Metrics]           # one per server, applied with update
secrets = { "prometheus.authSecret" = "metrics-password" }
```

`{field}` in a secret name template inserts a match field, slugged
(`example.org` becomes `example-org`); `{key}` inserts the whole key.
`prefix = [...]` (collections only) makes the plan own part of a collection: only
the objects whose key starts with one of the prefixes. The rest are the product's
own seeded objects (Stalwart's default spam rules and tags, for example); they are
counted as ignored and are neither written to the plan nor compared by `diff`.
```toml
[collections.SpamRule]
match = ["name"]
prefix = ["OWN_"]
```
`omit` takes dotted paths, so it also leaves out one key of a map: `omit = ["services.caldav"]` on `SystemSettings` keeps that service out of the plan.
`omit_prefix = [...]` does the same for every key of a map whose name starts with a prefix: the entry is `"<dotted path of the map>.<prefix>"`, and the
prefix is the last part (at least one `.` is needed, both sides non-empty).
```toml
[collections.Role]
match = ["description"]
omit_prefix = ["enabledPermissions.davCal", "disabledPermissions.davCal"]   # the calendar plan owns the davCal* permissions of roles
```
These are for a property that another plan owns in part. `normalize` and `diff` ignore the gap on both sides, so the other plan's part is never drift
here. A map is written whole, so `render -c CONFIG` leaves such a property out of the output (and says so on standard error) instead of erasing the
other plan's part; without `-c` (and without a `cmlp.toml` in the plan directory) every property of the plan files is written.
`volatile = [...]` replaces the built-in list of server-set fields.
Secrets without a configured name still get a generated one, and the
`normalize` summary says how many.

## What it deliberately does not do

* No network and no process spawning. cmlp does not talk to Stalwart and does
  not run `stalwart-cli`.
* No secrets at rest. The plan holds names, never values; values are read at
  render time and exist only in the output you pipe.
* No pruning. Reconcile mode is not rendered in v0, so removing an object from
  the plan does not delete it on the server; `diff` reports it as
  "only on server" instead.
* No ownership of product defaults. Spam rules and similar seeded objects stay
  off the allow-list and are only counted; a collection that mixes seeded and
  own objects is owned by `prefix`, never whole.
* Things the registry cannot express (mailbox contents, per-account sieve
  scripts, actions such as reloading settings) are out of scope.

## Family

`cml` is mail, `p` is plan. cmlp sits next to its siblings: the deployer is
`nixmail`, which builds this package (see `flake.nix`) and runs the pipelines
above; private values (the real allow-list, the plan, secrets) live in
private repositories and stores, never here. This repository holds the tool,
synthetic fixtures and examples only.

## The drift tool: `cmlp-drift`

`tools/cmlp-drift` is shipped by the package as `bin/cmlp-drift`. It is the read-only drift report of a declared plan, run on a schedule next to `stalwart-cli`: one `stalwart-cli snapshot` of the types the allow-list (`cmlp.toml`) owns, then one offline `cmlp diff` of that snapshot against the plan directory. It never writes to the server. The exit code is cmlp's own: 0 no drift, 1 the server differs from the plan (report printed), 2 an error.

Environment: `STALWART_RECOVERY_ADMIN` (`user:password`; read from the environment, never from an argument) and `STALWART_URL` (the management API; both required). Paths, with the defaults the job image uses: `CMLP_CONFIG` (`/code/cmlp.toml`), `PLAN_DIR` (`/plan`), `CMLP_DRIFT_CA` (`/ca/ca.crt`, the CA bundle the TLS of the server is verified against), `CMLP_DRIFT_SNAPSHOT` (`/tmp/snapshot.ndjson`). It needs `stalwart-cli`, `cmlp`, `sed` and `tr` on `PATH`.

## Build and test

```
cargo build --release
cargo fmt --check && cargo clippy -- -D warnings && cargo test
nix build .#default      # runs the tests in the sandbox
```

## Releases

Each release on this forge (`https://git.corbet.ch/corbet-mail/cmlp/releases`) holds `SHA256SUMS` and these files: `cmlp-v<version>-x86_64-unknown-linux-musl`,
the tool as one static executable, `cmlp-drift-v<version>-x86_64-unknown-linux-musl` and `cmlp-http-apply-v<version>-x86_64-unknown-linux-musl`, the job programs as static executables (`jobs/`), and `cmlp-tools-v<version>.tar.gz`, the earlier scripts they replace, under `bin/`, until the deployment has switched. They are built only when a
release is dispatched (`ccid release`), and packagers fetch them by version and checksum; the scripts need python3 and bash where they run.

## License

LGPL-3.0-or-later. See `COPYING.LESSER` (the LGPL) and `COPYING` (the GPL it
builds on). Every source file carries an SPDX header.

## The HTTP settings applier: `cmlp-http-apply`

`tools/cmlp-http-apply` is shipped as `bin/cmlp-http-apply`. It declares which address Stalwart logs and bans for a web client (`Http.clientIpSource = xForwardedFor`, `Http.forwardedHops = 1`) and the allow-list of callers exempt from the ban (loopback plus the entries of `HTTP_ALLOW_EXTRA`). It writes the allow-list first, then the header source, updates only those fields, and ends every run with ReloadSettings, also one that changed nothing, so a reload refused before is made up for. Idempotent; prints `http: unchanged` or `http: updated`; exit 1 on any error. An entry is found again whatever the spelling of its address (the server writes IPv6 addresses in its own form; the earlier script then tried to create them again and failed on every later run).

| Variable | Meaning |
|---|---|
| `STALWART_URL` | base URL of the server, no default (the program appends `/jmap/`) |
| `STALWART_CA` | CA file to trust, default `/ca/ca.crt` |
| `STALWART_RECOVERY_ADMIN` | admin credential `user:password` |
| `HTTP_ALLOW_EXTRA` | JSON list of `[address-or-prefix, description]` exempt from the ban, `[]` for none |

Offline test: `tests/http-apply.test.py` (flake check `http-apply`).
