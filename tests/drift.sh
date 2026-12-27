#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only WITH LGPL-3.0-linking-exception
# Offline test of tools/cmlp-drift with stub stalwart-cli and cmlp on PATH.
# Usage: tests/drift.sh <path to tools/cmlp-drift>
set -euo pipefail
script=$1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin" "$work/plan"
cat > "$work/bin/stalwart-cli" <<'S'
echo "$@" > "$STUB_DIR/cli-args"
echo "$STALWART_USER:$STALWART_PASSWORD:$STALWART_URL" > "$STUB_DIR/cli-env"
: > "$STUB_DIR/snap.ndjson"
[ -z "${STUB_SNAPSHOT_FAIL:-}" ]
S
cat > "$work/bin/cmlp" <<'S'
echo "$@" > "$STUB_DIR/cmlp-args"
exit "${STUB_CMLP_RC:-0}"
S
# the shebang names the bash running this test (the sandbox has no /bin/bash or /usr/bin/env)
for f in "$work/bin/"*; do { echo "#!$BASH"; cat "$f"; } > "$f.new"; mv "$f.new" "$f"; done
chmod +x "$work/bin/"*
cat > "$work/cmlp.toml" <<'T'
[collections.Domain]
key = "name"
[singletons.Http]
[collections.Account]
T
: > "$work/empty.toml"

export PATH="$work/bin:$PATH" STUB_DIR="$work" HOME="$work"
export CMLP_CONFIG="$work/cmlp.toml" PLAN_DIR="$work/plan" CMLP_DRIFT_CA=/dev/null CMLP_DRIFT_SNAPSHOT="$work/snap.ndjson"
export STALWART_URL=https://stalwart.invalid:8443 STALWART_RECOVERY_ADMIN=admin:p:a:ss
fail() { echo "FAIL: $*" >&2; cat "$work/out" >&2 2>/dev/null; exit 1; }
run() { set +e; bash "$script" >"$work/out" 2>&1; rc=$?; set -e; }

run; [ "$rc" = 0 ] || fail "clean run rc=$rc"
grep -q "plan-drift: no drift" "$work/out" || fail "no-drift line"
grep -q -- "--output $work/snap.ndjson Domain Http Account" "$work/cli-args" || fail "types: $(cat "$work/cli-args")"
grep -q -- "--allow-unresolved Tenant,AcmeProvider,DnsServer,PublicKey" "$work/cli-args" || fail "allow-unresolved"
[ "$(cat "$work/cli-env")" = "admin:p:a:ss:https://stalwart.invalid:8443" ] || fail "credential split"
[ "$(cat "$work/cmlp-args")" = "diff -c $work/cmlp.toml $work/plan $work/snap.ndjson" ] || fail "cmlp args: $(cat "$work/cmlp-args")"
grep -q "p:a:ss" "$work/out" && fail "credential leaked to output"

STUB_CMLP_RC=1 run; [ "$rc" = 1 ] || fail "drift rc=$rc"; grep -q "DRIFT" "$work/out" || fail "drift message"
STUB_CMLP_RC=2 run; [ "$rc" = 2 ] || fail "error rc=$rc"; grep -q "error (cmlp exit 2)" "$work/out" || fail "error message"
STUB_SNAPSHOT_FAIL=1 run; [ "$rc" = 2 ] || fail "snapshot failure rc=$rc"
CMLP_CONFIG="$work/empty.toml" run; [ "$rc" = 2 ] || fail "no types rc=$rc"
(unset STALWART_URL; run; [ "$rc" != 0 ]) || fail "missing URL must fail"
(unset STALWART_RECOVERY_ADMIN; run; [ "$rc" != 0 ]) || fail "missing credential must fail"
echo "drift script: all cases passed"
