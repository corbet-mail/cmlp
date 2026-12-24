#!/usr/bin/env python3
"""Compares tools/cmlp-drift and tools/cmlp-http-apply with the Rust programs of the same names: the first against
stub `stalwart-cli` and `cmlp` programs, the second against a local fake server (requests, output, exit code).
Needs python3, bash, openssl and `cargo build`. Run from the repository: python3 equivalence/run.py"""

import copy
import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from fake import Compare, Fake, certificate  # noqa: E402

compare = Compare(os.path.dirname(here))
tmp = compare.tmp
ADMIN = "admin:pa:ss word"


def commands(name, interpreter):
    rust = compare.programs(name)["rust"]
    return {"python": [*interpreter, os.path.join(compare.repo, "tools", name)], "rust": rust}


# --- the drift report
stubs = os.path.join(tmp, "bin")
os.makedirs(stubs)
for name, body in (("stalwart-cli", '''printf '%s\\n' "$@" > "$STUB_DIR/cli-args"
printf '%s\\n' "$STALWART_USER" "$STALWART_PASSWORD" "$STALWART_URL" "$SSL_CERT_FILE" "$HOME" "${STALWART_RECOVERY_ADMIN-unset}" > "$STUB_DIR/cli-env"
echo cli-says
exit "${STUB_CLI_RC:-0}"'''), ("cmlp", '''printf '%s\\n' "$@" > "$STUB_DIR/cmlp-args"
echo report
[ -z "${STUB_CMLP_KILL:-}" ] || kill -9 $$
exit "${STUB_CMLP_RC:-0}"''')):
    with open(os.path.join(stubs, name), "w") as f:
        f.write("#!/bin/sh\n" + body + "\n")
    os.chmod(os.path.join(stubs, name), 0o755)
with open(tmp + "/cmlp.toml", "w") as f:
    f.write('[collections.Domain]\nkey = "name"\n[singletons.Http]\n[collections.Account]\n[other.No]\n')
open(tmp + "/empty.toml", "w").close()
only_cli = os.path.join(tmp, "only-cli")
os.makedirs(only_cli)
os.symlink(stubs + "/stalwart-cli", only_cli + "/stalwart-cli")


def drift(name, env=None, drop=(), expect_code=0, errors="same", path=None, runs=1):
    results = {}
    for which, command in commands("cmlp-drift", ["bash"]).items():
        log = os.path.join(tmp, "log-" + which)
        os.makedirs(log, exist_ok=True)
        for f in os.listdir(log):
            os.remove(os.path.join(log, f))
        e = {"STUB_DIR": log, "PATH": path or stubs + ":" + os.environ["PATH"], "STALWART_URL": "https://mail.example.invalid:8443", "STALWART_RECOVERY_ADMIN": ADMIN,
             "CMLP_CONFIG": tmp + "/cmlp.toml", "PLAN_DIR": tmp + "/plan dir", "CMLP_DRIFT_SNAPSHOT": tmp + "/snap.ndjson"}
        e.update(env or {})
        for k in drop:
            del e[k]
        out = [compare.run(command, e) for _ in range(runs)]
        results[which] = (out, {f: open(os.path.join(log, f)).read() for f in sorted(os.listdir(log))})
    (py, py_log), (rs, rs_log) = results["python"], results["rust"]
    problems = []
    for (pc, po, pe), (rc, ro, re_) in zip(py, rs):
        if pc != rc:
            problems.append(f"exit {pc} shell, {rc} rust: {pe!r} {re_!r}")
        if po != ro:
            problems.append(f"stdout {po!r} shell, {ro!r} rust")
        if errors == "same" and pe != re_ or errors == "any" and bool(pe) != bool(re_):
            problems.append(f"stderr {pe!r} shell, {re_!r} rust")
        if "pa:ss" in ro + re_:
            problems.append("a secret is printed")
    if py_log != rs_log:
        problems.append(f"programs called differently:\n      sh {py_log}\n      rs {rs_log}")
    if py[-1][0] != expect_code:
        problems.append(f"expected exit {expect_code}, the script gave {py[-1][0]}: {py[-1][2]!r}")
    compare.report("drift: " + name, problems)


drift("no drift", runs=2)
drift("drift", {"STUB_CMLP_RC": "1"}, expect_code=1)
drift("error of cmlp", {"STUB_CMLP_RC": "2"}, expect_code=2)
drift("another code of cmlp", {"STUB_CMLP_RC": "7"}, expect_code=7)
drift("cmlp killed", {"STUB_CMLP_KILL": "1"}, expect_code=137, errors="any")
drift("cmlp missing", path=only_cli + ":/usr/bin:/bin", expect_code=127, errors="any")
drift("the snapshot fails", {"STUB_CLI_RC": "1"}, expect_code=2)
drift("another CA", {"CMLP_DRIFT_CA": "/somewhere/ca.crt"})
drift("a password without a colon", {"STALWART_RECOVERY_ADMIN": "token"})
drift("no types", {"CMLP_CONFIG": tmp + "/empty.toml"}, expect_code=2)
drift("no allow-list file", {"CMLP_CONFIG": tmp + "/nothing.toml"}, expect_code=2, errors="any")
for variable in ("STALWART_URL", "STALWART_RECOVERY_ADMIN"):
    drift(f"{variable} unset", drop=(variable,), expect_code=1, errors="any")
    drift(f"{variable} empty", {variable: ""}, expect_code=1, errors="any")

# --- the HTTP settings applier
ca = certificate(tmp, "ca")
stranger = certificate(tmp, "stranger")
leaf = certificate(tmp, "leaf", ca=ca)
EXTRA = '[["192.0.2.1", "node one"], ["2001:db8::/64", "node one v6"]]'
ALL = ["127.0.0.1", "::1", "192.0.2.1", "2001:db8::/64"]
WANT = {"clientIpSource": "xForwardedFor", "forwardedHops": 1}


def server(have, current, refuse=(), error=(), strip=(), empty=False):
    state = {"have": list(have), "current": copy.deepcopy(current)}

    def answer(method, args):
        if method in error:
            return "error", {"type": "forbidden", "description": "not allowed here"}
        if method in strip:
            return method, {}
        if method == "x:AllowedIp/query":
            return method, {"ids": [f"i{n}" for n in range(len(state["have"]))]}
        if method == "x:AllowedIp/get":
            return method, {"list": [{"id": i, "address": state["have"][int(i[1:])]} for i in args["ids"]]}
        if method == "x:AllowedIp/set":
            if "create" in refuse:
                return method, {"notCreated": {"a0": {"type": "invalidProperties", "description": "bad address", "properties": ["address", "reason"]}}}
            if "create bare" in refuse:
                return method, {"notCreated": {"a0": {"type": "forbidden"}}}
            state["have"] += [v["address"] for v in args["create"].values()]
            return method, {"created": {k: {"id": k} for k in args["create"]}}
        if method == "x:Http/get":
            return method, {"list": [] if empty else [state["current"]]}
        if method == "x:Http/set":
            if "set" in refuse:
                return method, {"notUpdated": {"singleton": {"type": "invalidPatch"}}}
            state["current"].update(args["update"]["singleton"])
            return method, {"updated": {"singleton": None}}
        if method == "x:Action/set":
            if "reload" in refuse:
                return method, {"notCreated": {"r": {"type": "serverFail"}}}
            return method, {"created": {"r": {"id": "x"}}}
        raise AssertionError(method)

    return answer


def http(name, have=ALL, current=WANT, expect_code=0, expect=None, env=None, drop=(), runs=1, tls=None, fault=None, errors="same", **kw):
    results = {}
    for which, command in commands("cmlp-http-apply", [sys.executable, "-I"]).items():
        fake = Fake(server(have, current, **kw), fault=fault, tls=tls)
        e = {"STALWART_URL": fake.url + "/", "STALWART_CA": ca[0], "STALWART_RECOVERY_ADMIN": ADMIN, "HTTP_ALLOW_EXTRA": EXTRA}
        e.update(env or {})
        for k in drop:
            del e[k]
        out = []
        for _ in range(runs):
            fake.posts = 0
            out.append(compare.run(command, e))
        fake.stop()
        results[which] = (out, fake.log)
    (py, py_log), (rs, rs_log) = results["python"], results["rust"]
    problems = []
    for i, ((pc, po, pe), (rc, ro, re_)) in enumerate(zip(py, rs)):
        if pc != rc:
            problems.append(f"run {i}: exit {pc} python, {rc} rust: {pe[-300:]!r} {re_!r}")
        if po != ro:
            problems.append(f"run {i}: stdout {po!r} python, {ro!r} rust")
        # error lines are compared by their beginning: the values after it are JSON in the Rust program
        if errors == "same" and pe.split(": ")[:2] != re_.split(": ")[:2] or errors == "any" and bool(pe) != bool(re_):
            problems.append(f"run {i}: stderr {pe[-300:]!r} python, {re_!r} rust")
        if any(s in ro + re_ for s in ("pa:ss", "Basic ")):
            problems.append("a secret is printed")
    # Intended difference: the Rust program reloads once, at the end of every run; the Python program after each change.
    reload = lambda q: "ReloadSettings" in str(q)
    if [q for q in py_log if not reload(q)] != [q for q in rs_log if not reload(q)]:
        problems.append(f"requests differ:\n      py {py_log}\n      rs {rs_log}")
    if rs[-1][0] == 0 and not (rs_log and reload(rs_log[-1])):
        problems.append(f"the run does not end with a reload: {rs_log}")
    if py[-1][0] != expect_code:
        problems.append(f"expected exit {expect_code}, python gave {py[-1][0]}: {py[-1][2][-300:]!r}")
    if expect is not None and expect not in py[-1][1] + py[-1][2]:
        problems.append(f"expected {expect!r} in {py[-1][1]!r} {py[-1][2][-300:]!r}")
    compare.report("http: " + name, problems)


http("everything there", expect="http: unchanged")
http("empty server, then again", have=[], current={"clientIpSource": "peer"}, expect="http: unchanged", runs=2)
http("one entry there", have=["127.0.0.1"], current={}, expect="created 3 entries")
http("one entry missing", have=ALL[:3], expect="created 1 entry")
http("only the header source differs", current={"clientIpSource": "peer", "forwardedHops": 1}, expect="http: updated")
http("only the hops differ", current={"clientIpSource": "xForwardedFor", "forwardedHops": 2}, expect="http: updated")
http("no extra entries", have=ALL[:2], env={"HTTP_ALLOW_EXTRA": "[]"}, expect="http: unchanged")
http("create refused", have=[], refuse=("create",), expect_code=1, expect="allow-list not created: invalidProperties bad address ['address', 'reason']")
http("create refused without a reason", have=[], refuse=("create bare",), expect_code=1, expect="not created: forbidden  ;")
http("update refused", current={}, refuse=("set",), expect_code=1, expect="not updated: invalidPatch")
http("no singleton", empty=True, expect_code=1, expect="the singleton x:Http does not exist")
# A refused reload: the Python program stops at once and never retries, the Rust program fails at its end and the next
# run reloads again.
for what, have, current in (("after a create", [], {}), ("after an update", ALL, {}), ("with nothing to change", ALL, WANT)):
    answer = server(have, current, refuse=("reload",))
    fake = Fake(answer)
    e = {"STALWART_URL": fake.url, "STALWART_CA": ca[0], "STALWART_RECOVERY_ADMIN": ADMIN, "HTTP_ALLOW_EXTRA": EXTRA}
    command = compare.programs("cmlp-http-apply")["rust"]
    first = compare.run(command, e)
    start = len(fake.log)
    second = compare.run(command, e)
    again = fake.log[start:]
    fake.stop()
    good = first[0] == second[0] == 1 and "ReloadSettings refused: " in second[2] and "ReloadSettings" in str(again[-1]) and not any("/set" in str(q) and "Action" not in str(q) for q in again)
    compare.report(f"http: reload refused {what}, then again", [] if good else [f"{first} {second} {again}"])
for method in ("x:AllowedIp/query", "x:AllowedIp/get", "x:AllowedIp/set", "x:Http/get", "x:Http/set", "x:Action/set"):
    if method != "x:Action/set":
        http(f"method error on {method}", have=ALL[:3], current={}, error=(method,), expect_code=1, expect=f"http: {method} failed: forbidden not allowed here")
for method, have in (("x:AllowedIp/query", ALL), ("x:Http/get", ALL)):
    http(f"answer to {method} lacks its list", have=have, strip=(method,), expect_code=1, errors="any")
for what in (500, 401, "half", "garbage", "close"):
    for n in (0, 2):
        http(f"request {n} answered with {what}", have=ALL, fault=lambda i, m, w=what, at=n: w if i == at else None, expect_code=1, errors="any")
http("server away", env={"STALWART_URL": "http://127.0.0.1:9"}, expect_code=1, errors="any")
for value in ("not json", '[["192.0.2.1"]]'):
    http(f"HTTP_ALLOW_EXTRA {value}", env={"HTTP_ALLOW_EXTRA": value}, expect_code=1, errors="any")
for variable in ("STALWART_URL", "STALWART_RECOVERY_ADMIN", "HTTP_ALLOW_EXTRA"):
    http(f"{variable} unset", drop=(variable,), expect_code=1, errors="any")
http("the credential empty", env={"STALWART_RECOVERY_ADMIN": ""}, expect_code=1, expect="the admin credential is empty")
http("TLS with the given CA", tls=leaf, expect="http: unchanged")
http("TLS with another CA", tls=leaf, env={"STALWART_CA": stranger[0]}, expect_code=1, errors="any")
http("no CA file", env={"STALWART_CA": tmp + "/nothing"}, expect_code=1, errors="any")
compare.finish()
