#!/usr/bin/env python3
"""Self-test of tools/cmlp-http-apply against a stub of Stalwart's JMAP answers. Run: python3 -I tests/http-apply.test.py
Proves: the extra allow-list entries come from the environment after the two loopback ones; missing entries are created BEFORE the header source is touched; a refused create stops the run
without changing the header source; equal settings change nothing."""
import importlib.machinery
import importlib.util
import io
import os
import sys
from contextlib import redirect_stdout

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
fails = 0


def load(tool):
    path = os.path.join(here, "..", "tools", tool)
    spec = importlib.util.spec_from_loader(tool, importlib.machinery.SourceFileLoader(tool, path))
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def check(what, ok, detail=""):
    global fails
    print(("ok    " if ok else "FAIL  ") + what)
    if not ok:
        fails += 1
        print("      " + str(detail))


def run(m):
    buf = io.StringIO()
    with redirect_stdout(buf):
        try:
            m.main()
        except SystemExit as e:
            return buf.getvalue(), e.code
    return buf.getvalue(), None


def done():
    if fails:
        print(f"{fails} self-test(s) failed", file=sys.stderr)
        sys.exit(1)
    print("all self-tests passed")

os.environ["STALWART_URL"] = "https://stalwart.example.invalid:8443"
os.environ["HTTP_ALLOW_EXTRA"] = '[["192.0.2.1", "node one"], ["2001:db8::/64", "node one v6"]]'
os.environ["STALWART_RECOVERY_ADMIN"] = "x:y"
m = load("cmlp-http-apply")
check("URL", m.URL == "https://stalwart.example.invalid:8443/jmap/", m.URL)
check("allow-list order", [a for a, _ in m.ALLOW] == ["127.0.0.1", "::1", "192.0.2.1", "2001:db8::/64"], m.ALLOW)


def stub(have, cur, refuse=False):
    log = []

    def call(admin, method, args):
        log.append(method if method != "x:Action/set" else "reload")
        if method == "x:AllowedIp/query":
            return {"ids": list(range(len(have)))}
        if method == "x:AllowedIp/get":
            return {"list": [{"address": a} for a in have]}
        if method == "x:AllowedIp/set":
            return {"notCreated": {"a0": {"type": "invalid"}}} if refuse else {"created": {k: {} for k in args["create"]}}
        if method == "x:Http/get":
            return {"list": [cur]}
        if method == "x:Http/set":
            return {"updated": {"singleton": {}}}
        if method == "x:Action/set":
            return {"created": {"r": {}}}
        raise AssertionError(method)
    m.call = call
    return log


ALL = [a for a, _ in m.ALLOW]
log = stub(ALL, dict(m.WANT)); out, code = run(m)
check("everything present: unchanged", "http: unchanged" in out and "x:Http/set" not in log, (out, log))
log = stub(["127.0.0.1"], {}); out, code = run(m)
check("missing entries created first, then the header source", log.index("x:AllowedIp/set") < log.index("x:Http/set") and "http: updated" in out, (out, log))
log = stub([], {}, refuse=True); out, code = run(m)
check("refused create: header source untouched", code not in (None, 0) and "x:Http/set" not in log, (out, code, log))
done()
