#!/usr/bin/env python3
"""The HTTP settings applier against a throwaway Stalwart server: each program gets a fresh server, the outputs and
the entries they leave behind are compared, also for addresses the server may write differently.
CML_TEST_STALWART=<server> CML_TEST_STALWART_CLI=<stalwart-cli> python3 equivalence/real.py"""

import os
import sys

sys.dont_write_bytecode = True
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
from fake import ADMIN, Compare, Stalwart, certificate, engines  # noqa: E402

compare = Compare(os.path.dirname(here))
tmp = compare.tmp
ca = certificate(tmp, "ca")
CASES = (("plain entries", '[["192.0.2.1", "node one"], ["2001:db8::/64", "node one v6"]]'),
         ("a prefix with host bits and capitals", '[["192.0.2.7/24", "net"], ["2001:DB8:0:0::1/64", "v6"]]'),
         ("full-length prefixes", '[["192.0.2.9/32", "one"], ["2001:db8::9/128", "one v6"]]'))

for number, (server, cli, label) in enumerate(engines()):
    for case, extra in CASES:
        seen = {}
        for which, command in (("python", [sys.executable, "-I", os.path.join(compare.repo, "tools", "cmlp-http-apply")]), ("rust", compare.programs("cmlp-http-apply")["rust"])):
            mail = Stalwart(server, cli, os.path.join(tmp, f"{number}-{which}-{case[:3]}"))
            env = {"STALWART_URL": mail.url, "STALWART_CA": ca[0], "STALWART_RECOVERY_ADMIN": ADMIN, "HTTP_ALLOW_EXTRA": extra}
            outputs = [compare.run(command, env) for _ in range(3)]
            ids = mail.call("x:AllowedIp/query", {})["ids"]
            entries = sorted((r["address"], r.get("reason")) for r in mail.call("x:AllowedIp/get", {"ids": ids})["list"])
            current = mail.call("x:Http/get", {"ids": ["singleton"]})["list"][0]
            seen[which] = (outputs, entries, {k: current.get(k) for k in ("clientIpSource", "forwardedHops")})
            mail.stop()
        problems = [] if seen["python"] == seen["rust"] else [f"python {seen['python']}\n      rust   {seen['rust']}"]
        if case != "plain entries":
            # Intended difference: the Python program does not find its own entries again and fails from the second run on.
            python, rust = seen["python"], seen["rust"]
            same = python[0][0] == rust[0][0] and python[1:] == rust[1:]
            failing = all(o[0] == 1 and "primaryKeyViolation" in o[2] for o in python[0][1:])
            settled = all(o[0] == 0 and o[1] == "http: unchanged\n" for o in rust[0][1:])
            problems = [] if same and failing and settled else [f"python {python}\n      rust   {rust}"]
        print("      ", [o[1] + o[2] for o in seen["python"][0]], seen["python"][1], seen["python"][2])
        print("      ", seen["rust"][1])
        compare.report(f"{label}: {case}", problems)
compare.finish()
