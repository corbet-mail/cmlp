"""A local fake of a Stalwart JMAP endpoint and the runner that compares an earlier Python program with its Rust
port. Temporary: it leaves together with the Python program."""

import base64
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

USING_SESSION = {
    "capabilities": {"urn:ietf:params:jmap:core": {}, "urn:stalwart:jmap": {}},
    "accounts": {},
    # a public name that does not resolve: the requests have to stay on the address the program was given
    "apiUrl": "https://public.example.invalid/jmap/",
    "downloadUrl": "https://public.example.invalid/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
    "uploadUrl": "https://public.example.invalid/jmap/upload/{accountId}/",
}


class Fake:
    """`answer(method, args)` gives `(name, result)` of one method response. `fault(n, method)` gives, for the
    n-th POST, None or one of: int (an HTTP status), "half", "close", "garbage"."""

    def __init__(self, answer, fault=None, get=None, tls=None):
        self.answer, self.fault, self.get = answer, fault or (lambda n, m: None), get
        self.log = []
        self.posts = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def reply(self, status, body, length=None, kind="application/json"):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body) if length is None else length))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_GET(self):
                if self.path == "/.well-known/jmap":
                    self.reply(200, json.dumps(USING_SESSION).encode())
                    return
                status = fake.get(self.headers.get("Authorization")) if fake.get else 404
                fake.log.append(["GET", self.path, self.headers.get("Authorization")])
                self.reply(status, b"metric 1\n" if status == 200 else b"")

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                body = json.loads(raw)
                n = fake.posts
                fake.posts += 1
                calls = body["methodCalls"]
                fake.log.append(["POST", self.path, self.headers.get("Authorization"), self.headers.get("Content-Type"), body])
                fault = fake.fault(n, calls[0][0])
                if fault == "close":
                    self.close_connection = True
                    return
                if fault == "garbage":
                    self.reply(200, b"<html>")
                    return
                if isinstance(fault, int):
                    self.reply(fault, b'{"type":"about:blank"}')
                    return
                responses = []
                for method, args, call_id in calls:
                    name, result = fake.answer(method, args)
                    responses.append([name, result, call_id])
                    if name == "error":
                        break
                out = json.dumps({"methodResponses": responses, "sessionState": "0"}).encode()
                if fault == "half":
                    self.reply(200, out[: len(out) // 2], length=len(out))
                    return
                self.reply(200, out)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        scheme = "http"
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(tls[0], tls[1])
            self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
            self.server.handle_error = lambda *a: None
            scheme = "https"
        self.url = f"{scheme}://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def openssl(*args):
    subprocess.run(["openssl", *args], check=True, capture_output=True)


def certificate(directory, name, not_before="20200101000000Z", ca=None, names=()):
    """A self-signed certificate, or one signed by `ca` = (crt, key); returns (crt, key)."""
    crt, key = os.path.join(directory, name + ".crt"), os.path.join(directory, name + ".key")
    args = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key, "-out", crt,
            "-subj", f"/CN={name}.example.test", "-not_before", not_before, "-not_after", "20600101000000Z"]
    if ca:
        args += ["-CA", ca[0], "-CAkey", ca[1], "-addext", "subjectAltName=IP:127.0.0.1", "-addext", "basicConstraints=critical,CA:FALSE",
                 "-addext", "keyUsage=critical,digitalSignature", "-addext", "extendedKeyUsage=serverAuth"]
    elif name.startswith(("ca", "stranger")):
        args += ["-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    if names:
        args += ["-addext", "subjectAltName=" + ",".join("DNS:" + n for n in names)]
    openssl(*args)
    return crt, key


class Run:
    def __init__(self, code, out, err, log):
        self.code, self.out, self.err, self.log = code, out, err, log


class Compare:
    """Runs cases; `case` compares one scenario between the two programs and checks what it expects."""

    def __init__(self, repo):
        self.repo = repo
        self.fails = 0
        self.count = 0
        self.tmp = tempfile.mkdtemp(prefix="equivalence-")
        self.target = os.environ.get("CARGO_TARGET_DIR", os.path.join(repo, "target"))

    def programs(self, name):
        rust = os.path.join(os.path.abspath(self.target), "debug", name)
        return {"python": [sys.executable, "-I", os.path.join(self.repo, "tools", name)], "rust": [rust]}

    def run(self, command, env, wrap=None, stdin=None):
        clean = {"PATH": os.environ["PATH"], "HOME": self.tmp}
        clean.update(env)
        if wrap:
            command = wrap + command
        done = subprocess.run(command, env=clean, capture_output=True, text=True, timeout=120, input=stdin)
        return done.returncode, done.stdout, done.stderr

    def report(self, name, problems):
        self.count += 1
        if problems:
            self.fails += 1
            print("FAIL  " + name)
            for p in problems:
                print("      " + p)
        else:
            print("ok    " + name)

    def finish(self):
        shutil.rmtree(self.tmp)
        print(f"{self.count - self.fails}/{self.count} cases equal")
        sys.exit(1 if self.fails else 0)


PORTS = iter(range(14000 + os.getpid() % 40 * 100, 32000))


def free_port():
    """A port below the ephemeral range, one counter per test process."""
    for port in PORTS:
        with socket.socket() as s:
            try:
                s.bind(("127.0.0.1", port))
            except OSError:
                continue
        return port
    raise SystemExit("no free port")


ADMIN = "admin:throwaway-admin-pw"


class Stalwart:
    """A throwaway mail server: own data folder, loopback only, HTTP on `self.url`. `server` and `cli` are the
    programs, `lines` further lines of the setup plan (NDJSON), `wrap` a command prefix for the server."""

    def __init__(self, server, cli, directory, lines=(), wrap=()):
        os.makedirs(directory, exist_ok=True)
        recovery, http = free_port(), free_port()
        config = os.path.join(directory, "config.json")
        with open(config, "w") as f:
            json.dump({"@type": "Sqlite", "path": os.path.join(directory, "db.sqlite")}, f)
        self.log = os.path.join(directory, "server.log")
        self.url = f"http://127.0.0.1:{http}"

        def spawn(port, extra):
            env = {"PATH": os.environ["PATH"], "STALWART_RECOVERY_ADMIN": ADMIN, **extra}
            with open(self.log, "a") as out:
                child = subprocess.Popen([*wrap, server, "--config=" + config], env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=out)
            end = time.monotonic() + 90
            while time.monotonic() < end and child.poll() is None:
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
                        s.sendall(b"GET /.well-known/jmap HTTP/1.0\r\nHost: localhost\r\n\r\n")
                        if s.recv(5) == b"HTTP/":
                            return child
                except OSError:
                    pass
                time.sleep(0.15)
            child.kill()
            raise SystemExit("the mail server did not start:\n" + open(self.log).read()[-1500:])

        first = spawn(recovery, {"STALWART_RECOVERY_MODE": "true", "STALWART_RECOVERY_MODE_PORT": str(recovery)})
        plan = [{"@type": "create", "object": "Domain", "value": {"dom": {"name": "example.test"}}},
                {"@type": "create", "object": "NetworkListener", "value": {"http1": {"name": "http", "protocol": "http", "bind": {f"127.0.0.1:{http}": True}, "implicitTls": False}}},
                *lines]
        path = os.path.join(directory, "plan.ndjson")
        with open(path, "w") as f:
            f.write("".join(json.dumps(line) + "\n" for line in plan))
        user, password = ADMIN.split(":", 1)
        env = {"PATH": os.environ["PATH"], "HOME": directory, "STALWART_URL": f"http://127.0.0.1:{recovery}", "STALWART_USER": user, "STALWART_PASSWORD": password}
        done = subprocess.run([cli, "apply", "--file", path], env=env, capture_output=True, text=True)
        first.kill()
        first.wait()
        if done.returncode:
            raise SystemExit("the mail server could not be set up:\n" + done.stdout + done.stderr)
        self.child = spawn(http, {"STALWART_PUBLIC_URL": self.url})

    def call(self, method, args, using=("urn:ietf:params:jmap:core", "urn:stalwart:jmap")):
        body = json.dumps({"using": list(using), "methodCalls": [[method, args, "0"]]}).encode()
        request = urllib.request.Request(self.url + "/jmap/", data=body, headers={"Content-Type": "application/json", "Authorization": basic(ADMIN), "User-Agent": "test/1"})
        with urllib.request.urlopen(request, timeout=30) as r:
            name, result, _ = json.load(r)["methodResponses"][0]
        assert name != "error", result
        return result

    def stop(self):
        self.child.kill()
        self.child.wait()


def engines():
    """(server, cli, label) for each mail server version named in the environment."""
    here = [(os.environ.get(v), os.environ.get("CML_TEST_STALWART_CLI"), v) for v in ("CML_TEST_STALWART", "CML_TEST_STALWART_NEXT")]
    found = [e for e in here if e[0] and e[1]]
    if not found:
        print("skipped: set CML_TEST_STALWART (and CML_TEST_STALWART_NEXT) and CML_TEST_STALWART_CLI")
    return found


def basic(admin):
    return "Basic " + base64.b64encode(admin.encode()).decode()
