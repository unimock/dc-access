#!/usr/bin/env python3
"""dc-access api - HTTP access to the dc-broker for agents (and later the web UI).

The broker checks the bearer token itself (the API passes it on in "auth"); the check here only
gives an early 401.

Endpoints:
  GET  /help                     agent guide (Markdown), no token
  GET  /policy                   rules that apply to the client (Bearer token)
  POST /run                      {"node", "command", "timeout"} -> 200 result | 202 request (Bearer token)
  POST /batch                    {"title", "steps", "mode", "parallel"} -> 202 request (Bearer token)
  GET  /requests                 own requests (Bearer token)
  GET  /requests/<id>?wait=N     status/result, long poll up to 120 s (Bearer token)
  POST /approve/<id>?t=<token>   "Approve" click from the ntfy push notification (no Bearer token)
  POST /deny/<id>?t=<token>      "Deny" click from the ntfy push notification (no Bearer token)
  GET  /requests/<id>/view?t=    details page (HTML) for the request, view token from the push notification

The client name is derived from the Bearer token: clients.yml contains only
sha256 hashes of the tokens. The broker evaluates the policy and executes.
"""

import hashlib
import hmac
import json
import logging
import os
import re
import socket
import sys
import threading
import html
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import yaml

VERSION = "0.5.0"
LISTEN = os.environ.get("API_LISTEN", "0.0.0.0")
PORT = int(os.environ.get("API_PORT", "8080"))
SOCKET_PATH = os.environ.get("BROKER_SOCKET", "/run/dc-broker/api.sock")
CLIENTS_PATH = os.environ.get("API_CLIENTS", "/etc/dc-access/clients.yml")
HELP_PATH = os.environ.get("API_HELP", "/app/HELP.md")
BASE_URL = os.environ.get("API_BASE_URL", "")
MAX_BODY = 64 * 1024
MAX_COMMAND = 8 * 1024
BROKER_MAX_TIMEOUT = 300

_CLIENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
MAX_WAIT = 120
RESERVED_CLIENTS = {"host"}   # only for direct socket access on the manager

# broker error code -> HTTP status
STATUS = {
    None: 200,
    "not-allowed": 403,
    "approval-unavailable": 403,
    "unknown-node": 404,
    "bad-request": 400,
    "bad-command": 400,
    "timeout": 504,
    "ssh-spawn": 502,
    "not-found": 404,
    "unauthorized": 401,
}

# result of decide -> HTTP status
DECIDE_STATUS = {"ok": 200, "bad-request": 400, "not-found": 404, "bad-token": 403,
                 "not-pending": 409, "expired": 410, "rate-limited": 429}

log = logging.getLogger("api")


class Clients:
    """Token hash -> client name from clients.yml, reloaded on change (mtime)."""

    def __init__(self, path):
        self.path = path
        self.mtime = None
        self.map = {}
        self.lock = threading.Lock()

    def _load(self):
        with open(self.path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        entries = raw.get("clients") if isinstance(raw, dict) else None
        if not isinstance(entries, list):
            raise ValueError("clients.yml: 'clients' must be a list")
        result = {}
        for e in entries:
            name = e.get("name") if isinstance(e, dict) else None
            digest = str(e.get("sha256", "")).lower() if isinstance(e, dict) else ""
            if not isinstance(name, str) or not _CLIENT_RE.match(name) or name in RESERVED_CLIENTS:
                raise ValueError(f"clients.yml: invalid client name {name!r}")
            if not _HEX_RE.match(digest):
                raise ValueError(f"clients.yml: invalid sha256 for {name}")
            result[digest] = name
        return result

    def lookup(self, token):
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError as e:
            log.error("clients.yml not readable: %s", e)
            return None
        with self.lock:
            if mtime != self.mtime:
                try:
                    self.map = self._load()
                    log.info("clients.yml loaded (%d clients)", len(self.map))
                except (OSError, ValueError, yaml.YAMLError) as e:
                    log.error("clients.yml invalid, no authentication possible: %s", e)
                    self.map = {}
                self.mtime = mtime
            entries = list(self.map.items())
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = None
        for known, name in entries:          # iterate fully, constant-time comparisons
            if hmac.compare_digest(known, digest):
                found = name
        return found


def broker_call(req, timeout):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    with s:
        s.connect(SOCKET_PATH)
        s.sendall((json.dumps(req) + "\n").encode("utf-8"))
        buf = bytearray()
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    line = bytes(buf).split(b"\n", 1)[0]
    return json.loads(line.decode("utf-8"))


class Handler(BaseHTTPRequestHandler):
    server_version = f"dc-access-api/{VERSION}"
    protocol_version = "HTTP/1.1"

    # --- helpers ------------------------------------------------------------
    def log_message(self, fmt, *args):   # default log off; own log in _send
        pass

    def _send(self, status, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)
        log.info("%s %s %s client=%s", self.command, self.path.split("?", 1)[0], status,
                 getattr(self, "client", "-"))

    def _json(self, status, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False) + "\n")

    def _auth(self):
        hdr = self.headers.get("Authorization", "")
        if not hdr.startswith("Bearer ") or not hdr[7:].strip():
            self._json(401, {"error": "unauthorized", "message": "Authorization: Bearer <token> missing"})
            return None
        client = self.server.clients.lookup(hdr[7:].strip())
        if not client:
            self._json(401, {"error": "unauthorized", "message": "unknown token"})
            return None
        self.client = client
        self.token = hdr[7:].strip()   # passed to the broker, which checks it itself
        return client

    def _base_url(self):
        if BASE_URL:
            return BASE_URL.rstrip("/")
        proto = self.headers.get("X-Forwarded-Proto", "http")
        host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host") or "dc-access"
        return f"{proto}://{host}"

    def _broker(self, req, timeout):
        try:
            return broker_call(req, timeout)
        except (OSError, ValueError) as e:
            log.error("broker not reachable: %s", e)
            self._json(503, {"error": "broker-unavailable", "message": "broker not reachable"})
            return None

    def _query(self):
        q = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
        return {k: v[0] for k, v in q.items() if v}

    def _body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length <= 0 or length > MAX_BODY:
            self._json(400, {"error": "bad-request", "message": "JSON body missing or too large"})
            return None
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "bad-request", "message": "body is not valid JSON"})
            return None
        if not isinstance(body, dict):
            self._json(400, {"error": "bad-request", "message": "body must be a JSON object"})
            return None
        return body

    def _discard_body(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if 0 < length <= MAX_BODY:
            self.rfile.read(length)

    # --- endpoints ----------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path in ("/", "/help"):
            try:
                with open(HELP_PATH, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                return self._json(500, {"error": "help-missing"})
            text = text.replace("{{BASE_URL}}", self._base_url()).replace("{{VERSION}}", VERSION)
            return self._send(200, text, "text/markdown; charset=utf-8")
        parts = path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "requests" and parts[2] == "view":
            return self._view(parts[1])
        if path == "/policy":
            client = self._auth()
            if not client:
                return
            resp = self._broker({"op": "policy", "auth": self.token}, 10)
            if resp is None:
                return
            if "policy" not in resp:
                return self._json(500, resp)
            pol = resp["policy"]
            pol["note"] = ("Rules are checked in order, the first match applies, otherwise 'default'. "
                           "allow = executed immediately; deny = forbidden; approve = request, the user "
                           "approves via push notification (POST /run or /batch returns 202 and an id, then "
                           "GET /requests/<id>?wait=60 until status done/failed/denied/expired).")
            return self._json(200, pol)
        if path == "/requests":
            client = self._auth()
            if not client:
                return
            resp = self._broker({"op": "list", "auth": self.token}, 10)
            if resp is not None:
                self._json(200 if "requests" in resp else 500, resp)
            return
        if len(parts) == 2 and parts[0] == "requests":
            client = self._auth()
            if not client:
                return
            if not _ID_RE.match(parts[1]):
                return self._json(400, {"error": "bad-request", "message": "invalid id"})
            try:
                wait = min(max(float(self._query().get("wait", "0")), 0.0), MAX_WAIT)
            except ValueError:
                return self._json(400, {"error": "bad-request", "message": "wait must be a number"})
            resp = self._broker({"op": "get", "auth": self.token, "id": parts[1], "wait": wait}, wait + 15)
            if resp is None:
                return
            if "request" in resp:
                return self._json(200, resp["request"])
            return self._json(STATUS.get(resp.get("error"), 500), resp)
        return self._json(404, {"error": "not-found", "message": "See GET /help"})

    def do_POST(self):
        path = self.path.split("?", 1)[0].rstrip("/")
        parts = path.strip("/").split("/")
        if len(parts) == 2 and parts[0] in ("approve", "deny"):
            self._discard_body()
            return self._decide(parts[0], parts[1])
        if path not in ("/run", "/batch"):
            return self._json(404, {"error": "not-found", "message": "See GET /help"})
        client = self._auth()
        if not client:
            return
        body = self._body()
        if body is None:
            return
        if path == "/batch":
            return self._batch(client, body)
        node, command, timeout = body.get("node"), body.get("command"), body.get("timeout")
        if not isinstance(node, str) or not isinstance(command, str) or not node or not command:
            return self._json(400, {"error": "bad-request", "message": "'node' and 'command' (strings) required"})
        if len(command) > MAX_COMMAND:
            return self._json(400, {"error": "bad-request", "message": "command too long"})
        req = {"op": "run", "auth": self.token, "node": node, "command": command}
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
                return self._json(400, {"error": "bad-request", "message": "timeout must be a positive number"})
            req["timeout"] = timeout
        wait = min(float(timeout or 60), BROKER_MAX_TIMEOUT) + 30
        resp = self._broker(req, wait)
        if resp is None:
            return
        if resp.get("status") == "pending":
            return self._json(202, resp)
        return self._json(STATUS.get(resp.get("error"), 500), resp)

    def _batch(self, client, body):
        steps = body.get("steps")
        if not isinstance(steps, list) or not steps:
            return self._json(400, {"error": "bad-request", "message": "'steps' (list) required"})
        clean = []
        for st in steps:
            if not isinstance(st, dict):
                return self._json(400, {"error": "bad-request", "message": "steps must be objects"})
            c = {"node": st.get("node"), "command": st.get("command")}
            if st.get("timeout") is not None:
                c["timeout"] = st.get("timeout")
            clean.append(c)
        req = {"op": "batch", "auth": self.token, "title": body.get("title"), "steps": clean,
               "mode": body.get("mode", "stop"), "parallel": body.get("parallel", 1)}
        resp = self._broker(req, 30)
        if resp is None:
            return
        if resp.get("status") in ("pending", "running"):
            return self._json(202, resp)
        return self._json(STATUS.get(resp.get("error"), 500), resp)

    def _decide(self, decision, rid):
        token = self._query().get("t", "")
        if not _ID_RE.match(rid) or not _TOKEN_RE.match(token):
            return self._send(400, "Invalid link\n", "text/plain; charset=utf-8")
        resp = self._broker({"op": "decide", "id": rid, "decision": decision, "token": token}, 10)
        if resp is None:
            return
        code = resp.get("result") or resp.get("error") or "error"
        text = {"ok": "Approved" if decision == "approve" else "Denied",
                "bad-token": "Invalid link", "not-found": "Unknown request",
                "not-pending": "Already decided", "expired": "Expired",
                "rate-limited": "Too many invalid attempts, try again later"}.get(code, code)
        return self._send(DECIDE_STATUS.get(code, 500), text + "\n", "text/plain; charset=utf-8")

    def _view(self, rid):
        token = self._query().get("t", "")
        if not _ID_RE.match(rid) or not _TOKEN_RE.match(token):
            return self._send(400, "Invalid link\n", "text/plain; charset=utf-8")
        resp = self._broker({"op": "view", "id": rid, "token": token}, 10)
        if resp is None:
            return
        if "request" not in resp:
            return self._send(404, "Unknown request or invalid link\n", "text/plain; charset=utf-8")
        return self._send(200, render_view(resp["request"]), "text/html; charset=utf-8")


def render_view(r):
    """Plain details page: request, hash, all steps with status (without output)."""
    e = html.escape
    rows = []
    for s in r.get("steps", []):
        rc = "" if s.get("rc") is None else str(s["rc"])
        dur = "" if s.get("dur_ms") is None else f"{s['dur_ms'] / 1000:.1f}s"
        rows.append(f"<tr class='{e(s.get('status', ''))}'><td>{s.get('index')}</td><td>{e(s.get('node', ''))}</td>"
                    f"<td><code>{e(s.get('exec', ''))}</code></td><td>{e(s.get('status', ''))}</td>"
                    f"<td>{e(rc)}</td><td>{e(dur)}</td></tr>")
    summary = e(", ".join(r.get("summary") or []))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>dc-access request</title>
<style>
body{{font-family:system-ui,sans-serif;margin:16px;color:#222;background:#fff}}
table{{border-collapse:collapse;width:100%;font-size:14px}} td,th{{border-bottom:1px solid #ddd;padding:4px;text-align:left;vertical-align:top}}
code{{word-break:break-all}} .failed td{{color:#b00020}} .done td{{color:#1b5e20}} .skipped td{{color:#888}}
dl{{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px}} dt{{color:#666}}
@media (prefers-color-scheme: dark){{body{{color:#eee;background:#121212}} td,th{{border-color:#333}}
.failed td{{color:#ff8a80}} .done td{{color:#a5d6a7}}}}
</style></head><body>
<h1>{e(r.get('title') or '')}</h1>
<dl><dt>Client</dt><dd>{e(r.get('client') or '')}</dd><dt>Status</dt><dd><b>{e(r.get('status') or '')}</b> ({e(r.get('decision') or '-')})</dd>
<dt>Steps</dt><dd>{r.get('count')} · mode {e(r.get('mode') or '')} · parallel {r.get('parallel')}</dd>
<dt>Created</dt><dd>{e(r.get('created') or '')}</dd><dt>Valid until</dt><dd>{e(r.get('expires') or '-')}</dd>
<dt>Hash</dt><dd><code>{e(r.get('hash') or '')}</code></dd>{f'<dt>Summary</dt><dd>{summary}</dd>' if summary else ''}</dl>
<table><tr><th>#</th><th>Node</th><th>Command</th><th>Status</th><th>rc</th><th>Duration</th></tr>
{''.join(rows)}</table>
<p>Approve or deny with the buttons in the push notification.</p>
</body></html>
"""


def main():
    logging.basicConfig(level=logging.INFO, format="[api] %(message)s", stream=sys.stdout)
    server = ThreadingHTTPServer((LISTEN, PORT), Handler)
    server.daemon_threads = True
    server.clients = Clients(CLIENTS_PATH)
    log.info("dc-access-api %s listening on %s:%d, broker %s", VERSION, LISTEN, PORT, SOCKET_PATH)
    import signal
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
