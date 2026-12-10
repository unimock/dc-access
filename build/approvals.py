#!/usr/bin/env python3
"""approvals - requests of the dc-broker: approval via ntfy, execution as a single run or as a batch request.

A request has one or more steps (node, command). It is created
  - by `run` with effect approve (one step, waits for approval),
  - by `batch` (batch request): all steps allow -> runs immediately, otherwise ONE approval for all.

Approval: three one-time tokens per request (approve, deny, view details), stored only as
sha256. The approve/deny tokens are invalidated after the decision. The hash over client, title,
step list, mode and parallel binds the approval to exactly this request (it is displayed).

Execution: steps in groups per ssh target (node). Within a group sequentially in list
order, up to `parallel` groups at the same time.
  mode stop:     first failure -> all remaining open steps skipped
  mode continue: failure -> only the remaining steps of the same group skipped

Requests are kept in memory only (restart -> open requests are lost, intended). Finished
requests remain retrievable for RESULT_TTL seconds.

The module has no dependencies besides the stdlib; ssh execution, push and audit are
passed in by broker.py (testable without a container).
"""

import datetime
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request

RESULT_TTL = 3600            # finished requests retrievable for this long
MAX_WAIT = 120               # long poll at most this long
BAD_TOKEN_WINDOW = 600       # rate limit for invalid tokens: window in s ...
BAD_TOKEN_MAX = 30           # ... and at most this many failed attempts within it
NTFY_MAX_MESSAGE = 3500      # ntfy limit is 4096 bytes, with headroom

OPEN = ("pending", "running")
FINAL = ("done", "failed", "denied", "expired")


def _now():
    return time.time()


def _iso(ts):
    if ts is None:
        return None
    return datetime.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _hash_token(tok):
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()


def request_hash(client, title, steps, mode, parallel):
    """Approval binding: sha256 over everything that will be executed."""
    canon = json.dumps({"client": client, "title": title, "mode": mode, "parallel": parallel,
                        "steps": [[s["node"], s["exec"], s["timeout"]] for s in steps]},
                       sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def groups_of(steps):
    """Steps -> list of groups (per node), ordered by first occurrence, list order within a group."""
    order, groups = [], {}
    for s in steps:
        if s["node"] not in groups:
            groups[s["node"]] = []
            order.append(s["node"])
        groups[s["node"]].append(s)
    return [(n, groups[n]) for n in order]


class Request:
    def __init__(self, client, kind, title, steps, mode, parallel, needs_approval, approval_timeout):
        self.id = secrets.token_urlsafe(12)
        self.client = client
        self.kind = kind                    # run | batch
        self.title = title
        self.mode = mode
        self.parallel = parallel
        self.steps = []
        for i, s in enumerate(steps):
            self.steps.append({"index": i, "node": s["node"], "command": s["command"], "exec": s["exec"],
                               "timeout": s["timeout"], "effect": s.get("effect"), "rule": s.get("rule"),
                               "status": "pending", "rc": None, "stdout": "", "stderr": "",
                               "truncated": False, "error": None, "dur_ms": None,
                               "start": None, "end": None})
        self.created = _now()
        self.needs_approval = needs_approval
        self.expires = self.created + approval_timeout if needs_approval else None
        self.status = "pending" if needs_approval else "running"
        self.decision = None if needs_approval else "auto"
        self.decided = None
        self.finished = None
        self.hash = request_hash(client, title, self.steps, mode, parallel)
        self.tokens = {}                    # kind -> sha256 of the token

    def new_tokens(self):
        plain = {k: secrets.token_urlsafe(24) for k in ("approve", "deny", "view")}
        self.tokens = {k: _hash_token(v) for k, v in plain.items()}
        return plain

    def check_token(self, kind, token):
        known = self.tokens.get(kind)
        if not known or not isinstance(token, str) or not token:
            return False
        return hmac.compare_digest(known, _hash_token(token))

    def summary(self):
        """Summary per group, e.g. ['node1 ✓ 3/3', 'node2 ✗ 0/2']."""
        out = []
        for node, steps in groups_of(self.steps):
            ok = sum(1 for s in steps if s["status"] == "done")
            bad = any(s["status"] in ("failed", "skipped") for s in steps)
            out.append(f"{node} {'✗' if bad else '✓'} {ok}/{len(steps)}")
        return out

    def to_dict(self, output=True):
        d = {"id": self.id, "client": self.client, "kind": self.kind, "title": self.title,
             "status": self.status, "decision": self.decision, "mode": self.mode,
             "parallel": self.parallel, "hash": self.hash, "created": _iso(self.created),
             "expires": _iso(self.expires), "decided": _iso(self.decided),
             "finished": _iso(self.finished), "count": len(self.steps)}
        steps = []
        for s in self.steps:
            st = {k: s[k] for k in ("index", "node", "command", "exec", "timeout", "effect", "rule",
                                    "status", "rc", "error", "dur_ms")}
            st["start"], st["end"] = _iso(s["start"]), _iso(s["end"])
            if output:
                st.update(stdout=s["stdout"], stderr=s["stderr"], truncated=s["truncated"])
            steps.append(st)
        d["steps"] = steps
        if self.status not in OPEN:
            d["summary"] = self.summary()
        if self.kind == "run" and output and self.status in ("done", "failed"):
            s = self.steps[0]       # single request: result also at top level, as with allow
            d.update(rc=s["rc"], stdout=s["stdout"], stderr=s["stderr"], truncated=s["truncated"],
                     error=s["error"])
        return d


class Ntfy:
    """Push to an ntfy server (JSON publish to the base URL, bearer token)."""

    def __init__(self, url, topic, token, base_url, timeout=10):
        self.url = url.rstrip("/")
        self.topic = topic
        self.token = token
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def _post(self, msg):
        data = json.dumps({"topic": self.topic, **msg}, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(self.url, data=data, method="POST")
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", f"Bearer {self.token}")
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            if r.status >= 300:
                raise OSError(f"ntfy HTTP {r.status}")

    def link(self, path, token):
        return f"{self.base_url}{path}?t={token}"

    def approval(self, req, tokens):
        nodes = len({s["node"] for s in req.steps})
        until = datetime.datetime.fromtimestamp(req.expires).strftime("%H:%M")
        if req.kind == "run":
            title = f"{req.client} → {req.steps[0]['node']}"
            lines = [req.steps[0]["exec"]]
        else:
            title = f"{req.client} → {req.title} ({len(req.steps)} steps, {nodes} nodes)"
            lines = [f"{s['node']}: {s['exec']}" for s in req.steps]
        body, used = [], 0
        for i, line in enumerate(lines):
            if used + len(line.encode("utf-8")) + 1 > NTFY_MAX_MESSAGE:
                body.append(f"… and {len(lines) - i} more (Details)")
                break
            body.append(line)
            used += len(line.encode("utf-8")) + 1
        extra = f"mode={req.mode}, parallel={req.parallel}, " if req.kind == "batch" else ""
        body.append(f"\n{extra}valid until {until}, hash {req.hash[:12]}")
        self._post({
            "title": title,
            "message": "\n".join(body),
            "priority": 4,
            "tags": ["key"],
            "actions": [
                {"action": "http", "label": "Approve", "method": "POST", "clear": True,
                 "url": self.link(f"/approve/{req.id}", tokens["approve"])},
                {"action": "http", "label": "Deny", "method": "POST", "clear": True,
                 "url": self.link(f"/deny/{req.id}", tokens["deny"])},
                {"action": "view", "label": "Details",
                 "url": self.link(f"/requests/{req.id}/view", tokens["view"])},
            ],
        })

    def result(self, req, view_token):
        ok = req.status == "done"
        name = req.title if req.kind == "batch" else f"{req.steps[0]['node']}: {req.steps[0]['exec']}"
        msg = {"title": f"{'✓' if ok else '✗'} {req.client} → {name}"[:250],
               "message": ", ".join(req.summary()) or req.status,
               "priority": 2 if ok else 4,
               "tags": ["white_check_mark" if ok else "x"]}
        if view_token:
            msg["actions"] = [{"action": "view", "label": "Details",
                               "url": self.link(f"/requests/{req.id}/view", view_token)}]
        self._post(msg)


class Store:
    """Request store + execution.

    run_fn(node, exec_command, timeout) -> (resp_dict, dur_ms)    (broker.run_command)
    notifier: Ntfy or None (then approvals are unavailable)
    audit(**entry): audit log (JSONL)
    """

    def __init__(self, run_fn, notifier=None, audit=None, logger=None):
        self.run_fn = run_fn
        self.notifier = notifier
        self.audit = audit or (lambda **e: None)
        self.log = logger
        self.lock = threading.Lock()
        self.cond = threading.Condition(self.lock)
        self.requests = {}
        self.view_tokens = {}      # id -> plain text of the view token (for the result push)
        self.bad_tokens = []       # timestamps of invalid tokens
        self._stop = threading.Event()

    # --- Lifecycle ---------------------------------------------------------------------------
    def start_reaper(self, interval=5):
        t = threading.Thread(target=self._reaper, args=(interval,), daemon=True)
        t.start()
        return t

    def stop(self):
        self._stop.set()

    def _reaper(self, interval):
        while not self._stop.wait(interval):
            self.reap()

    def reap(self, now=None):
        """Expired requests -> expired, remove old results."""
        now = now or _now()
        expired = []
        with self.cond:
            for req in list(self.requests.values()):
                if req.status == "pending" and req.expires is not None and now >= req.expires:
                    req.status, req.decision, req.finished = "expired", "expired", now
                    req.tokens.pop("approve", None)
                    req.tokens.pop("deny", None)
                    for s in req.steps:
                        s["status"] = "skipped"
                    expired.append(req)
                elif req.status in FINAL and req.finished and now - req.finished > RESULT_TTL:
                    del self.requests[req.id]
                    self.view_tokens.pop(req.id, None)
            if expired:
                self.cond.notify_all()
        for req in expired:
            self.audit(event="decision", id=req.id, client=req.client, decision="expired")

    # --- Creation ----------------------------------------------------------------------------
    def create(self, client, kind, title, steps, mode="stop", parallel=1, needs_approval=True,
               approval_timeout=600):
        """Creates a request. With approval: send push (failure -> OSError, request discarded).
        Without approval: execute immediately. Returns the request."""
        req = Request(client, kind, title, steps, mode, parallel, needs_approval, approval_timeout)
        tokens = req.new_tokens()
        with self.cond:
            self.requests[req.id] = req
            self.view_tokens[req.id] = tokens["view"]
        self.audit(event="request", id=req.id, client=client, kind=kind, title=title,
                   steps=len(req.steps), mode=mode, parallel=parallel, hash=req.hash,
                   decision="pending" if needs_approval else "auto")
        if needs_approval:
            if self.notifier is None:
                self._drop(req)
                raise OSError("approval not possible (ntfy not configured)")
            try:
                self.notifier.approval(req, tokens)
            except (OSError, urllib.error.URLError, ValueError) as e:
                self._drop(req)
                raise OSError(f"push to ntfy failed: {e}") from e
        else:
            self._start(req)
        return req

    def _drop(self, req):
        with self.cond:
            self.requests.pop(req.id, None)
            self.view_tokens.pop(req.id, None)

    # --- Queries -----------------------------------------------------------------------------
    def get(self, rid, client=None, wait=0):
        """Request (own client only, host sees all). wait: long poll until the status changes."""
        wait = max(0, min(float(wait or 0), MAX_WAIT))
        deadline = _now() + wait
        with self.cond:
            req = self.requests.get(rid)
            if req is None or (client not in (None, "host") and req.client != client):
                return None
            start_status = req.status
            while req.status == start_status and req.status in OPEN:
                left = deadline - _now()
                if left <= 0:
                    break
                self.cond.wait(left)
            return req.to_dict()

    def list(self, client=None):
        with self.cond:
            reqs = [r for r in self.requests.values() if client in (None, "host") or r.client == client]
            reqs.sort(key=lambda r: r.created, reverse=True)
            return [r.to_dict(output=False) for r in reqs]

    def view(self, rid, token):
        """Request for the details page (view token)."""
        with self.cond:
            req = self.requests.get(rid)
            if req is not None and req.check_token("view", token):
                return req.to_dict()
        self._bad_token()
        return None

    # --- Decision ----------------------------------------------------------------------------
    def _rate_limited(self, now):
        self.bad_tokens = [t for t in self.bad_tokens if now - t < BAD_TOKEN_WINDOW]
        return len(self.bad_tokens) >= BAD_TOKEN_MAX

    def _bad_token(self):
        with self.cond:
            self.bad_tokens.append(_now())

    def decide(self, rid, decision, token):
        """decision approve|deny with the matching one-time token. Returns (code, request_dict|None).
        code: ok | bad-request | not-found | bad-token | not-pending | expired | rate-limited"""
        if decision not in ("approve", "deny"):
            return "bad-request", None
        now = _now()
        with self.cond:
            if self._rate_limited(now):
                return "rate-limited", None
            req = self.requests.get(rid)
            if req is None:
                self.bad_tokens.append(now)
                return "not-found", None
            if not req.check_token(decision, token):
                self.bad_tokens.append(now)
                return "bad-token", None
            if req.status == "expired" or (req.expires is not None and now >= req.expires
                                           and req.status == "pending"):
                return "expired", req.to_dict(output=False)
            if req.status != "pending":
                return "not-pending", req.to_dict(output=False)
            req.tokens.pop("approve", None)
            req.tokens.pop("deny", None)
            req.decided = now
            if decision == "deny":
                req.status, req.decision, req.finished = "denied", "denied", now
                for s in req.steps:
                    s["status"] = "skipped"
            else:
                req.status, req.decision = "running", "approved"
            self.cond.notify_all()
            result = req.to_dict(output=False)
        self.audit(event="decision", id=rid, client=req.client, decision=req.decision)
        if decision == "approve":
            self._start(req)
        return "ok", result

    # --- Execution ---------------------------------------------------------------------------
    def _start(self, req):
        t = threading.Thread(target=self.execute, args=(req,), daemon=True)
        t.start()
        return t

    def execute(self, req):
        """Executes an approved (or auto) request. Blocks until finished."""
        stop = threading.Event()
        queue = list(groups_of(req.steps))
        qlock = threading.Lock()

        def worker():
            while True:
                with qlock:
                    if not queue:
                        return
                    _node, steps = queue.pop(0)
                failed = False
                for s in steps:
                    if failed or stop.is_set():
                        self._set_step(req, s, status="skipped")
                        continue
                    self._set_step(req, s, status="running", start=_now())
                    try:
                        resp, dur_ms = self.run_fn(s["node"], s["exec"], s["timeout"])
                    except Exception as e:        # never lose the worker
                        resp, dur_ms = {"rc": 1, "stdout": "", "stderr": str(e), "truncated": False,
                                        "error": "exception"}, 0
                    ok = resp.get("rc") == 0 and not resp.get("error")
                    self._set_step(req, s, status="done" if ok else "failed", rc=resp.get("rc"),
                                   stdout=resp.get("stdout", ""), stderr=resp.get("stderr", ""),
                                   truncated=resp.get("truncated", False), error=resp.get("error"),
                                   dur_ms=dur_ms, end=_now())
                    self.audit(event="step", id=req.id, client=req.client, index=s["index"],
                               node=s["node"], exec=s["exec"], rc=resp.get("rc"),
                               error=resp.get("error"), dur_ms=dur_ms)
                    if not ok:
                        failed = True
                        if req.mode == "stop":
                            stop.set()

        n = max(1, min(req.parallel, len(queue)))
        threads = [threading.Thread(target=worker, daemon=True) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        with self.cond:
            req.finished = _now()
            req.status = "done" if all(s["status"] == "done" for s in req.steps) else "failed"
            self.cond.notify_all()
            view_token = self.view_tokens.get(req.id)
        self.audit(event="finished", id=req.id, client=req.client, status=req.status,
                   summary=req.summary())
        if req.needs_approval and self.notifier is not None:
            try:
                self.notifier.result(req, view_token)
            except (OSError, urllib.error.URLError, ValueError) as e:
                if self.log:
                    self.log.warning("result push for %s failed: %s", req.id, e)

    def _set_step(self, req, step, **fields):
        with self.cond:
            step.update(fields)
            self.cond.notify_all()
