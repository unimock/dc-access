"""Tests for requests, approval and batch requests (approvals.py, broker.handle_request).

No container, no ssh, no ntfy: run_fn and Notifier are fakes.
Run in the repo root:  python3 -I -m unittest discover -s tests
"""

import os
import sys
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build"))

import approvals  # noqa: E402
import broker  # noqa: E402
from approvals import Store, groups_of, request_hash  # noqa: E402
from policy import Policy  # noqa: E402


class FakeNotifier:
    def __init__(self, fail=False):
        self.approvals = []   # (req, tokens)
        self.results = []
        self.fail = fail

    def approval(self, req, tokens):
        if self.fail:
            raise OSError("ntfy down")
        self.approvals.append((req, tokens))

    def result(self, req, view_token):
        self.results.append((req.id, req.status))


class FakeRun:
    """run_fn: rc per (node, exec) from a table, records calls and concurrency."""

    def __init__(self, rcs=None, delay=0.0):
        self.rcs = rcs or {}
        self.delay = delay
        self.calls = []
        self.lock = threading.Lock()
        self.active = {}          # node -> running calls
        self.max_same_node = 0
        self.max_total = 0
        self.total = 0

    def __call__(self, node, cmd, timeout):
        with self.lock:
            self.calls.append((node, cmd))
            self.active[node] = self.active.get(node, 0) + 1
            self.total += 1
            self.max_same_node = max(self.max_same_node, self.active[node])
            self.max_total = max(self.max_total, self.total)
        time.sleep(self.delay)
        with self.lock:
            self.active[node] -= 1
            self.total -= 1
        rc = self.rcs.get((node, cmd), 0)
        return {"rc": rc, "stdout": f"out {node}", "stderr": "" if rc == 0 else "boom",
                "truncated": False}, 1


def step(node, cmd, timeout=60):
    return {"node": node, "command": cmd, "exec": cmd, "timeout": timeout, "effect": "approve", "rule": 1}


def wait_final(store, rid, client="ki"):
    for _ in range(200):
        r = store.get(rid, client, wait=1)
        if r["status"] not in ("pending", "running"):
            return r
    raise AssertionError("request did not finish")


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.audit = []
        self.run = FakeRun()
        self.ntfy = FakeNotifier()
        self.store = Store(self.run, self.ntfy, lambda **e: self.audit.append(e))

    def test_approve_runs_and_pushes_result(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        self.assertEqual(req.status, "pending")
        self.assertEqual(len(self.ntfy.approvals), 1)
        self.assertEqual(self.run.calls, [])            # nothing without approval
        tokens = self.ntfy.approvals[0][1]
        code, _ = self.store.decide(req.id, "approve", tokens["approve"])
        self.assertEqual(code, "ok")
        r = wait_final(self.store, req.id)
        self.assertEqual(r["status"], "done")
        self.assertEqual(r["rc"], 0)
        self.assertEqual(self.run.calls, [("node1", "uptime")])
        self.assertEqual(self.ntfy.results, [(req.id, "done")])

    def test_deny(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        tokens = self.ntfy.approvals[0][1]
        self.assertEqual(self.store.decide(req.id, "deny", tokens["deny"])[0], "ok")
        r = self.store.get(req.id, "ki")
        self.assertEqual(r["status"], "denied")
        self.assertEqual(self.run.calls, [])

    def test_tokens_are_not_interchangeable_and_single_use(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        tokens = self.ntfy.approvals[0][1]
        # the deny token cannot approve, neither can the view token
        self.assertEqual(self.store.decide(req.id, "approve", tokens["deny"])[0], "bad-token")
        self.assertEqual(self.store.decide(req.id, "approve", tokens["view"])[0], "bad-token")
        self.assertEqual(self.store.decide(req.id, "approve", "x" * 32)[0], "bad-token")
        self.assertEqual(self.store.decide(req.id, "deny", tokens["deny"])[0], "ok")
        # after the decision both tokens are invalidated
        self.assertEqual(self.store.decide(req.id, "approve", tokens["approve"])[0], "bad-token")
        self.assertEqual(self.run.calls, [])

    def test_expire(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")], approval_timeout=1)
        tokens = self.ntfy.approvals[0][1]
        self.store.reap(now=time.time() + 5)
        self.assertEqual(self.store.get(req.id, "ki")["status"], "expired")
        self.assertEqual(self.store.decide(req.id, "approve", tokens["approve"])[0], "bad-token")
        self.assertEqual(self.run.calls, [])

    def test_expired_but_not_reaped_cannot_be_approved(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")], approval_timeout=1)
        tokens = self.ntfy.approvals[0][1]
        req.expires = time.time() - 1
        self.assertEqual(self.store.decide(req.id, "approve", tokens["approve"])[0], "expired")
        self.assertEqual(self.run.calls, [])

    def test_no_notifier_or_push_failure(self):
        st = Store(self.run, None)
        with self.assertRaises(OSError):
            st.create("ki", "run", "t", [step("node1", "uptime")])
        self.assertEqual(st.list(), [])
        st = Store(self.run, FakeNotifier(fail=True))
        with self.assertRaises(OSError):
            st.create("ki", "run", "t", [step("node1", "uptime")])
        self.assertEqual(st.list(), [])

    def test_other_client_cannot_see(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        self.assertIsNone(self.store.get(req.id, "webui"))
        self.assertIsNotNone(self.store.get(req.id, "host"))
        self.assertEqual(self.store.list("webui"), [])

    def test_view_token(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        tokens = self.ntfy.approvals[0][1]
        self.assertEqual(self.store.view(req.id, tokens["view"])["id"], req.id)
        self.assertIsNone(self.store.view(req.id, tokens["approve"]))

    def test_rate_limit(self):
        req = self.store.create("ki", "run", "t", [step("node1", "uptime")])
        tokens = self.ntfy.approvals[0][1]
        for _ in range(approvals.BAD_TOKEN_MAX):
            self.store.decide(req.id, "approve", "y" * 32)
        self.assertEqual(self.store.decide(req.id, "approve", tokens["approve"])[0], "rate-limited")

    def test_auto_batch_runs_without_push(self):
        req = self.store.create("ki", "batch", "b", [step("node1", "a"), step("node2", "b")],
                                needs_approval=False)
        r = wait_final(self.store, req.id)
        self.assertEqual(r["status"], "done")
        self.assertEqual(self.ntfy.approvals, [])
        self.assertEqual(self.ntfy.results, [])          # no result push notification without approval


class BatchExecTest(unittest.TestCase):
    def run_batch(self, steps, mode="stop", parallel=1, rcs=None, delay=0.0):
        run = FakeRun(rcs, delay)
        store = Store(run, FakeNotifier())
        req = store.create("ki", "batch", "b", steps, mode=mode, parallel=parallel, needs_approval=False)
        return wait_final(store, req.id), run

    def statuses(self, r):
        return [(s["node"], s["exec"], s["status"]) for s in r["steps"]]

    def test_groups_keep_order(self):
        steps = [step("node1", "a"), step("node2", "b"), step("node1", "c")]
        self.assertEqual([(n, [s["exec"] for s in g]) for n, g in groups_of(steps)],
                         [("node1", ["a", "c"]), ("node2", ["b"])])

    def test_stop_skips_everything_after_failure(self):
        steps = [step("node1", "a"), step("node1", "b"), step("node2", "c")]
        r, run = self.run_batch(steps, mode="stop", rcs={("node1", "a"): 1})
        self.assertEqual(r["status"], "failed")
        self.assertEqual(self.statuses(r), [("node1", "a", "failed"), ("node1", "b", "skipped"),
                                            ("node2", "c", "skipped")])
        self.assertEqual(run.calls, [("node1", "a")])

    def test_continue_skips_only_rest_of_group(self):
        steps = [step("node1", "a"), step("node1", "b"), step("node2", "c"), step("node2", "d")]
        r, run = self.run_batch(steps, mode="continue", rcs={("node1", "a"): 1})
        self.assertEqual(self.statuses(r), [("node1", "a", "failed"), ("node1", "b", "skipped"),
                                            ("node2", "c", "done"), ("node2", "d", "done")])
        self.assertEqual(r["status"], "failed")
        self.assertEqual(r["summary"], ["node1 ✗ 0/2", "node2 ✓ 2/2"])

    def test_same_group_never_parallel(self):
        steps = [step("node1", f"s{i}") for i in range(4)] + [step("node2", f"t{i}") for i in range(4)] + \
                [step("node3", "u")]
        r, run = self.run_batch(steps, parallel=3, delay=0.02)
        self.assertEqual(r["status"], "done")
        self.assertEqual(run.max_same_node, 1)
        self.assertGreater(run.max_total, 1)            # groups ran concurrently
        # order within the group is preserved
        self.assertEqual([c for n, c in run.calls if n == "node1"], ["s0", "s1", "s2", "s3"])

    def test_parallel_one_is_sequential(self):
        steps = [step("node1", "a"), step("node2", "b"), step("node3", "c")]
        r, run = self.run_batch(steps, parallel=1, delay=0.01)
        self.assertEqual(run.max_total, 1)
        self.assertEqual(run.calls, [("node1", "a"), ("node2", "b"), ("node3", "c")])

    def test_hash_binds_list_mode_parallel(self):
        steps = [step("node1", "a"), step("node2", "b")]
        h = request_hash("ki", "t", steps, "stop", 1)
        self.assertNotEqual(h, request_hash("ki", "t", steps, "continue", 1))
        self.assertNotEqual(h, request_hash("ki", "t", steps, "stop", 2))
        self.assertNotEqual(h, request_hash("ki", "t", steps[::-1], "stop", 1))
        self.assertNotEqual(h, request_hash("ki", "t", [step("node1", "a"), step("node2", "c")], "stop", 1))
        self.assertNotEqual(h, request_hash("ki", "u", steps, "stop", 1))


POLICY = {
    "default": "approve",
    "batch_max_steps": 5,
    "batch_max_parallel": 2,
    "rules": [
        {"effect": "deny", "nodes": ["*"], "commands": ["reboot", "poweroff"]},
        {"effect": "allow", "clients": ["ki"], "node_types": ["dcc"],
         "commands": ["dc ls nodes --json"]},
        {"effect": "approve", "clients": ["ki"], "node_types": ["dcc"],
         "commands": ["dc addapps update --app={app} {node}"],
         "params": {"app": "dc-env|mde-env", "node": "[a-z0-9][a-z0-9-]*"}},
    ],
}


class FakeServer:
    def __init__(self, notifier=True):
        self.known_nodes = {"node1", "node2", "manager", "wg-x"}
        self.node_types = {"node1": "dcc", "node2": "dcc", "manager": "dcc", "wg-x": "dock"}
        self.policy = Policy(POLICY)
        self.ntfy = FakeNotifier() if notifier else None
        self.run = FakeRun()
        self.store = Store(self.run, self.ntfy)


class BrokerBatchTest(unittest.TestCase):
    def setUp(self):
        self.srv = FakeServer()

    def batch(self, steps, **kw):
        obj = {"op": "batch", "client": "ki", "title": "Rollout dc-env 1.45.3", "steps": steps, **kw}
        return broker.handle_request(obj, self.srv)[0]

    def test_rollout_needs_one_approval(self):
        resp = self.batch([{"node": "node1", "command": "dc addapps update --app=dc-env node1"},
                           {"node": "node2", "command": "dc addapps update --app=dc-env node4"}],
                          mode="continue", parallel=2)
        self.assertEqual(resp["status"], "pending")
        self.assertEqual(len(self.srv.ntfy.approvals), 1)
        self.assertEqual(self.srv.run.calls, [])

    def test_all_allow_runs_immediately(self):
        resp = self.batch([{"node": "node1", "command": "dc ls nodes --json"},
                           {"node": "node2", "command": "dc ls nodes --json"}])
        self.assertEqual(resp["status"], "running")
        self.assertEqual(self.srv.ntfy.approvals, [])
        r = wait_final(self.srv.store, resp["id"])
        self.assertEqual(r["status"], "done")

    def test_deny_step_rejects_whole_batch(self):
        resp = self.batch([{"node": "node1", "command": "dc ls nodes --json"},
                           {"node": "node2", "command": "reboot"}])
        self.assertEqual(resp["error"], "not-allowed")
        self.assertEqual(resp["step"], 1)
        self.assertEqual(self.srv.store.list(), [])

    def test_shell_chars_rejected(self):
        for cmd in ["dc ls nodes --json; reboot", "dc addapps update --app=dc-env $(id)",
                    "echo 'x'", "a\nb", "dc ls | cat"]:
            resp = self.batch([{"node": "node1", "command": cmd}])
            self.assertEqual(resp.get("error"), "bad-command", cmd)
        self.assertEqual(self.srv.ntfy.approvals, [])

    def test_limits(self):
        many = [{"node": "node1", "command": "dc ls nodes --json"}] * 6
        self.assertEqual(self.batch(many)["error"], "bad-request")
        one = [{"node": "node1", "command": "dc ls nodes --json"}]
        self.assertEqual(self.batch(one, parallel=3)["error"], "bad-request")
        self.assertEqual(self.batch(one, mode="later")["error"], "bad-request")
        self.assertEqual(self.batch([{"node": "nope", "command": "uptime"}])["error"], "unknown-node")
        self.assertEqual(self.batch([{"node": "node1", "command": "-oProxyCommand=x"}])["error"], "bad-command")

    def test_unknown_app_falls_to_default_approve(self):
        # app not in the list -> no rule matches -> default approve (push notification, user decides)
        resp = self.batch([{"node": "node1", "command": "dc addapps update --app=evil node1"}])
        self.assertEqual(resp["status"], "pending")

    def test_no_ntfy(self):
        self.srv = FakeServer(notifier=False)
        resp = self.batch([{"node": "node1", "command": "dc addapps update --app=dc-env node1"}])
        self.assertEqual(resp["error"], "approval-unavailable")
        resp, _ = broker.handle_request({"op": "run", "client": "ki", "node": "node1",
                                         "command": "cat /etc/hostname"}, self.srv)
        self.assertEqual(resp["error"], "approval-unavailable")

    def test_run_approve_keeps_command_verbatim(self):
        resp, audit = broker.handle_request({"op": "run", "client": "ki", "node": "node1",
                                             "command": "grep machine_id ~/dc/nodes/node9/node.yml"}, self.srv)
        self.assertEqual(resp["status"], "pending")
        req, _ = self.srv.ntfy.approvals[0]
        self.assertEqual(req.steps[0]["exec"], "grep machine_id ~/dc/nodes/node9/node.yml")
        self.assertEqual(audit["decision"], "pending")

    def test_get_and_decide_ops(self):
        resp = self.batch([{"node": "node1", "command": "dc addapps update --app=dc-env node1"}])
        rid = resp["id"]
        got = broker.handle_request({"op": "get", "client": "ki", "id": rid}, self.srv)[0]
        self.assertEqual(got["request"]["status"], "pending")
        other = broker.handle_request({"op": "get", "client": "webui", "id": rid}, self.srv)[0]
        self.assertEqual(other["error"], "not-found")
        tokens = self.srv.ntfy.approvals[0][1]
        dec = broker.handle_request({"op": "decide", "id": rid, "decision": "approve",
                                     "token": tokens["approve"]}, self.srv)[0]
        self.assertEqual(dec["result"], "ok")
        r = wait_final(self.srv.store, rid)
        self.assertEqual(r["status"], "done")
        self.assertEqual(self.srv.run.calls, [("node1", "dc addapps update --app=dc-env node1")])


if __name__ == "__main__":
    unittest.main()
