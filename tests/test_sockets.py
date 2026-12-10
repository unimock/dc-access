"""Tests: the broker never trusts a client name from the API socket (clients.py, broker.handle_request via="api").

Without container, ssh or ntfy. Run in the repo root:  python3 -I -m unittest discover -s tests
"""

import hashlib
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build"))

import broker  # noqa: E402
from clients import ClientTokens, parse_clients  # noqa: E402
from policy import Policy  # noqa: E402
from test_approvals import FakeNotifier, FakeRun, wait_final  # noqa: E402
from approvals import Store  # noqa: E402

TOKEN_AGENT = "agent-token-0123456789abcdef"
TOKEN_OTHER = "other-token-0123456789abcdef"


def sha(t):
    return hashlib.sha256(t.encode("utf-8")).hexdigest()


CLIENTS = {"clients": [{"name": "agent", "sha256": sha(TOKEN_AGENT)},
                       {"name": "other", "sha256": sha(TOKEN_OTHER)}]}

POLICY = {
    "default": "deny",
    "rules": [
        {"effect": "allow", "clients": ["host"], "commands": ["*"]},
        {"effect": "allow", "clients": ["agent"], "commands": ["dc ls nodes --json"]},
        {"effect": "allow", "clients": ["other"], "commands": ["uptime"]},
        {"effect": "approve", "clients": ["agent"], "commands": ["dc app {app} up"],
         "params": {"app": "web"}},
    ],
}


class Ctx:
    def __init__(self, clients_path):
        self.known_nodes = {"node1", "node2"}
        self.node_types = {"node1": "dcc", "node2": "dcc"}
        self.policy = Policy(POLICY)
        self.run = FakeRun()
        self.ntfy = FakeNotifier()
        self.store = Store(self.run, self.ntfy)
        self.clients = ClientTokens(clients_path, loader=lambda p: CLIENTS)


class ApiSocketTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.close(fd)
        self.ctx = Ctx(self.path)
        # allow runs broker.run_command directly (ssh): use the fake instead
        self._orig_run = broker.run_command
        broker.run_command = self.ctx.run

    def tearDown(self):
        broker.run_command = self._orig_run
        os.unlink(self.path)

    def api(self, obj):
        return broker.handle_request(obj, self.ctx, "api")[0]

    def test_no_token_is_unauthorized(self):
        for obj in [{"op": "run", "node": "node1", "command": "uptime"},
                    {"op": "run", "client": "host", "node": "node1", "command": "uptime"},
                    {"op": "policy", "client": "agent"},
                    {"op": "list"},
                    {"op": "batch", "client": "host", "title": "t",
                     "steps": [{"node": "node1", "command": "uptime"}]}]:
            self.assertEqual(self.api(obj).get("error"), "unauthorized", obj)
        self.assertEqual(self.ctx.run.calls, [])

    def test_unknown_token_is_unauthorized(self):
        resp = self.api({"op": "run", "auth": "wrong-token", "node": "node1", "command": "uptime"})
        self.assertEqual(resp["error"], "unauthorized")
        self.assertEqual(self.ctx.run.calls, [])

    def test_client_field_is_ignored(self):
        # valid agent token, but the request claims to be host resp. other: agent rights apply
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "client": "host", "node": "node1",
                         "command": "cat /etc/shadow"})
        self.assertEqual(resp["error"], "not-allowed")
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "client": "other", "node": "node1",
                         "command": "uptime"})
        self.assertEqual(resp["error"], "not-allowed")
        self.assertEqual(self.ctx.run.calls, [])

    def test_token_gives_its_own_rights(self):
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "node": "node1", "command": "dc ls nodes --json"})
        self.assertEqual(resp["rc"], 0)
        resp = self.api({"op": "run", "auth": TOKEN_OTHER, "node": "node1", "command": "uptime"})
        self.assertEqual(resp["rc"], 0)
        self.assertEqual(self.ctx.run.calls, [("node1", "dc ls nodes --json"), ("node1", "uptime")])

    def test_policy_shows_rules_of_token_client(self):
        pol = self.api({"op": "policy", "auth": TOKEN_AGENT, "client": "host"})["policy"]
        self.assertEqual(pol["client"], "agent")

    def test_requests_of_other_clients_invisible(self):
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "node": "node1", "command": "dc app web up"})
        self.assertEqual(resp["status"], "pending")
        rid = resp["id"]
        self.assertEqual(self.api({"op": "get", "auth": TOKEN_OTHER, "id": rid})["error"], "not-found")
        self.assertEqual(self.api({"op": "get", "auth": TOKEN_OTHER, "client": "host", "id": rid})["error"],
                         "not-found")
        self.assertEqual(self.api({"op": "list", "auth": TOKEN_OTHER})["requests"], [])
        self.assertEqual(self.api({"op": "get", "auth": TOKEN_AGENT, "id": rid})["request"]["id"], rid)

    def test_decide_needs_no_bearer_token(self):
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "node": "node1", "command": "dc app web up"})
        tokens = self.ctx.ntfy.approvals[0][1]
        dec = self.api({"op": "decide", "id": resp["id"], "decision": "approve", "token": tokens["approve"]})
        self.assertEqual(dec["result"], "ok")
        self.assertEqual(wait_final(self.ctx.store, resp["id"], "agent")["status"], "done")

    def test_missing_clients_file_means_no_login(self):
        self.ctx.clients = ClientTokens(self.path + ".missing")
        resp = self.api({"op": "run", "auth": TOKEN_AGENT, "node": "node1", "command": "dc ls nodes --json"})
        self.assertEqual(resp["error"], "unauthorized")


class HostSocketTest(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp()
        os.close(fd)
        self.ctx = Ctx(self.path)
        # allow runs broker.run_command directly (ssh): use the fake instead
        self._orig_run = broker.run_command
        broker.run_command = self.ctx.run

    def tearDown(self):
        broker.run_command = self._orig_run
        os.unlink(self.path)

    def test_host_default_and_client_override(self):
        resp = broker.handle_request({"op": "run", "node": "node1", "command": "cat /etc/hostname"},
                                     self.ctx, "host")[0]
        self.assertEqual(resp["rc"], 0)
        resp = broker.handle_request({"op": "run", "client": "other", "node": "node1",
                                      "command": "cat /etc/hostname"}, self.ctx, "host")[0]
        self.assertEqual(resp["error"], "not-allowed")


class ParseClientsTest(unittest.TestCase):
    def test_reserved_and_invalid(self):
        for raw in [{"clients": [{"name": "host", "sha256": sha("x")}]},
                    {"clients": [{"name": "a b", "sha256": sha("x")}]},
                    {"clients": [{"name": "agent", "sha256": "nothex"}]},
                    {"clients": "agent"}, None]:
            with self.assertRaises(ValueError):
                parse_clients(raw)

    def test_invalid_file_means_no_login(self):
        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            ct = ClientTokens(path, loader=lambda p: {"clients": [{"name": "host", "sha256": sha("t")}]})
            self.assertIsNone(ct.lookup("t"))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
