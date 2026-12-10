"""Tests for the policy engine (runs without PyYAML).

Run in the repo root:  python3 -I -m unittest discover -s tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "build"))

from policy import Policy, PolicyError  # noqa: E402

BASE = {
    "default": "approve",
    "rules": [
        {"effect": "deny", "nodes": ["*"], "commands": ["reboot", "poweroff"]},
        {"effect": "allow", "clients": ["host"], "commands": ["*"]},
        {"effect": "allow", "clients": ["ki"], "nodes": ["*"],
         "commands": ["dc ls apps --json", "dc ls nodes --json"]},
        {"effect": "allow", "nodes": ["manager"], "commands": ["dcc versions {area}"],
         "params": {"area": "addapps|images"}},
    ],
}


class DecideTest(unittest.TestCase):
    def setUp(self):
        self.p = Policy(BASE)

    def d(self, cmd, client="ki", node="manager"):
        return self.p.decide(client, node, cmd)

    def test_allow_exact(self):
        self.assertEqual(self.d("dc ls apps --json"), ("allow", 2, "dc ls apps --json"))
        self.assertEqual(self.d("dc ls nodes --json", node="node1"), ("allow", 2, "dc ls nodes --json"))

    def test_allow_normalizes_spaces(self):
        self.assertEqual(self.d("  dc  ls apps   --json "), ("allow", 2, "dc ls apps --json"))

    def test_allow_script_path(self):
        # script without parameters, on one node only (e.g. dc-reports on manager)
        p = Policy({"default": "approve", "rules": [
            {"effect": "allow", "clients": ["ki"], "nodes": ["manager"],
             "commands": ["/root/scripts/dc-reports"]}]})
        s = "/root/scripts/dc-reports"
        self.assertEqual(p.decide("ki", "manager", s), ("allow", 0, s))
        self.assertEqual(p.decide("ki", "node1", s), ("approve", None, None))
        self.assertEqual(p.decide("ki", "manager", s + " x"), ("approve", None, None))
        self.assertEqual(p.decide("ki", "manager", s + ";id"), ("approve", None, None))

    def test_allow_git_root(self):
        # git in /root on the manager: only the three fixed commands
        p = Policy({"default": "approve", "rules": [
            {"effect": "allow", "clients": ["ki"], "nodes": ["manager"],
             "commands": ["git -C /root status --porcelain", "git -C /root pull --ff-only",
                          "git -C /root log -1 --oneline"]}]})
        for s in ["git -C /root status --porcelain", "git -C /root pull --ff-only",
                  "git -C /root log -1 --oneline"]:
            self.assertEqual(p.decide("ki", "manager", s), ("allow", 0, s))
            self.assertEqual(p.decide("ki", "node1", s), ("approve", None, None))
        for s in ["git -C /root pull", "git -C /root pull --ff-only origin task/x",
                  "git -C /root reset --hard", "git -C /etc pull --ff-only",
                  "git -C /root pull --ff-only; id", "git -C /root log -1 --oneline -p"]:
            self.assertEqual(p.decide("ki", "manager", s), ("approve", None, None))

    def test_injection_never_allowed(self):
        for cmd in [
            "dc ls apps --json; reboot",
            "dc ls apps --json;reboot",
            "dc ls apps --json && reboot",
            "dc ls apps --json | sh",
            "dc ls apps $(reboot)",
            "dc ls apps `reboot`",
            "dc ls apps --json\nreboot",
            "dc ls apps --json > /etc/passwd",
            "dc ls apps --json &",
            "'dc' ls apps --json",
            'dc ls apps "--json"',
            "dc\tls apps --json",
            "dc ls apps --json #",
            "dc ls apps ~",
        ]:
            with self.subTest(cmd=cmd):
                effect, _, exe = self.d(cmd)
                self.assertNotEqual(effect, "allow")
                self.assertIsNone(exe)

    def test_extra_or_missing_tokens(self):
        self.assertEqual(self.d("dc ls apps --json --all")[0], "approve")
        self.assertEqual(self.d("dc ls apps")[0], "approve")
        self.assertEqual(self.d("dc ls")[0], "approve")

    def test_unparsable(self):
        self.assertEqual(self.d("dc ls 'apps"), ("approve", None, None))

    def test_client_filter(self):
        self.assertEqual(self.d("dc ls apps --json", client="webui")[0], "approve")

    def test_params(self):
        self.assertEqual(self.d("dcc versions addapps", client="webui"),
                         ("allow", 3, "dcc versions addapps"))
        self.assertEqual(self.d("dcc versions images")[0], "allow")
        # fullmatch: no partial matches
        self.assertEqual(self.d("dcc versions addappsX")[0], "approve")
        self.assertEqual(self.d("dcc versions xaddapps")[0], "approve")
        # wrong node
        self.assertEqual(self.d("dcc versions addapps", node="node1")[0], "approve")

    def test_first_rule_wins(self):
        # deny before host allow
        self.assertEqual(self.d("reboot", client="host"), ("deny", 0, None))

    def test_host_wildcard_passes_original(self):
        cmd = "uptime; df -h"
        self.assertEqual(self.d(cmd, client="host"), ("allow", 1, cmd))

    def test_default(self):
        self.assertEqual(self.d("uptime"), ("approve", None, None))
        p = Policy({"default": "deny", "rules": []})
        self.assertEqual(p.decide("ki", "manager", "uptime"), ("deny", None, None))

    def test_default_allow_still_safe(self):
        p = Policy({"default": "allow", "rules": []})
        self.assertEqual(p.decide("ki", "manager", "uptime"), ("allow", None, "uptime"))
        self.assertEqual(p.decide("ki", "manager", "uptime; reboot")[0], "approve")

    def test_describe(self):
        d = self.p.describe("ki")
        self.assertEqual(d["default"], "approve")
        self.assertEqual([r["rule"] for r in d["rules"]], [0, 2, 3])
        self.assertEqual(d["rules"][2]["params"], {"area": "addapps|images"})


class ValidateTest(unittest.TestCase):
    def bad(self, raw):
        with self.assertRaises(PolicyError):
            Policy(raw)

    def test_wildcard_allow_needs_clients(self):
        self.bad({"rules": [{"effect": "allow", "commands": ["*"]}]})
        self.bad({"rules": [{"effect": "allow", "clients": ["*"], "commands": ["*"]}]})
        Policy({"rules": [{"effect": "approve", "commands": ["*"]}]})

    def test_invalid(self):
        self.bad([])
        self.bad({"default": "maybe"})
        self.bad({"unknown": 1})
        self.bad({"rules": [{"effect": "allow"}]})
        self.bad({"rules": [{"effect": "allow", "commands": []}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["x"], "foo": 1}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["dc {x}"]}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["dc a{x}{y}"], "params": {"x": "a", "y": "b"}}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["dc {x}"], "params": {"x": "("}}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["dc 'a"]}]})
        self.bad({"rules": [{"effect": "allow", "commands": ["dc a;b"]}]})
        self.bad({"rules": [{"effect": "allow", "nodes": ["a b"], "commands": ["x"]}]})
        self.bad({"approval_timeout": 0})




class NodeTypesTest(unittest.TestCase):
    RAW = {
        "default": "approve",
        "rules": [
            {"effect": "allow", "clients": ["ki"], "node_types": ["dc", "dcc"],
             "commands": ["dc ls apps --json"]},
            {"effect": "allow", "clients": ["ki"], "node_types": ["sshd", "dock", "dc", "dcc"],
             "commands": ["uptime"]},
        ],
    }

    def setUp(self):
        self.p = Policy(self.RAW)

    def test_type_matches(self):
        self.assertEqual(self.p.decide("ki", "node1", "dc ls apps --json", "dcc"),
                         ("allow", 0, "dc ls apps --json"))
        self.assertEqual(self.p.decide("ki", "door", "uptime", "sshd"), ("allow", 1, "uptime"))

    def test_type_mismatch_falls_through(self):
        self.assertEqual(self.p.decide("ki", "door", "dc ls apps --json", "sshd"), ("approve", None, None))
        self.assertEqual(self.p.decide("ki", "x", "uptime", "ping"), ("approve", None, None))

    def test_unknown_type_is_fail_closed(self):
        self.assertEqual(self.p.decide("ki", "node1", "dc ls apps --json"), ("approve", None, None))
        self.assertEqual(self.p.decide("ki", "node1", "dc ls apps --json", None), ("approve", None, None))

    def test_rules_without_node_types_ignore_type(self):
        p = Policy({"rules": [{"effect": "allow", "clients": ["ki"], "commands": ["uptime"]}]})
        self.assertEqual(p.decide("ki", "node1", "uptime"), ("allow", 0, "uptime"))
        self.assertEqual(p.decide("ki", "node1", "uptime", "ping"), ("allow", 0, "uptime"))

    def test_describe_shows_node_types(self):
        rules = self.p.describe("ki")["rules"]
        self.assertEqual(rules[0]["node_types"], ["dc", "dcc"])
        p = Policy({"rules": [{"effect": "allow", "clients": ["ki"], "commands": ["uptime"]}]})
        self.assertNotIn("node_types", p.describe("ki")["rules"][0])

    def test_invalid_node_types(self):
        for bad in ([], "dc", ["d c"], [1]):
            with self.assertRaises(PolicyError):
                Policy({"rules": [{"effect": "allow", "clients": ["ki"], "node_types": bad,
                                   "commands": ["uptime"]}]})


class EmbeddedParamTest(unittest.TestCase):
    """Parameter with fixed text in the same token, e.g. --app={app}."""

    def setUp(self):
        self.p = Policy({"default": "deny", "rules": [
            {"effect": "allow", "clients": ["ki"], "commands": ["dc addapps update --app={app} {node}"],
             "params": {"app": "dc-env|mde-env", "node": "[a-z0-9][a-z0-9-]*"}}]})

    def d(self, cmd):
        return self.p.decide("ki", "node1", cmd)[0]

    def test_match(self):
        self.assertEqual(self.d("dc addapps update --app=dc-env node1"), "allow")
        self.assertEqual(self.d("dc addapps update --app=mde-env ws-1"), "allow")

    def test_no_match(self):
        for cmd in ["dc addapps update --app=evil node1",
                    "dc addapps update --app=dc-envx node1",        # whole alternative, not a prefix
                    "dc addapps update --app=xdc-env node1",
                    "dc addapps update --apps=dc-env node1",
                    "dc addapps update dc-env node1",
                    "dc addapps update --app= node1",
                    "dc addapps update --app=dc-env node1;id",
                    "dc addapps update --app=dc-env Vw"]:
            self.assertEqual(self.d(cmd), "deny", cmd)

    def test_bad_templates(self):
        for tpl, params in [("x --a={p}{q}", {"p": "a", "q": "b"}),
                            ("x 'a'{p}", {"p": "a"}),
                            ("x --a={p}", {})]:
            with self.assertRaises(PolicyError):
                Policy({"rules": [{"effect": "allow", "clients": ["ki"], "commands": [tpl],
                                   "params": params}]})


class GroupTest(unittest.TestCase):
    def setUp(self):
        self.p = Policy({"default": "deny",
                         "groups": {"agents": ["agent", "agent2"], "ops": ["mok"]},
                         "rules": [
                             {"effect": "allow", "clients": ["@agents"], "commands": ["uptime"]},
                             {"effect": "approve", "clients": ["@ops", "agent"], "commands": ["dc app {a} up"],
                              "params": {"a": "web"}},
                             {"effect": "allow", "clients": ["@ops"], "commands": ["*"]}]})

    def test_members_get_rule(self):
        self.assertEqual(self.p.decide("agent", "n", "uptime")[0], "allow")
        self.assertEqual(self.p.decide("agent2", "n", "uptime")[0], "allow")
        self.assertEqual(self.p.decide("mok", "n", "uptime")[0], "allow")       # via rule 2 ("*")
        self.assertEqual(self.p.decide("other", "n", "uptime")[0], "deny")
        self.assertEqual(self.p.decide("host", "n", "uptime")[0], "deny")

    def test_mixed_names_and_groups(self):
        self.assertEqual(self.p.decide("agent", "n", "dc app web up")[0], "approve")
        self.assertEqual(self.p.decide("mok", "n", "dc app web up")[0], "approve")
        self.assertEqual(self.p.decide("agent2", "n", "dc app web up")[0], "deny")

    def test_group_counts_as_explicit_for_allow_wildcard(self):
        self.assertEqual(self.p.decide("mok", "n", "cat /etc/hostname")[0], "allow")
        self.assertEqual(self.p.decide("agent", "n", "cat /etc/hostname")[0], "deny")

    def test_describe_hides_members(self):
        d = self.p.describe("agent")
        self.assertNotIn("groups", d)
        self.assertEqual([r["rule"] for r in d["rules"]], [0, 1])
        self.assertNotIn("mok", str(d))

    def test_invalid_groups(self):
        for raw in [{"groups": {"g": []}, "rules": []},
                    {"groups": {"g": ["host"]}, "rules": []},
                    {"groups": {"g": ["a b"]}, "rules": []},
                    {"groups": {"g x": ["a"]}, "rules": []},
                    {"groups": ["a"], "rules": []},
                    {"groups": {"g": ["a"]}, "rules": [{"effect": "allow", "clients": ["@typo"],
                                                        "commands": ["uptime"]}]},
                    {"rules": [{"effect": "allow", "clients": ["@g"], "commands": ["uptime"]}]}]:
            with self.assertRaises(PolicyError):
                Policy(raw)


if __name__ == "__main__":
    unittest.main()

