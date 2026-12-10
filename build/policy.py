#!/usr/bin/env python3
"""policy - rule set of the dc-broker: which command may a client run on a node?

Policy file (YAML), the first matching rule wins, otherwise `default`:

    default: approve            # allow | approve | deny
    approval_timeout: 600       # approval via ntfy: valid this long without a click (s)
    batch_max_steps: 50         # batch request: at most this many steps
    batch_max_parallel: 1       # batch request: at most this many groups (ssh targets) at once
    groups:                     # optional: client groups, used in rules as "@name"
      agents: [agent, agent2]
    rules:
      - effect: allow           # allow | approve | deny
        clients: ["@agents", ops]   # optional, default ["*"]; names, "@group" or "*"
        nodes: ["*"]            # optional, default ["*"]
        node_types: [dcc]       # optional, default ["*"]: type from <nodes>/<node>/node.yml
        commands:
          - "dc ls apps --json"
          - "dc ls {kind} --json"
        params:
          kind: "apps|nodes"

Matching (security-relevant):
  - Command and template are split into tokens and compared token by token;
    the number of tokens must be equal.
  - `{name}` matches exactly one token that fully matches `params.name`
    (re.fullmatch) and consists only of SAFE_CHARS. Fixed text before/after it in the same
    token is allowed (e.g. `--app={app}`): the whole token must then match prefix + regex + suffix.
  - `allow` requires the ENTIRE command to consist only of SAFE_CHARS and spaces -
    shell special characters, quotes, tabs and newlines can never become `allow`.
    What gets executed is the reassembled " ".join(tokens).
  - `node_types` without "*": the rule applies only to nodes whose type is known and
    listed (unknown type -> rule does not match, fail-closed).
  - Client groups (`groups:`) are expanded when the policy is loaded. A rule referring to an unknown
    group, an empty group, an invalid member name or `host` as a group member makes the policy
    invalid (fail-closed). `/policy` never shows group members.
  - `"*"` as the whole command matches everything. With `allow` it is only permitted if
    `clients` is given explicitly (without "*") - the original command is then executed.

The module imports yaml only in load_policy(), so the tests run without PyYAML.
"""

import re
import shlex

EFFECTS = ("allow", "approve", "deny")
SAFE_TOKEN_RE = re.compile(r"[A-Za-z0-9._:/=@+-]+")
SAFE_COMMAND_RE = re.compile(r"[A-Za-z0-9._:/=@+ -]+")
PARAM_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
NAME_RE = re.compile(r"[A-Za-z0-9._-]+")

_TOP_KEYS = {"default", "approval_timeout", "batch_max_steps", "batch_max_parallel", "groups", "rules"}
_RULE_KEYS = {"effect", "clients", "nodes", "node_types", "commands", "params", "comment"}


class PolicyError(ValueError):
    """Invalid policy (aborts startup = fail-closed)."""


def safe_exec(command):
    """Normalized command (" ".join(tokens)) if it consists only of SAFE_CHARS, otherwise None.
    Required for steps of a batch request (unambiguous display in the push)."""
    if not isinstance(command, str) or SAFE_COMMAND_RE.fullmatch(command) is None:
        return None
    tokens = _tokenize(command)
    return " ".join(tokens) if tokens else None


def _tokenize(command):
    """Splits a command into tokens; None if it cannot be split."""
    try:
        return shlex.split(command)
    except ValueError:
        return None


class _Template:
    def __init__(self, text, params):
        self.text = text
        self.wildcard = text == "*"
        self.tokens = []          # list of (literal|None, regex|None)
        if self.wildcard:
            return
        # template without parameters may only contain safe characters (no quotes/shell characters),
        # so the displayed template corresponds exactly to what matches
        if not SAFE_COMMAND_RE.fullmatch(PARAM_RE.sub("x", text)):
            raise PolicyError(f"Invalid characters in template {text!r}")
        toks = _tokenize(text)
        if not toks:
            raise PolicyError(f"Command template cannot be split: {text!r}")
        for tok in toks:
            found = PARAM_RE.findall(tok)
            if len(found) > 1:
                raise PolicyError(f"At most one parameter per token: {tok!r} in {text!r}")
            if found:
                name = found[0]
                if name not in params:
                    raise PolicyError(f"Parameter {{{name}}} in {text!r} has no entry under params")
                # fixed text before/after the parameter (e.g. --app={app}) must itself be safe
                prefix, suffix = tok.split("{" + name + "}", 1)
                for lit in (prefix, suffix):
                    if lit and not SAFE_TOKEN_RE.fullmatch(lit):
                        raise PolicyError(f"Invalid characters in template {text!r}: {tok!r}")
                if prefix or suffix:
                    regex = re.compile(re.escape(prefix) + "(?:" + params[name].pattern + ")" + re.escape(suffix))
                else:
                    regex = params[name]
                self.tokens.append((None, regex))
            elif not SAFE_TOKEN_RE.fullmatch(tok):
                raise PolicyError(f"Invalid characters in template {text!r}: {tok!r}")
            else:
                self.tokens.append((tok, None))

    def match(self, tokens):
        if self.wildcard:
            return True
        if tokens is None or len(tokens) != len(self.tokens):
            return False
        for tok, (literal, regex) in zip(tokens, self.tokens):
            if literal is not None:
                if tok != literal:
                    return False
            elif not (SAFE_TOKEN_RE.fullmatch(tok) and regex.fullmatch(tok)):
                return False
        return True


class _Rule:
    def __init__(self, index, raw, groups=None):
        if not isinstance(raw, dict):
            raise PolicyError(f"Rule {index}: not a mapping")
        unknown = set(raw) - _RULE_KEYS
        if unknown:
            raise PolicyError(f"Rule {index}: unknown keys {sorted(unknown)}")
        self.index = index
        self.effect = raw.get("effect")
        if self.effect not in EFFECTS:
            raise PolicyError(f"Rule {index}: effect must be one of {EFFECTS}")
        self.clients = _client_list(raw.get("clients", ["*"]), f"Rule {index}: clients", groups or {})
        self.nodes = _name_list(raw.get("nodes", ["*"]), f"Rule {index}: nodes")
        self.node_types = _name_list(raw.get("node_types", ["*"]), f"Rule {index}: node_types")

        params_raw = raw.get("params") or {}
        if not isinstance(params_raw, dict):
            raise PolicyError(f"Rule {index}: params must be a mapping")
        self.params_raw = {}
        params = {}
        for name, pattern in params_raw.items():
            if not isinstance(name, str) or not isinstance(pattern, str):
                raise PolicyError(f"Rule {index}: params entries must be strings")
            try:
                params[name] = re.compile(pattern)
            except re.error as e:
                raise PolicyError(f"Rule {index}: invalid regex for {name!r}: {e}") from e
            self.params_raw[name] = pattern

        commands = raw.get("commands")
        if not isinstance(commands, list) or not commands or \
                not all(isinstance(c, str) and c for c in commands):
            raise PolicyError(f"Rule {index}: commands must be a non-empty list of strings")
        self.templates = [_Template(c, params) for c in commands]

        if self.effect == "allow" and any(t.wildcard for t in self.templates) and "*" in self.clients:
            raise PolicyError(f"Rule {index}: allow with commands \"*\" only with explicitly listed clients")

    def applies(self, client, node, node_type=None):
        return ("*" in self.clients or client in self.clients) and \
               ("*" in self.nodes or node in self.nodes) and \
               ("*" in self.node_types or (node_type is not None and node_type in self.node_types))

    def describe(self):
        d = {"rule": self.index, "effect": self.effect, "nodes": self.nodes,
             "commands": [t.text for t in self.templates]}
        if "*" not in self.node_types:
            d["node_types"] = self.node_types
        if self.params_raw:
            d["params"] = self.params_raw
        return d


def _client_list(value, what, groups):
    """clients of a rule: names, "*" or "@group" (expanded). Returns the expanded list."""
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{what} must be a non-empty list")
    out = []
    for v in value:
        if isinstance(v, str) and v.startswith("@"):
            name = v[1:]
            if name not in groups:
                raise PolicyError(f"{what}: unknown group {v!r}")
            out.extend(m for m in groups[name] if m not in out)
        elif isinstance(v, str) and (v == "*" or NAME_RE.fullmatch(v)):
            if v not in out:
                out.append(v)
        else:
            raise PolicyError(f"{what}: invalid entry {v!r}")
    return out


def _groups(raw):
    """groups: {name: [client, ...]} -> validated dict."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise PolicyError("groups must be a mapping")
    groups = {}
    for name, members in raw.items():
        if not isinstance(name, str) or not NAME_RE.fullmatch(name):
            raise PolicyError(f"groups: invalid group name {name!r}")
        if not isinstance(members, list) or not members:
            raise PolicyError(f"groups: {name} must be a non-empty list")
        for m in members:
            if not isinstance(m, str) or not NAME_RE.fullmatch(m):
                raise PolicyError(f"groups: {name}: invalid member {m!r}")
            if m == "host":
                raise PolicyError(f"groups: {name}: 'host' cannot be a group member")
        groups[name] = list(dict.fromkeys(members))
    return groups


def _name_list(value, what):
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{what} must be a non-empty list")
    for v in value:
        if not isinstance(v, str) or not (v == "*" or NAME_RE.fullmatch(v)):
            raise PolicyError(f"{what}: invalid entry {v!r}")
    return list(value)


def _pos_int(value, what):
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise PolicyError(f"{what} must be a positive integer")
    return value


class Policy:
    def __init__(self, raw):
        if not isinstance(raw, dict):
            raise PolicyError("Policy must be a mapping")
        unknown = set(raw) - _TOP_KEYS
        if unknown:
            raise PolicyError(f"unknown keys {sorted(unknown)}")
        self.default = raw.get("default", "approve")
        if self.default not in EFFECTS:
            raise PolicyError(f"default must be one of {EFFECTS}")
        timeout = raw.get("approval_timeout", 600)
        if not isinstance(timeout, int) or timeout <= 0:
            raise PolicyError("approval_timeout must be a positive integer")
        self.approval_timeout = timeout
        self.batch_max_steps = _pos_int(raw.get("batch_max_steps", 50), "batch_max_steps")
        self.batch_max_parallel = _pos_int(raw.get("batch_max_parallel", 1), "batch_max_parallel")
        rules = raw.get("rules", [])
        if not isinstance(rules, list):
            raise PolicyError("rules must be a list")
        self.groups = _groups(raw.get("groups"))
        self.rules = [_Rule(i, r, self.groups) for i, r in enumerate(rules)]

    def decide(self, client, node, command, node_type=None):
        """Returns (effect, rule_index|None, exec_command|None).

        node_type: type of the node (node.yml `type`), None = unknown.

        exec_command is only set for allow: the command to execute.
        rule_index None means: no rule matched, `default` applies.
        """
        tokens = _tokenize(command)
        safe = tokens is not None and bool(tokens) and SAFE_COMMAND_RE.fullmatch(command) is not None
        for rule in self.rules:
            if not rule.applies(client, node, node_type):
                continue
            for tpl in rule.templates:
                if not tpl.match(tokens):
                    continue
                if rule.effect != "allow":
                    return rule.effect, rule.index, None
                if tpl.wildcard:
                    return "allow", rule.index, command
                if safe:
                    return "allow", rule.index, " ".join(tokens)
                # an unsafe command can never become allow -> next rule
        effect = self.default
        if effect == "allow" and not safe:
            effect = "approve"
        return effect, None, (" ".join(tokens) if effect == "allow" else None)

    def describe(self, client):
        """The rules that apply to `client` (order = evaluation order)."""
        return {
            "client": client,
            "default": self.default,
            "approval_timeout": self.approval_timeout,
            "batch_max_steps": self.batch_max_steps,
            "batch_max_parallel": self.batch_max_parallel,
            "rules": [r.describe() for r in self.rules
                      if "*" in r.clients or client in r.clients],
        }


def load_policy(path):
    import yaml  # lazy: tests run without PyYAML
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except OSError as e:
        raise PolicyError(f"Policy {path} not readable: {e}") from e
    except yaml.YAMLError as e:
        raise PolicyError(f"Policy {path} is not valid YAML: {e}") from e
    return Policy(raw)
