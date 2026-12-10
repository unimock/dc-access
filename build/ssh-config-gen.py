#!/usr/bin/env python3
"""Generates an OpenSSH client config block per node from the nodes directory.

Usage:  ssh-config-gen.py <nodes-dir>   -> writes the config to stdout

For each subdirectory <name>/ with a node.yml and a set `fqdn`, a `Host <name>`
block is emitted (HostName, Port and all keys from the node's `ssh_config`
mapping). The node name is the directory name. This makes `ssh <nodename>`
work directly in the container.

Compared to the earlier dc.yml variant, two things are replicated that the
dc tool otherwise does when generating dc.yml:
  - `${MDE_DC_HOST_DIR}` (and other ${VAR}) in values are expanded from the
    environment; the default for MDE_DC_HOST_DIR is the nodes directory, so that
    e.g. IdentityFile points to the real key path.
  - For nodes with ssh_config, a container-local ControlPath is added.
"""

import os
import sys

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.stderr.write("ERROR: python3-yaml (PyYAML) is not installed.\n")
    sys.exit(1)

# Container-local control socket directory (see Dockerfile/README).
CONTROL_DIR = "/root/.dc/var/ssh/control"

# Order in which known ssh_config keys are emitted.
# Unknown keys are appended afterwards in file order.
KNOWN_ORDER = [
    "User",
    "IdentityFile",
    "StrictHostKeyChecking",
    "UserKnownHostsFile",
    "ControlMaster",
    "ControlPersist",
    "ControlPath",
]


def is_usable(value):
    """True if the value is usable as a config line (not empty/null/placeholder)."""
    if value is None:
        return False
    if isinstance(value, bool):
        return True  # yes/no -> always usable
    text = str(value).strip()
    if text == "" or text.lower() == "null":
        return False
    # Skip still unresolved shell placeholders like ${FOO}.
    if "${" in text:
        return False
    return True


def fmt(value):
    """Formats a YAML value as an OpenSSH config value.

    PyYAML reads `yes`/`no` as booleans; SSH, however, expects the
    words yes/no (e.g. StrictHostKeyChecking no, ControlPersist yes).
    """
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value).strip()


def expand(value):
    """Expands ${VAR} placeholders (esp. MDE_DC_HOST_DIR) from the environment."""
    if isinstance(value, str):
        return os.path.expandvars(value)
    return value


def emit_node(name, node, out):
    fqdn = node.get("fqdn")
    if not is_usable(fqdn):
        return False  # skip nodes without a reachable target (e.g. type: ping).

    # Only ssh-managed nodes (type sshd/dock/dc, i.e. != ping) get their
    # ${...} placeholders resolved and a ControlPath - exactly the way the
    # dc tool renders dc.yml. For ping nodes, placeholders are left as they are
    # (and discarded by is_usable), and no ControlPath is added.
    ssh_managed = str(node.get("type", "")).strip().lower() != "ping"
    resolve = expand if ssh_managed else (lambda v: v)

    ssh_config = node.get("ssh_config") or {}
    if not isinstance(ssh_config, dict):
        ssh_config = {}
    else:
        ssh_config = dict(ssh_config)

    if ssh_managed and ssh_config:
        ssh_config.setdefault("ControlPath", f"{CONTROL_DIR}/{name}")

    out.append(f"Host {name}")
    out.append(f"    HostName {fmt(fqdn)}")

    port = node.get("port")
    if is_usable(port):
        out.append(f"    Port {fmt(port)}")

    # Known keys in a defined order, then the rest.
    remaining = dict(ssh_config)
    for key in KNOWN_ORDER:
        if key in remaining:
            value = resolve(remaining.pop(key))
            if is_usable(value):
                out.append(f"    {key} {fmt(value)}")
    for key, value in remaining.items():
        value = resolve(value)
        if is_usable(value):
            out.append(f"    {key} {fmt(value)}")

    out.append("")  # blank line as separator
    return True


def main():
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: ssh-config-gen.py <nodes-dir>\n")
        sys.exit(2)

    nodes_dir = sys.argv[1]

    # MDE_DC_HOST_DIR for the ${...} expansion: respect the env value, otherwise
    # default to the nodes directory (where the keys live, e.g. id_ed25519).
    os.environ.setdefault("MDE_DC_HOST_DIR", nodes_dir)

    if not os.path.isdir(nodes_dir):
        sys.stderr.write(f"ERROR: {nodes_dir} is not a directory.\n")
        sys.exit(1)

    out = ["# Generated automatically from <nodes>/*/node.yml by ssh-config-gen.py", ""]
    count = 0
    for name in sorted(os.listdir(nodes_dir)):
        node_yml = os.path.join(nodes_dir, name, "node.yml")
        if not os.path.isfile(node_yml):
            continue
        try:
            with open(node_yml, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except Exception as e:
            sys.stderr.write(f"WARN: {node_yml} not readable/parsable: {e}\n")
            continue
        node = data.get("node")
        if not isinstance(node, dict):
            continue
        if emit_node(name, node, out):
            count += 1

    sys.stdout.write("\n".join(out))
    sys.stderr.write(f"ssh-config-gen: {count} node blocks generated.\n")


if __name__ == "__main__":
    main()
