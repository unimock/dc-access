#!/usr/bin/env python3
"""clients - API tokens of the dc broker: token -> client name, checked by the broker itself.

clients.yml (only SHA-256 hashes of the tokens, never the tokens themselves):

    clients:
      - name: agent
        sha256: <sha256 of the token>

The broker never trusts a client name that arrives on the API socket; it derives the name from the
bearer token the API passes through. A taken-over API container therefore only gets the rights of
tokens that actually pass through it. The name "host" is reserved for the host socket.

The file is reloaded when its mtime changes. An invalid file means: no client can log in (fail-closed).
PyYAML is imported lazily so that tests run without it (they pass their own loader).
"""

import hashlib
import hmac
import logging
import os
import re
import threading

CLIENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HEX_RE = re.compile(r"^[0-9a-f]{64}$")
RESERVED = {"host"}

log = logging.getLogger("broker")


def _yaml_loader(path):
    import yaml
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def parse_clients(raw):
    """{"clients": [{name, sha256}]} -> {sha256: name}; ValueError if invalid."""
    entries = raw.get("clients") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise ValueError("clients.yml: 'clients' must be a list")
    result = {}
    for e in entries:
        name = e.get("name") if isinstance(e, dict) else None
        digest = str(e.get("sha256", "")).lower() if isinstance(e, dict) else ""
        if not isinstance(name, str) or not CLIENT_RE.match(name) or name in RESERVED:
            raise ValueError(f"clients.yml: invalid client name {name!r}")
        if not HEX_RE.match(digest):
            raise ValueError(f"clients.yml: invalid sha256 for {name}")
        result[digest] = name
    return result


class ClientTokens:
    """Token -> client name from clients.yml, reloaded when the file changes (mtime)."""

    def __init__(self, path, loader=None):
        self.path = path
        self.loader = loader or _yaml_loader
        self.mtime = None
        self.map = {}
        self.lock = threading.Lock()

    def lookup(self, token):
        """Client name for a bearer token, or None (unknown token, file missing or invalid)."""
        if not isinstance(token, str) or not token:
            return None
        try:
            mtime = os.stat(self.path).st_mtime
        except OSError as e:
            log.error("clients file %s not readable: %s", self.path, e)
            return None
        with self.lock:
            if mtime != self.mtime:
                try:
                    self.map = parse_clients(self.loader(self.path))
                    log.info("clients file loaded (%d clients)", len(self.map))
                except Exception as e:      # invalid file -> nobody can log in
                    log.error("clients file invalid, no login possible: %s", e)
                    self.map = {}
                self.mtime = mtime
            entries = list(self.map.items())
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        found = None
        for known, name in entries:         # full pass, constant-time comparisons
            if hmac.compare_digest(known, digest):
                found = name
        return found
