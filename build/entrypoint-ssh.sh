#!/bin/bash
#
# entrypoint-ssh.sh - generates ~/.ssh/config from the node.yml files and keeps the
# container running. NO sshd (access to the container via `docker exec`),
# NO WireGuard - any tunnels already live in the (shared) host namespace;
# this container just uses them.
#
set -u

NODES_DIR="${NODES_DIR:-/root/dc/nodes}"
CONTROL_DIR="/root/.dc/var/ssh/control"

log() { echo "[ssh] $*"; }

# --- 1. generate ~/.ssh/config from the nodes directory --------------------
mkdir -p /root/.ssh "$CONTROL_DIR"
chmod 700 /root/.ssh
if [[ -d "$NODES_DIR" ]]; then
    if python3 /usr/local/bin/ssh-config-gen.py "$NODES_DIR" > /root/.ssh/config; then
        chmod 600 /root/.ssh/config
        log "~/.ssh/config generated from $NODES_DIR."
    else
        log "WARN: ssh-config-gen.py failed - ~/.ssh/config not updated."
    fi
else
    log "WARN: $NODES_DIR does not exist - no ssh config generated."
fi

# --- 2. foreground process: command broker ---------------------------------
# No cron/sshd - the container is used via `docker exec` AND provides the
# broker daemon that runs SSH commands for the (future) web UI.
# The broker is the foreground process (PID 1 stays tini) and keeps the
# container alive. Create the socket directory (usually a named volume mount).
mkdir -p /run/dc-broker /var/log/dc-broker
log "container ready (docker exec); starting broker."
exec python3 /usr/local/bin/broker.py
