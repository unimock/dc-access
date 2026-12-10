# dc-access

dc-access is a command broker for [dc](https://github.com/unimock/dc) clusters. AI agents (or other clients)
run SSH commands on the nodes through an HTTP API without ever holding SSH keys. A policy decides what runs
immediately, what is denied and what needs approval. Approval requests, including batches of many steps
across many nodes, arrive as a push notification on your phone via a self-hosted [ntfy](https://ntfy.sh) server and run
after one tap.

Notes for AI agents (using the API or working on this repo): [AGENTS.md](AGENTS.md)

A dc app on a dc manager with two services:

- **`broker`**: lean Debian container for ssh/scp/rsync/sshfs to the nodes. At startup it generates
  `~/.ssh/config` from the `node.yml` files in the mounted `nodes/` directory (`ssh <nodename>` works
  directly) and runs the **command broker** on a Unix socket. Only this container holds the SSH keys.
  A **policy** (`allow` / `approve` / `deny`) decides which commands are executed.
- **`api`**: HTTP API without keys, behind Traefik. Checks the bearer token, derives the client name from it
  (e.g. `agent`) and passes the request on to the broker. For agents there is `GET /help`.

Approvals (`approve`) go through a dedicated [ntfy](https://ntfy.sh) server, see
[Approval via ntfy](#approval-via-ntfy). Without ntfy, `approve` is denied.

## Requirements

- `/root/dc/nodes` with one subdirectory per node containing its `node.yml` (mounted read-only).
- Nodes reached through WireGuard: the tunnels must exist in the host namespace (the broker uses host networking).
- Traefik on the manager (network `traefik_default`), DNS `dc-access.example.intra` → manager. Entrypoint, scheme and
  TLS come from `.env`: `DC_ENV_TRAEFIK_ENTRYPOINT` (default `http`), `DC_ENV_TRAEFIK_SCHEME` (`http`/`https`, used for
  the API URL and the approval links), `DC_ENV_TRAEFIK_TLS` (`true` only if the router must enable TLS itself;
  not needed when TLS is configured on the entrypoint).

## Setup on the manager

```bash
# 1. app directory = clone of this repo
cd ~/dc/apps/<group>
git clone https://github.com/unimock/dc-access.git && cd dc-access
cp .env.example .env && chmod 600 .env          # adjust fqdn/port if needed

# 2. volumes: dc creates cfg, var/run and logs on the first "dc app dc-access up" or "data mount"
mkdir -p /Volumes/Apps/dc-access/cfg     # needed up front for the policy files
cp examples/policy.yml  /Volumes/Apps/dc-access/cfg/policy.yml
cp examples/clients.yml /Volumes/Apps/dc-access/cfg/clients.yml
chmod 644 /Volumes/Apps/dc-access/cfg/clients.yml   # api runs as uid 10001; contains only hashes

# 3. token for the agent (see "Clients")

# 4. adjust the policy (nodes, scripts, clients), set up ntfy if needed (see below)

# 5. build and start
docker compose build
dc app dc-access check --pre --json
dc app dc-access up
dc app dc-access check --json
./broker-test <node> uptime
```

`dc config check` reports the bind mount `/root/dc/nodes` (outside `${DC_VOL_*}`) as a hint (💡);
this is intended. The volume check is on (`ignore_volume_check: false`); dc creates missing directories itself.

**Update:** `git pull`, on a new version check the tags in `docker-compose.yml`, `docker compose build`,
`dc app dc-access up`.

**Update to 0.5.0:** the broker now has two sockets (`var/api/`, `var/host/` instead of `var/run/`) and checks the
tokens itself; API and broker must be updated together: `git pull`, `docker compose build`, `dc app dc-access up`.
`clients.yml` stays where it is (`cfg/`, now read by both). The old directory `var/run/` can be removed. Check your
policy for an `allow` rule with `clients: [host]` and `commands: ["*"]` and remove it if you do not need it.

**Approvals:** set up ntfy as a separate dc app ([`examples/ntfy/README.md`](examples/ntfy/README.md)), set
`NTFY_URL`, `NTFY_TOPIC`, `NTFY_TOKEN` in `.env` (below `#dc-end`), `dc app dc-access up`; the log shows
`approval via ntfy: …`. Test: `./broker-test --client agent node1 uptime` → push, approve, result.

## Policy

File `/Volumes/Apps/dc-access/cfg/policy.yml` (example: [`examples/policy.yml`](examples/policy.yml)).
Reload without restart: `docker kill -s HUP dc-access`. If the new policy is invalid, the old one stays
active (see log). At startup: invalid or missing policy → the broker does not start.

- Rules are checked in order; the first match wins, otherwise `default`.
- `clients`: names, `"@group"` or `"*"` (default `"*"`); `nodes`: names or `"*"` (default `"*"`).
- `groups` (optional, top level): client groups, e.g. `groups: {agents: [agent, agent2]}`; in a rule
  `clients: ["@agents", ops]` (groups and names can be mixed). Unknown groups in a rule, empty groups, invalid
  names or `host` as a member make the policy invalid. `/policy` shows a client only its own rules, never group
  members.
- `node_types`: node types from `node.yml` (`ping`, `sshd`, `dock`, `dc`, `dcc`) or `"*"` (default). The rule
  then applies only to nodes of that type, e.g. `[dcc]` for dc commands (only dcc nodes have the dc framework; `dc` is a worker), `[sshd, dock, dc, dcc]` for
  ssh commands. If a node's type is unknown, the rule does not match. The broker reads the types at
  startup and on `docker kill -s HUP dc-access` from `/root/dc/nodes/*/node.yml`.
- `commands`: templates that must match word by word (same number of words). `{name}` stands for a
  word that fully matches `params.name` (regex); fixed text in the same word is allowed
  (`--app={app}`: the whole word must match `--app=` + regex; at most one parameter per word).
  `"*"` matches anything. Templates themselves contain only safe characters (no quotes/shell characters).
- `approval_timeout` (default 600 s): how long a request waits for approval; after that `expired`.
- `batch_max_steps` (default 50), `batch_max_parallel` (default 1): limits for batch requests.
- Commands with shell characters (`; | & $ \` < > ( ) " '`, tab, newline, `*`, `~` …) are **never**
  allowed automatically; with `allow`, the command rebuilt from the words is executed.
- `allow` with `commands: ["*"]` only with explicitly named `clients` (e.g. `host`).
- `deny` is not a sandbox: a denied command wrapped in a chain no longer matches the
  deny rule and falls back to `default`. So keep `default: approve` (or `deny`).

Client names: `host` = host socket on the manager (`broker-test`), otherwise the name the broker derives from the
token via `clients.yml`.

## Clients (API tokens)

`/Volumes/Apps/dc-access/cfg/clients.yml` contains only sha256 hashes of the tokens
(example: [`examples/clients.yml`](examples/clients.yml)); changes are picked up without restart.

```bash
TOKEN=$(openssl rand -hex 32)
printf %s "$TOKEN" | sha256sum        # hash -> clients.yml
```

The plaintext token goes only to the client, e.g. into `~/.config/dc-access.env` (`chmod 600`,
not into a repo or a vault):

```bash
DC_ACCESS_URL=http://dc-access.example.intra
DC_ACCESS_TOKEN=<token>
```

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/help` | – | Instructions for agents (Markdown) |
| `GET` | `/policy` | Bearer | Rules that apply to the client |
| `POST` | `/run` | Bearer | `{"node","command","timeout"}` → `200` result, `202` request (approve), `403` deny, `404` unknown-node, `401` token |
| `POST` | `/batch` | Bearer | Batch request `{"title","steps":[{"node","command","timeout"}],"mode","parallel"}` → `202` request, `403` deny |
| `GET` | `/requests` | Bearer | Own requests (without output) |
| `GET` | `/requests/<id>?wait=N` | Bearer | Status and result, long poll up to 120 s |
| `POST` | `/approve/<id>?t=…`, `/deny/<id>?t=…` | Token in link | Tap in the ntfy push |
| `GET` | `/requests/<id>/view?t=…` | Token in link | Details page (HTML) for the request |

## Approval via ntfy

If a command needs approval (`approve`), the broker creates a **request** and sends a push notification to
ntfy (a separate dc app; template and setup: [`examples/ntfy/README.md`](examples/ntfy/README.md)):

- Title `<client> → <node>` or `<client> → <title> (<n> steps, <m> nodes)`; text: the **exact**
  command or the list of steps, the approval timeout and the hash.
- Buttons **Approve**, **Deny** (POST from the phone to the API, each with its own one-time token) and **Details**
  (details page with all steps and the hash). A deny link cannot approve.
- No tap until `approval_timeout` → `expired`. After execution, a second push with the summary per node.
- Requests are kept in memory only: a broker restart discards open requests (intended). Results
  remain available for 1 h.
- Too many invalid tokens (30 in 10 min) temporarily block decisions.
- Configuration (service `broker`, from `.env`): `NTFY_URL`, `NTFY_TOPIC`, `NTFY_TOKEN` (publish token of the
  ntfy user `broker`, only in `.env`), `APPROVAL_BASE_URL` (= URL of the API, set by the compose file).
  If one is missing, there are no approvals (`approval-unavailable`).

**Batch request** (`POST /batch`, `dc-run --batch`): many steps, one push. Each step is checked against the policy
(one `deny` denies everything; all `allow` → runs without a push); steps must not contain shell characters. Execution in
groups per ssh target: sequential within a group, up to `parallel` groups at the same time
(`batch_max_parallel`). `mode: stop` aborts everything on the first error; `continue` skips only the rest of the
group. The approval is bound by hash to the list, `mode` and `parallel`.

http by default; for https set `DC_ENV_TRAEFIK_ENTRYPOINT`, `DC_ENV_TRAEFIK_SCHEME=https` (and if needed
`DC_ENV_TRAEFIK_TLS=true`) in `.env`, see [Requirements](#requirements).

### `dc-run` (client script)

```bash
./dc-run --help-api                  # instructions
./dc-run --policy                    # what am I allowed to do?
./dc-run manager dc ls apps --json      # output on stdout, exit code = rc of the command
./dc-run --raw manager dc ls nodes --json
./dc-run node1 cat /etc/hostname                           # approve: push to the user, dc-run waits
./dc-run --batch steps.txt --title "Update web apps" --mode continue --timeout 300
./dc-run --wait <id>                                    # wait for a request (after Ctrl-C)
```

Reads `DC_ACCESS_URL`/`DC_ACCESS_TOKEN` from the environment, otherwise from the file `$DC_ACCESS_ENV`
(default `~/.config/dc-access.env`, `chmod 600`; warns if group or others can read it).
Exit codes: rc of the command, `77` denied (policy, user or approval timeout), `3` token error, `69` API not
reachable, `1` otherwise; `--batch`/`--wait`: `0` only if all steps are ok.
Options go **before** the node.

## Broker (socket)

The broker listens on **two** Unix sockets in separate directories. Protocol: line-delimited JSON.

| Socket | In the container | On the host | Who | Client name |
|---|---|---|---|---|
| API socket | `/run/dc-broker/api/api.sock` (0666) | `/Volumes/Apps/dc-access/var/api/api.sock` | only the `api` container (mounts only this directory) | **from the bearer token** in `"auth"`, checked by the broker against `clients.yml`; a `"client"` field is ignored, `host` is impossible |
| host socket | `/run/dc-broker/host/host.sock` (0600) | `/Volumes/Apps/dc-access/var/host/host.sock` | root on the manager (`broker-test`) | `host`, or the `"client"` given in the request (the caller is root anyway) |

So a taken-over API container only gets the rights of the tokens that pass through it.

```text
→ {"op": "run", "auth": "<token>", "node": "node1", "command": "uptime", "timeout": 30}     # API socket
← {"rc": 0, "stdout": "...", "stderr": "", "truncated": false, "effect": "allow", "rule": 1, "status": "done"}
→ {"op": "policy", "auth": "<token>"}
← {"policy": {"client": "agent", "default": "approve", "rules": [...]}}
→ {"op": "run", "auth": "<token>", "node": "node1", "command": "cat /etc/hostname"}      # approve
← {"status": "pending", "id": "<id>", "expires": "…", "hash": "…", "effect": "approve", "rule": null}
→ {"op": "batch", "auth": "<token>", "title": "…", "steps": [{"node", "command", "timeout"}], "mode": "continue", "parallel": 1}
← {"status": "pending|running", "id": "<id>", …}
→ {"op": "get", "auth": "<token>", "id": "<id>", "wait": 60}      ← {"request": {…, "status", "steps": […]}}
→ {"op": "list", "auth": "<token>"}                               ← {"requests": […]}
→ {"op": "decide", "id": "<id>", "decision": "approve|deny", "token": "…"}   ← {"result": "ok", …}   (no "auth")
→ {"op": "view", "id": "<id>", "token": "…"}                  ← {"request": {…}}                       (no "auth")
→ {"op": "run", "node": "node1", "command": "uptime"}                                     # host socket: client host
→ {"op": "run", "client": "agent", "node": "node1", "command": "uptime"}                  # host socket: test as agent
```

Without `op`, `run` applies. On errors, additionally `"error"`: `bad-request`, `bad-command` (rc 22),
`unknown-node` (rc 2), `unauthorized` (API socket without or with unknown token), `not-allowed`,
`approval-unavailable` (rc 77), `timeout` (rc 124), `ssh-spawn` (rc 127).

Log of every run request (client, node, command, effect, rule, rc, duration; without output):
`/Volumes/Logs/dc-access/broker.jsonl`. Requests additionally log `event` `request` (ID, hash, steps),
`decision` (approved/denied/expired), `step` (rc and duration per step) and `finished` (summary).

Test directly on the manager (as root):

```bash
./broker-test manager uptime
./broker-test --timeout 5 manager dc ls apps --json
./broker-test --client agent manager uptime        # check the policy from the agent's point of view
./broker-test --client agent --policy
./broker-test --client agent node1 uptime          # approve: push to the phone, waits for the decision
./broker-test --client agent --batch steps.txt --mode continue   # batch request, one push
./broker-test --list                         # all requests
```

## Configuration (service `broker`)

| Variable                 | Default                            | Meaning                                           |
|--------------------------|------------------------------------|---------------------------------------------------|
| `NODES_DIR`              | `/root/dc/nodes`                   | Directory with the node folders                   |
| `MDE_DC_HOST_DIR`        | `$NODES_DIR`                       | Base for `${…}` paths (e.g. keys) in node.yml     |
| `BROKER_API_SOCKET`      | `/run/dc-broker/api/api.sock`      | API socket (directory mounted into `api`)         |
| `BROKER_HOST_SOCKET`     | `/run/dc-broker/host/host.sock`    | host socket (root only; must be in another directory) |
| `BROKER_CLIENTS`         | `/etc/dc-broker/clients.yml`       | API tokens (hashes), checked by the broker        |
| `BROKER_POLICY`          | `/etc/dc-broker/policy.yml`        | Policy file                                       |
| `BROKER_AUDIT_LOG`       | `/var/log/dc-broker/broker.jsonl`  | Audit log (JSONL)                                 |
| `BROKER_CONNECT_TIMEOUT` | `10`                               | ssh `ConnectTimeout` in seconds                   |
| `BROKER_DEFAULT_TIMEOUT` | `60`                               | Command timeout if the request sets none (s)      |
| `BROKER_MAX_TIMEOUT`     | `300`                              | Upper limit for the request `timeout` (s)         |
| `BROKER_MAX_OUTPUT`      | `10485760` (10 MiB)                | Max. bytes per stdout/stderr, truncated after that |
| `BROKER_LOG_COMMANDS`    | `1`                                | Log commands to the container log (`0` = off)     |

Service `api`: `API_PORT` (8080), `API_CLIENTS` (`/etc/dc-access/clients.yml`), `API_BASE_URL`
(for `/help`), `BROKER_SOCKET` (`/run/dc-broker/api.sock`). The `api` container runs as uid 10001 and only sees the
directory of the API socket.

## Example: batch request

A batch request bundles many steps into **one** approval, e.g. the same update on many nodes. Where the step
list comes from is up to you: write it by hand, or let an allowed script print it (one line per step,
`<node> <command…>`), then:

```bash
dc-run --timeout 120 manager /usr/local/bin/list-updates > steps.txt   # allowed (read-only) script
dc-run --batch steps.txt --title "Update web apps" --mode continue --timeout 300
```

One push, one tap. Steps for the same node run one after another in list order (put a step that restarts
something the others depend on last); different nodes run up to `parallel` at the same time. A second push
reports the summary per node.

## Security model and limits

- **Keys only in the broker.** Agents and `api` never see SSH keys, only command and result.
- **The broker never trusts a client name from the API side.** On the API socket the client comes only from the bearer
  token, which the broker checks itself; `host` exists only on a separate socket the `api` container cannot see.
- **Tokens only as hashes** (`clients.yml`, sha256, constant-time comparison). Approval tokens are
  one-time tokens per request and action, also stored only as hashes.
- **ssh without a local shell** (argv), the node must be known, commands with a leading `-` are rejected.
- **Policy fails closed:** invalid policy → the broker does not start; shell special characters can never be `allow`;
  `*` with `allow` only with explicitly named clients.
- **Limits:**
  - With the default **http**, bearer token, ntfy login and the approval links (token in the URL) travel
    through the network in plaintext. Anyone who can read or intercept traffic on the network (e.g. a compromised
    device in the same LAN) can use them to trigger approvals. Use https (see [Requirements](#requirements)) for
    dc-access and ntfy, or operate only in a trusted network.
  - The broker container is privileged (`network_mode: host`, `SYS_ADMIN`, `/dev/fuse` for sshfs) and holds all
    SSH keys. Whoever takes over the broker reaches all nodes.
  - The client `host` (host socket, root on the manager) gets whatever the policy grants it. The example policy grants
    it nothing special; root on the manager has ssh and dc anyway.
  - `deny` is not a sandbox (see [Policy](#policy)); keep `default: approve` or `deny`.

## Good to know

- **Host networking:** `broker` shares the host namespace and thus uses the wg interfaces
  available there. `api` is attached only to the Traefik network, without a published port.
- **sshfs:** for this, `broker` has `SYS_ADMIN` and `/dev/fuse`.
- **Node changes:** ssh config and the broker's node list are generated only at startup —
  after changes to `node.yml`, run `docker restart dc-access`.
- **SSH multiplexing:** only `/root/dc/nodes` is mounted (read-only), **not** `/root/.dc` →
  control sockets stay local to the container.
- **`node.yml` instead of `dc.yml`:** `ssh-config-gen.py` reads each node's `node.yml` directly.
  `${MDE_DC_HOST_DIR}` placeholders (e.g. in `IdentityFile`) are resolved to the nodes directory;
  ssh-managed nodes (type ≠ ping) with `ssh_config` additionally get a ControlPath.
- Access to the container: `docker exec -it dc-access bash`, then `ssh <node>`.

## Tests

```bash
python3 -I -m unittest discover -s tests     # policy, requests, batch requests; runs without PyYAML
```

## License

[MIT](LICENSE)

## Files

```
docker-compose.yml        # services broker + api
dc-app.yml                # dc app (home-node ., volume check on)
.env.example              # template for .env (not in the repo)
VERSION
AGENTS.md                 # notes for AI agents
broker-test               # host client for the broker socket (client host)
dc-run                    # client for the HTTP API (agents)
examples/                 # policy.yml, clients.yml, ntfy/ (template dc app ntfy)
tests/                    # test_policy.py, test_approvals.py, test_sockets.py
LICENSE                   # MIT
build/                    # image dc-access (broker)
├── Dockerfile
├── entrypoint-ssh.sh     # ssh config + broker
├── ssh-config-gen.py     # ~/.ssh/config from <nodes>/*/node.yml
├── broker.py             # command broker on Unix socket
├── policy.py             # policy engine
├── approvals.py          # requests, approval via ntfy, batch requests
├── clients.py            # API tokens (clients.yml) checked by the broker
└── bashrc                # fixed prompt "dc-access"
build-api/                # image dc-access-api
├── Dockerfile
├── api.py
└── HELP.md               # content of GET /help
```
