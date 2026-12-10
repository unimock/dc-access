# AGENTS.md – working with dc-access as an AI agent

dc-access lets agents run commands on the nodes of a [dc](https://github.com/unimock/dc) cluster without holding
SSH keys. The full documentation is in [README.md](README.md); the API guide is served by the running instance at
`GET /help` (source: [build-api/HELP.md](build-api/HELP.md)). This file covers what an agent needs on top of that.

There are two roles. Read the part that fits your task.

## Part 1: using the API

You talk to the HTTP API with a bearer token (client name, e.g. `agent`). The easiest way is the client script
[`dc-run`](dc-run); it reads `DC_ACCESS_URL` and `DC_ACCESS_TOKEN` from the environment or from the file
`$DC_ACCESS_ENV` (default `~/.config/dc-access.env`).

### Ground rules

* **Read the policy first.** `dc-run --policy` (`GET /policy`) lists the rules that apply to you, in order.
  Send only commands that match an `allow` rule word for word, unless you intend to ask for approval.
* **A 403 is an answer, not an obstacle.** If a command is denied (`not-allowed`), do not retry it with variations,
  quoting, other spacing or by chaining it with other commands. Report the command and the response
  (`error`, `effect`, `rule`) to the user so they can change the policy.
* **Approval means a human decides.** A command that matches `approve` (or no rule, with `default: approve`)
  creates a request: the user gets a push notification with the **exact** command and approves or denies it on
  their phone. `dc-run` waits for the decision. Only ask for what you really need, and say in your message to the
  user what you are about to request and why, so the push does not come as a surprise.
* **Do not re-submit a denied or expired request** without asking the user first.
* **Prefer a batch for many steps.** For the same change on many nodes use one batch request
  (`dc-run --batch <file> --title "…" --mode continue`) instead of many single requests: the user approves once.
  Batch steps must not contain shell special characters.
* **Keep the token secret.** Never print it, never write it into a file inside a repository, a vault or notes.
* **Output may contain secrets.** Command output (configuration files, logs) can hold passwords or keys. Do not
  quote such values in your messages and do not copy them anywhere else.
* **Check exit codes.** `dc-run` exits with the remote command's exit code; `77` means denied (policy, user or
  timeout), `3` token problem, `69` API not reachable. For `--batch` and `--wait`, `0` means all steps succeeded.

### Recipes

```bash
dc-run --policy                                   # what may I do?
dc-run <manager> dc ls nodes --json               # allowed read-only query
dc-run <node> cat /etc/hostname                   # needs approval: push to the user, dc-run waits
dc-run --wait <id>                                # resume waiting after Ctrl-C
dc-run --batch steps.txt --title "Update web apps" --mode continue --timeout 300
```

`steps.txt` has one step per line: `<node> <command…>`; empty lines and `#` comments are ignored.
For the result of a batch, read each step's `status` (`done`, `failed`, `skipped`) and the `summary` per node;
`dc-run --raw` prints the full JSON.

With raw HTTP: `POST /run` returns `200` with the result or `202` with a request `id`; then poll
`GET /requests/<id>?wait=60` until `status` is no longer `pending` or `running`.

## Part 2: working on this repository

### Layout

| Path | Content |
|---|---|
| `build/broker.py` | broker on a Unix socket: request handling, ssh execution, audit log |
| `build/policy.py` | policy engine (loading, validation, matching) |
| `build/approvals.py` | requests, approval via ntfy, batch execution |
| `build/clients.py` | API tokens: the broker derives the client name from the bearer token |
| `build/ssh-config-gen.py`, `build/entrypoint-ssh.sh` | ssh config from `node.yml`, container start |
| `build-api/api.py`, `build-api/HELP.md` | HTTP API (no keys) and the agent guide served at `/help` |
| `dc-run`, `broker-test` | clients: HTTP API resp. socket on the manager |
| `examples/` | policy, clients, dc app template for ntfy |
| `tests/` | unit tests |

The broker and the API are separate containers on purpose: only the broker holds SSH keys and has no network
listener; the API only forwards requests over the socket.

### Tests

```bash
python3 -I -m unittest discover -s tests      # runs without PyYAML, no container, no ssh, no ntfy
```

Add tests for every change in `policy.py`, `approvals.py` or the request handling in `broker.py`, especially for
anything that could widen what runs without approval.

For an end-to-end check, run broker and API in one container (Alpine with `python3 py3-yaml`) with a fake `ssh`
script on the `PATH`, a test policy and a real ntfy container, then use `dc-run --batch` and approve via the
link from the push (read the topic as the subscriber user). Never test against real nodes without the user's consent.

### Security invariants – do not weaken

* A command with shell special characters (anything outside letters, digits, space and `. _ : / = @ + -`) can
  never be `allow`; batch steps must not contain them at all.
* Policy templates match **token by token** with the same number of tokens; a parameter must fully match its
  regex. `allow` executes the re-joined tokens, not the original string.
* The policy is **fail-closed**: an invalid policy stops the broker at start; on reload the old policy stays.
  Unknown node types never match a rule with `node_types`.
* Tokens (API clients, approval links) are stored **only as SHA-256 hashes** and compared in constant time.
  Approve, deny and view tokens are separate; approve and deny become invalid after the decision.
* An approval is bound to the request hash (client, title, steps, mode, parallel); what runs is exactly what
  was shown in the push.
* Steps for the same ssh target (group) **never run in parallel**; `parallel` only applies across groups.
* The API container gets no SSH keys and no node access; the broker gets no network listener.
* The broker never trusts a client name from the API socket: there the client comes only from the bearer token,
  checked by the broker against `clients.yml`. `host` exists only on the host socket, whose directory is never
  mounted into the `api` container. The `api` container never runs as root.
* Command output is never written to the audit log.

### Conventions

* Python standard library only (plus PyYAML for loading YAML files, imported lazily so tests run without it).
* Keep error codes, status values, JSON keys and CLI options stable; they are the interface for agents.
* Bump `VERSION`, the image tags in `docker-compose.yml` and `VERSION` in `build-api/api.py` together.
* Documentation and code comments in English.
