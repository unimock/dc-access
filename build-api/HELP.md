# dc-access API – guide for agents

Version {{VERSION}} · Base URL: `{{BASE_URL}}`

This API lets you run commands on the nodes of the dc cluster (shell command via SSH on the node).
The SSH keys live only in the broker. You send node and command and get back exit code and output.
**What is allowed is defined by a policy.** Everything else is denied.

## How to proceed

1. First query `GET /policy`. It lists which commands you may run on which nodes.
2. Only send commands that match an `allow` rule **exactly** (see "Reading the rules").
3. If you get `403`, do not try variants, quoting or chaining. Report the denied command and
   the response (`error`, `effect`, `rule`) to the user so they can adjust the policy.

## Authentication

Every request except `/help` needs the header `Authorization: Bearer <token>`. The token determines
your client name (e.g. `agent`). Never print the token, never write it to a file in the repo or to a note.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/help` | this guide (no token) |
| `GET` | `/policy` | rules that apply to your client |
| `POST` | `/run` | run a command, body `{"node": "...", "command": "...", "timeout": 60}` |

`timeout` is optional (seconds, default 60, at most 300).

### Examples

```bash
curl -s {{BASE_URL}}/help
curl -s -H "Authorization: Bearer $DC_ACCESS_TOKEN" {{BASE_URL}}/policy
curl -s -H "Authorization: Bearer $DC_ACCESS_TOKEN" -H "Content-Type: application/json" \
     -d '{"node":"manager","command":"dc ls apps --json"}' {{BASE_URL}}/run
```

If the script `dc-run` is available, it is more convenient: `dc-run manager dc ls apps --json`, `dc-run --policy`, `dc-run --help-api`.

## Response of `/run`

```json
{"rc": 0, "stdout": "...", "stderr": "", "truncated": false, "effect": "allow", "rule": 2}
```

- `rc`: exit code of the command on the node (`255` = SSH error, node not reachable).
- `stdout` is the unmodified output; for `--json` commands parse the JSON yourself.
- `truncated: true`: output was cut off at 10 MiB.
- `rule`: number of the rule that matched (`null` = no rule matched, `default` applied).

| HTTP | `error` | Meaning |
|---|---|---|
| 200 | – | executed; success is in `rc` |
| 400 | `bad-request`, `bad-command` | invalid request (fields missing, command starts with `-` …) |
| 401 | `unauthorized` | token missing or unknown |
| 403 | `not-allowed` | policy forbids the command (`deny`) |
| 202 | – | command needs approval: request created (see below), `{"status": "pending", "id", "expires", "hash"}` |
| 403 | `approval-unavailable` | command needs approval, push notification to the user not possible (ntfy missing/failing) |
| 404 | `unknown-node` | unknown node |
| 503 | `broker-unavailable` | broker is not running |
| 504 | `timeout` | command ran longer than `timeout` (`rc` 124) |

## Approval (`approve`): request and waiting

If your command matches an `approve` rule (or no rule, with `default: approve`), `POST /run` responds
with **202** and a request `id`. The user gets a push notification with client, node and the
**exact** command and approves or denies it. Then you wait:

```bash
curl -s -H "Authorization: Bearer $DC_ACCESS_TOKEN" "{{BASE_URL}}/requests/<id>?wait=60"
```

- `wait` = long poll until the next status change, at most 120 s. Repeat while `status` is
  `pending` (waiting for the user) or `running`.
- Final status: `done` (ok), `failed` (command with rc≠0), `denied` (user denied), `expired` (no answer
  within `approval_timeout` seconds, see `/policy`).
- For a single request, `rc`, `stdout`, `stderr` are in the request as with `/run`, and also per step under `steps[]`.
- Do **not** resubmit a denied or expired command without asking the user.
- `GET /requests` lists your requests (without output). Results stay available for 1 h.
- `dc-run` does this automatically: it reports the request on stderr and waits. After Ctrl-C: `dc-run --wait <id>`.

## Batch request (`POST /batch`)

Many steps, **one** push notification, **one** approval (e.g. the same update on many nodes):

```json
{"title": "Update web apps", "mode": "continue", "parallel": 1,
 "steps": [{"node": "node1", "command": "dc app web pull", "timeout": 300},
           {"node": "node2", "command": "dc app web pull", "timeout": 300}]}
```

- Every step is checked against the policy. A `deny` denies the whole request (`403`, field `step`).
  All `allow` → runs immediately without a push notification. Otherwise one approval for all.
- Steps must **not** contain shell characters (`400 bad-command`). At most `batch_max_steps` steps.
- Response `202` with `id`, then `GET /requests/<id>?wait=60` as above; each step has `status`
  (`pending/running/done/failed/skipped`), `rc`, `stdout`, `stderr`; plus a `summary` per node.
- Execution in **groups per node** (ssh target): within a group sequentially in list order,
  up to `parallel` groups concurrently (at most `batch_max_parallel`).
- `mode`: `stop` (default) aborts everything on the first error; `continue` only skips the remaining
  steps of the same group.
- The approval applies to exactly this list with `mode` and `parallel` (hash in the push notification).
- With `dc-run`: `dc-run --batch <file> --title "…" --mode continue --parallel 1 --timeout 300`,
  file with one line per step `<node> <command…>`. Exit 0 only if all steps are ok.

If the policy allows a script that prints the step list, write its output to a file and pass it to
`dc-run --batch`.

## Reading the rules (`GET /policy`)

```json
{"client": "agent", "default": "approve", "approval_timeout": 600, "batch_max_steps": 50, "batch_max_parallel": 4,
 "rules": [{"rule": 2, "effect": "allow", "nodes": ["*"],
            "commands": ["dc ls apps --json", "dc ls nodes --json"]}]}
```

- Rules are checked in order, the first match applies. If none matches, `default` applies.
- `effect`: `allow` = executed immediately, `deny` = forbidden, `approve` = request, the user approves via
  push notification (see above).
- `nodes`: node names or `"*"` (all nodes).
- `node_types` (if given): the rule applies only to nodes of this type (`sshd`, `dock`, `dc`, `dcc`, …).
  So send dc commands only to nodes of type `dcc` (only those have dc; `dc` is a worker without dc).
- `commands`: templates. Your command must match **word for word**, with the same number of words.
  `"*"` matches any command.
- `{name}` in a template stands for exactly one word, which must fully match the regular expression in
  `params.name`. With fixed text in the same word (e.g. `--app={app}`) the whole word must match.
- A command with shell characters (`; | & $ \` < > ( ) " '`, newline, tab, `*`, `~` …) is never
  allowed automatically. Only letters, digits, spaces and `. _ : / = @ + -` are allowed.
- Every request is logged with client, node, command and decision.
