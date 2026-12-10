# dc app `ntfy` (push server for approvals)

A separate dc app on the manager, independent of dc-access: restarting dc-access does not drop the phone's connection,
and ntfy can also be used for other notifications. Internal only via Traefik (`http://ntfy.example.intra`); the phone
reaches it via WireGuard.

| File | Target on the manager |
|---|---|
| `docker-compose.yml`, `dc-app.yml.example`, `.env.example` | App directory `~/dc/apps/<group>/ntfy/` (`dc-app.yml.example` → `dc-app.yml`, `.env.example` → `.env`) |
| `server.yml` | `/Volumes/Apps/ntfy/cfg/server.yml` |

Image `binwiederhier/ntfy:v2.38.4` (tested 2026-12-10), updates via `dc image update`.

The example ships as `dc-app.yml.example`, not `dc-app.yml`: otherwise dc would find it inside the dc-access app
directory and list it as a second, nameless app.

## Setup on the manager

```bash
# 1. create the app
mkdir -p ~/dc/apps/<group>/ntfy && cd ~/dc/apps/<group>/ntfy
cp <dc-access>/examples/ntfy/docker-compose.yml .
cp <dc-access>/examples/ntfy/dc-app.yml.example dc-app.yml
cp <dc-access>/examples/ntfy/.env.example .env
mkdir -p /Volumes/Apps/ntfy/cfg /Volumes/Apps/ntfy/var
cp <dc-access>/examples/ntfy/server.yml /Volumes/Apps/ntfy/cfg/server.yml

# 2. DNS: ntfy.example.intra -> manager (like dc-access.example.intra)

# 3. start
dc app ntfy check --pre --json
dc app ntfy up
dc app ntfy check --json
curl -s http://ntfy.example.intra/v1/health      # {"healthy":true}

# 4. users and permissions (prompts for the password)
docker exec -it ntfy ntfy user add broker
docker exec -it ntfy ntfy user add phone
docker exec ntfy ntfy access broker dc-access write-only
docker exec ntfy ntfy access phone  dc-access read-only
docker exec ntfy ntfy token add broker        # token -> .env of dc-access (NTFY_TOKEN)
docker exec ntfy ntfy access                  # check
```

Without login nobody can read or write (`auth-default-access: deny-all`; verified: anonymous 403,
`broker` cannot read and cannot write to any other topic).

## Phone (Android)

1. ntfy app from F-Droid or the Play Store.
2. Keep WireGuard to the home network permanently on (otherwise no pushes arrive and the buttons cannot reach the API).
3. In the app: Settings → Users → server `http://ntfy.example.intra`, user `phone`.
4. Subscribe to the topic: `dc-access`, "Use another server", server **`http://ntfy.example.intra` with `http://`**.
   Without a scheme the app assumes `https://`, and then nothing arrives (the list shows the server without the scheme,
   so you do not see the error there; observed 2026-12-10). With a self-hosted server the app keeps the
   connection itself (no Firebase): turn off battery optimization for ntfy, otherwise pushes arrive late.
5. Test from the manager (enter the token of `broker`):
   `read -rs T && curl -s -H "Authorization: Bearer $T" -H "Title: Test" -d "Push ok" http://ntfy.example.intra/dc-access; unset T`
6. With dc-access connected: `./broker-test --client agent node1 uptime` → push with Approve/Deny/Details.

## https

To serve ntfy via https: in `.env` set `DC_ENV_TRAEFIK_ENTRYPOINT` (e.g. `https`) and, only if the router must enable
TLS itself, `DC_ENV_TRAEFIK_TLS=true`; set `base-url` in `server.yml` to `https://…`; use `https://…` in the app and in
`NTFY_URL` of dc-access.

## Connect dc-access

In the `.env` of dc-access (below `#dc-end`, `chmod 600`):

```bash
NTFY_URL=http://ntfy.example.intra
NTFY_TOPIC=dc-access
NTFY_TOKEN=<token from "ntfy token add broker">
```

Then `dc app dc-access up`. The broker log shows `approval via ntfy: …`.

## Further topics

For other senders (e.g. failed backup jobs), use a separate topic each with its own write user; `phone` gets
read access: `ntfy access <user> <topic> write-only`, `ntfy access phone <topic> read-only`.
