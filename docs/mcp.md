# MCP server

`storageforge-mcp` makes StorageForge a [Model Context Protocol](https://modelcontextprotocol.io) server. An AI assistant, or any MCP client, can then use StorageForge as one interface to every machine it manages. It can read the index (hosts, disks, mounts, shares, containers, the topology, capacity, jobs, alerts and files), ask for a scan, and check plans and write their report-only scripts.

**Nothing it does changes a host.** Deploys, applies, the console and raw commands are not offered. They stay in the web UI, where a person types their password again first (see [what it leaves out](#what-it-leaves-out)).

**Built and unit-tested, not lab-tested.** The tests run every tool, the bearer tokens and the HTTP endpoint through the MCP SDK (1.x and 2.x) against a test database. The endpoint was also started in an image built with `EXTRAS=mcp`. No client has used it against a real fleet in the KVM lab yet.

## Contents

- [Run it in the controller container](#run-it-in-the-controller-container)
- [Without Docker](#without-docker)
- [Client configuration](#client-configuration)
- [Tools](#tools)
- [Security model](#security-model)
- [What it leaves out](#what-it-leaves-out)

## Run it in the controller container

The primary deployment runs the MCP server inside the controller's own container, beside the web app. It uses the container's database, vault secret and `known_hosts`, as `storageforge-index` does there. The image needs the MCP SDK, which is an optional extra. Build the image with it:

```bash
cd storageforge-indexer
docker compose -f docker-compose.yml -f docker-compose.mcp.yml up -d --build
```

[`docker-compose.mcp.yml`](../storageforge-indexer/docker-compose.mcp.yml) builds the image with `EXTRAS=mcp` (`docker/requirements-mcp.lock`, hashed like the other locks). It starts the HTTP endpoint in the controller container and publishes it on this machine's loopback, `127.0.0.1:8765`. With PostgreSQL, give all three files and `STORAGEFORGE_MCP_EXTRAS=postgres-mcp`. Without this file nothing changes: no SDK in the image, no endpoint and no port.

| Setting | Default in the overlay | What it does |
| :--- | :--- | :--- |
| `STORAGEFORGE_MCP_BIND` | `127.0.0.1` | The host address the port is published on |
| `STORAGEFORGE_MCP_PORT` | `8765` | The host port |
| `STORAGEFORGE_MCP_LISTEN` | `0.0.0.0:8765` | Where the endpoint listens inside the container. Unset, the entrypoint starts none |
| `STORAGEFORGE_MCP_ALLOWED_HOSTS` | empty | `Host` headers to accept besides loopback's, comma-separated, such as `sf.lan:8765` |
| `STORAGEFORGE_MCP_DISABLE` | empty | Tool groups to switch off: `scan`, `plans` (comma-separated) |
| `STORAGEFORGE_MCP_EXTRAS` | `mcp` | `postgres-mcp` beside `docker-compose.postgres.yml` |

The entrypoint starts the endpoint when the web app starts, and starts it again 30 seconds after it stops. It goes when the container does.

**A bearer token for an account.** Over HTTP, each request carries a token. Each token is a sign-in of one StorageForge account and has that account's role:

```bash
docker compose exec -T storageforge storageforge-mcp token --user alice     # type alice's password and press Enter; the token is printed
```

The token lasts as long as the account's own session length: 30 minutes by default, and up to 8 hours if the user raises it in the web UI. It ends earlier on **Sign out everywhere**, a password change, or when the account is disabled. To end one token: `echo "$TOKEN" | docker compose exec -T storageforge storageforge-mcp token --revoke`. Give the client an account of its own with the least role that does the job, such as `viewer`, rather than an admin's.

**stdio, with no port at all.** A client on the controller machine can start the server itself, through `docker compose exec`. The image still needs `EXTRAS=mcp`:

```bash
docker compose exec -i storageforge storageforge-mcp stdio --user alice
```

Over stdio, no token is asked for. The server acts as the account named with `--user`, as trusted as `storageforge-index` on the controller: whoever can run either can read the database. The account is read again at every call, so disabling it or changing its role counts at once.

## Without Docker

```bash
pip install -e "storageforge-indexer[mcp]"
storageforge-mcp --db ~/.local/share/storageforge/index.db stdio --user alice
storageforge-mcp --db ~/.local/share/storageforge/index.db http                    # 127.0.0.1:8765
storageforge-mcp tools                                                                # every tool, its group, state and permission
```

`--db` (or `STORAGEFORGE_DB`) names the database the web app uses. Give `STORAGEFORGE_VAULT_SECRET_FILE` as the web app has it, so that audit entries are chained with the vault's audit key and scans can use bound keys. `http` refuses an address that is not loopback unless you add `--allow-remote`. The endpoint is plain HTTP, so it belongs on loopback, inside the container, or behind a TLS proxy. `token`, `tools` and the rest of StorageForge work without the SDK.

## Client configuration

For a generic client that starts the server itself (stdio), on the controller machine:

```json
{
  "mcpServers": {
    "storageforge": {
      "command": "docker",
      "args": ["compose", "--project-directory", "/srv/StorageForge/storageforge-indexer", "exec", "-i", "-T", "storageforge",
               "storageforge-mcp", "stdio", "--user", "alice"]
    }
  }
}
```

For a client that connects to the endpoint (streamable HTTP). From another machine, use an SSH tunnel to the loopback port (`ssh -L 8765:127.0.0.1:8765 controller`) rather than publishing it:

```json
{
  "mcpServers": {
    "storageforge": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer sfmcp_…" }
    }
  }
}
```

The endpoint is stateless and answers in JSON, so any client that speaks streamable HTTP works. It also has two resources: `storageforge://tools`, the tool list below with each tool's state, and `storageforge://permissions`, the permission catalog and the built-in roles.

## Tools

Each tool maps to the API route that does the same thing in the web UI, and needs that route's permission ([Security](security.md#accounts-and-sessions)). A tool the account may not use answers so, and the refusal goes in the audit log. Each group is on by default. Switch a group off with `--disable GROUP` or `STORAGEFORGE_MCP_DISABLE`. A tool in a group that is off is not offered.

| Tool | Group | Default | Needs | What it answers |
| :--- | :--- | :--- | :--- | :--- |
| `sf_whoami` | read | on | (signed in) | The account, its role and permissions, how it is connected, and the tools that are on |
| `sf_health` | read | on | `hosts.view` | Version, database, whether the vault is set up, hosts, open alerts, scans waiting and running, the newest scan |
| `sf_list_hosts` | read | on | `hosts.view` | Every indexed host with its address, OS and last scan, and the hosts in the topology |
| `sf_host_details` | read | on | `hosts.view` | One host: mounts with size and use, whether it has deploy access, and, with their own permissions, disks and partitions (`hosts.view`), shares (`services.view`) and containers (`services.view`). A part the account may not see is named under `omitted` |
| `sf_topology` | read | on | `hosts.view` | The storage graph as nodes and edges with health, for the fleet or one host, at most `limit` nodes |
| `sf_capacity` | read | on | `hosts.view` | Each mount's size, use and 30-day trend, with its forecast full date |
| `sf_backup_jobs` | read | on | `deploy.view` | Deployed and imported jobs, with where they run, schedule, state and last runs |
| `sf_alerts` | read | on | `deploy.view` | Open alerts (or all, with `include_resolved`) and drift |
| `sf_scan_jobs` | read | on | `scans.view` | The newest scan jobs and their results |
| `sf_search_files` | read | on | `search.files` | Files and folders by name or glob across the index, per host or under a folder, at most 500 |
| `sf_deploy_runs` | read | on | `deploy.view` | The newest deploy runs and their status, not their output |
| `sf_request_scan` | scan | on | `scans.run` | Starts a scan of one host, as **Scan now** does: it logs in with the host's bound key and reads. Answers with the job's id; a host already queued keeps its job |
| `sf_list_plans` | plans | on | `plans.view` | Saved Moves plans, change plans or storage tasks |
| `sf_check_plan` | plans | on | `plans.view` (`services.view` for shares) | A saved plan, or a host's share design, checked against the index: ok, missing, conflict, blockers. Reaches no host |
| `sf_plan_script` | plans | on | `plans.scripts` | A plan's script, as the web UI's download gives it. It only reports until someone runs it with its mode flag. It is audited, and what its timers need is added to the post-quantum allow list, as for the download |

Every answer is capped at 256 KiB, and a script at 512 KiB, with a note when it is cut. Ask for one host, or a lower `limit`.

## Security model

- **No listener without authentication.** Every HTTP request needs a valid bearer token, checked before the request reaches the MCP SDK. A request without one gets `401` and runs nothing. After 10 failed tokens in a minute, a client gets `429`, and the audit log gets one `mcp.auth` row per client every five minutes. The server refuses to listen off loopback without `--allow-remote`. DNS rebinding protection is on: only `Host` headers for loopback, and the ones you add, are taken.
- **No second account system.** A token is a row in `web_sessions`, like a browser sign-in: `sfmcp_<account id>_<session version>_<session id>`. Only the session id's hash is stored. **Sign out everywhere** ends it, and so does a password change or a disabled account, since both raise the session version the token names. So does the account's session length. Making a token takes the account's password, and the audit log records `mcp.token` either way.
- **The account's permissions, and nothing more.** Each tool is checked with `permissions.allows` against the route that does the same in the web UI, so a custom role works here exactly as it does there. The audit actor is `mcp:<account>`.
- **No secrets in answers.** A field whose name says it holds a secret (password, token, key, credential, PSK and so on) is replaced with `[redacted]`. Text is scrubbed as host logs are: `KEY=value` pairs, `Authorization` headers, URLs with passwords, private key blocks, and GitHub, GitLab, Slack, OpenAI and AWS tokens. No tool reads the vault's keys or secret values. The server keeps only the audit MAC key, as the web app does. Audit details go through the same redaction.
- **Scans are what Scan now does.** `sf_request_scan` runs in the MCP process with the host's vault binding, writes a `scan_jobs` row the web UI shows, and evaluates alerts afterwards. At most two run at once. If the web app restarts, it marks a scan still running here as interrupted, as it does its own.
- **Read-only by default, and read-only throughout.** Each group is on by default because none of them changes a host. Switch `scan` off if scans should only start from the web UI or the schedule. Switch `plans` off if the scripts, which describe your hosts in detail, should not leave the controller.

## What it leaves out

These are not offered over MCP, and switching them on is not a setting:

- **Dry runs, applies and deploys** (`POST /api/deploy/start` and the job actions). In the web UI they need the password typed again within five minutes, plus route codes and a FIDO2 touch where they are set. That confirmation lives in the browser's session. The checks that decide what a deploy needs (`deploy.apply`, `deploy.destructive`, `hosts.command` for raw commands, preflight blockers, a stale dry run) live inside the web app's request handlers, and the deploy runs on the web app's engine threads. Doing it here would mean a second copy of those checks and a confirmation weaker than the web UI's.
- **The console and raw commands.** The console is an interactive terminal in the web app, with its own permission (`console.open`), a fresh password for each session, and optional recording. Raw commands run as root through deploy access, with `hosts.command`. There is no allowlist or read-only mode for either to reuse.

Bringing them here needs a decision on how a person confirms each one outside the client, which the model must never see. One way would be a pending request that the web UI shows, which a person approves with their password or a FIDO2 touch, and that MCP then carries out. Another would be to move the deploy checks out of `server.create_app` into a module that both front ends call. Until then, a client can prepare everything with `sf_check_plan` and `sf_plan_script`, and a person applies it from the web UI.
