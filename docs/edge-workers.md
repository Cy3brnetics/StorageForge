# SF Edge: workers on the exits

Your own code, run on every exit that serves a resource, in front of the resource's targets: redirects and rewrites, headers added or
taken away, a check of your own before a request goes on, maintenance pages, A/B routing, answers made at the edge, small state
kept in Durable Objects. It is on the `proxy` branch (the [design](superpowers/specs/2026-12-12-sf-edge-design.md#workers-on-the-exits-edge-functions)).
**Built and tested in containers on one machine, not lab-tested.**

A worker is written to the Workers API (ES modules with a default export that has `fetch()`), and runs in
[workerd](https://github.com/cloudflare/workerd), the open-source Workers runtime (Apache-2.0). The edge controller's page calls them
*Workers*; no product name is shown there.

## Where it runs, and what it can reach

```
visitor → the exit's firewall (bans, CrowdSec) → nginx: access rules → WAF (ModSecurity, OWASP CRS) → sign-in (when a rule asks)
        → your worker → env.ORIGIN.fetch(request) → nginx → the resource's targets over the edge network
```

- **After every check.** A request your worker sees has passed the firewall, the access rules, the WAF and the sign-in. Its answer
  goes back out through the same nginx, and the access log line is written as before. A request the WAF blocks never reaches it.
- **Its own container.** Workers run in the exit's third container, `worker`: read-only, every capability dropped,
  `no-new-privileges`, its own uid (10007), limits on memory, CPU and processes, and an internal network that reaches only the exit.
  It holds no key, token or password of the exit's, and sees no environment of it. workerd's own README says it is not a hardened
  sandbox: the container is the sandbox.
- **One process per resource.** A worker that loops or runs out of memory stops its own resource's worker only. Each answers a
  health probe every 5 seconds; three missed in a row and it is killed and started again.
- **Nothing outside, unless you name it.** Your worker reaches the resource's targets as `env.ORIGIN` and nothing else, except the
  outbound hosts you list (`api.example.net`, `hooks.example.org:8443`; names, never addresses or internal names; at most 16). A
  `fetch()` to any other place fails. The exit's nginx makes the TLS to a listed host, with the hybrid post-quantum groups first and
  the host's certificate checked.
- **Who signed in.** With a resource that forwards the identity, your worker gets `Remote-User` and `Remote-Groups` from the
  sign-in, and nothing more of it (`Remote-Name` and `Remote-Email` are empty). Whatever a visitor sends in those headers is never
  passed on. The targets behind a worker get the user and groups your worker passes on, and not the name or email.

## When it fails: open or closed

Per resource. **Closed** (the default): a plain 503 page that names nothing. **Open**: the request goes to the resource's targets as
if there were no worker (through the WAF again). A worker fails when:

- it throws and does not catch it, or does not answer within its time limit (100 ms to 30 s, 5 s by default);
- it cannot be reached (its container is down, or it is being restarted).

Your worker's own answers pass as they are: a 404 or a 500 it returns is what the visitor gets.

## Adding one

Workers tab (admins only):

1. **Add a worker, or its next version**: its name, the main module's file name and code (an editor), any other modules as files
   (`.js`, `.mjs`, `.wasm`, `.json`, `.txt`), a compatibility date, its outbound hosts, its vars (`NAME=value`, plain text: the
   code and the vars are shown to everyone who may view the page, so no secrets) and its Durable Objects (`BINDING=ClassName`).
   **Plan it**: the review shows the new version's code diff against the one before, line by line, and where it runs. Apply it with
   your second factor, as every plan.
2. **Where workers run**: the resource (HTTP and HTTPS ones only), the worker, fail open or closed, the time limit and the memory
   (32 to 512 MiB of V8 heap, 128 by default). Plan it. Every exit of the resource gets it in its next bundle.

Limits: 1 MiB of modules per worker, 32 modules, 32 vars of up to 4 KiB, 8 Durable Object classes. **Versions** lists every version
with its SHA-256, who made it and from which plan, and shows each version's code. Going back is a new version with the old code.

From the edge controller's host:

```sh
storageforge-edge worker add hello --main ./index.js --outbound api.example.net --var GREETING=hi       # shows the plan
storageforge-edge plan apply 42                                                                        # or --apply above
storageforge-edge worker attach files hello --fail open --timeout-ms 2000 --apply
storageforge-edge worker list
storageforge-edge worker show hello [--version 1]
storageforge-edge worker logs --resource files
storageforge-edge worker detach files --apply
storageforge-edge worker remove hello --apply
```

A minimal worker:

```js
export default {
  async fetch(request, env) {
    if (new URL(request.url).pathname === '/maintenance') return new Response('Back soon', { status: 503 });
    const answer = await env.ORIGIN.fetch(request);
    const out = new Response(answer.body, answer);
    out.headers.set('x-frame-options', 'DENY');
    return out;
  },
};
```

There is no **Test** button: running a worker on the edge controller would put the runtime beside the controller's keys. Attach it to
a resource made for trying things, and watch its logs.

## How the code gets to the exits

The worker's code is kept on the edge controller, in versions, each with its SHA-256. It goes to each exit in the exit's signed bundle
(Ed25519 and ML-DSA-87, as every bundle). The exit checks each module and the whole version against the SHA-256 the bundle names
before it writes anything, and refuses the whole set otherwise; the worker container checks every file's SHA-256 again before it
starts it. Every change is audited with the version's SHA-256, never the code.

## Durable Objects, and what can be lost

A Durable Object's storage is on the exit's disk (the worker container's data volume), so it survives a restart. With several exits:

- a resource's objects have **one home exit** (its first active exit that is up). The other exits pass each `fetch()` to an object on
  to the home, over the edge network. Only `fetch()` crosses: `newUniqueId()`, RPC methods and alarms work on the home only.
- the home sends a **copy** of the objects' storage to the edge controller every 5 minutes when it changed (at most 8 MiB packed).
- if the home goes down, another exit becomes the home (the audit says so, as `worker-home`) and starts from the last copy. It does
  not move back by itself.

**What can be lost: every write since the last copy** (up to 5 minutes, more if the controller could not be reached), when the home is
lost. While no exit can be the home the objects cannot be reached, and the worker fails open or closed. This is failover, not
replication. The Workers tab shows each resource's home, its epoch and when its last copy was taken. workerd marks this kind of
storage experimental.

## Logs

What workers write with `console.log` and `console.error`, their uncaught errors, and the container's restarts: never a request or a
response body, a line at most 2 KiB, 50 per request. Each exit ships them with its other logs; the controller keeps the last 2000
per resource for 14 days. **Logs and errors** in the Workers tab, or `storageforge-edge worker logs`. **On each exit** says whether
the exit's worker container answers and what runs.

## Setting up an exit for workers

An exit set up from this version on has the `worker` container (docker/edge-exit/compose.yml; the `edge-exit` step and the kit write
it too, with the image `storageforge-edgeworker` beside the exit's). An exit from before has none: its compose file needs the new
service, network and volumes, and the image (`docker build --target edgeworker`). Until then its workers fail open or closed, and
the Workers tab says the exit is not set up for them.

## What is tested and what is not

Tested on one machine: the definitions and their limits, plans with the diff, what the bundle carries and the exit's SHA-256 checks,
the order of the checks in nginx, fail open and closed, workerd's configuration reaching nothing but the exit, the generation's sums,
snapshots and restores of SQLite files, the home's move, the logs, the container's isolation in both compose files
(tests/test_edge_workers.py); and in Docker, the image with a hello-world worker behind the exit's nginx, where a request the WAF
blocks never reaches it (tests/test_edge_worker_image.py, heavy block).

Not tested: an exit on real hardware with a worker (lab tier 30, `edge-worker`, not run), Durable Objects across two exits (their
forwarding is checked as configuration only), a snapshot sent to and restored from a real controller, and a worker's outbound host
over the internet.
