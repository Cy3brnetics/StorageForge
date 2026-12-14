# Roadmap part B: 1.5.x to 2.0.0, the clean-room rewrite

From 1.5.x to 2.0.0, StorageForge is written again, from scratch, in a new repository, in a compiled language chosen to run fast and stay stable. It is written as a black box: from the feature lists and spec sheets that [part A](roadmap-1.5.0.md) finishes at 1.5.0, never from the Python code. The Python edition is the stable prototype. The new edition is the permanent one (the owner, 2026-12-13).

The owner's direction, 2026-12-13:

- the rewrite is Rust, Zig, assembly, "whatever is gonna run the fastest and most stable"
- it is built from a black box, from the feature list and a spec sheet for each feature
- it goes in a new repository, with the same four branches
- the two are kept in parallel, feature for feature, but the new language and its agents get limited input from the Python version
- the Python version's features stay frozen, for the most part, for the whole rewrite
- the new edition will probably replace the Python one at about 2.5.x
- the Rust edition is fully compatible with the Python one at the API level, and the agent, already written in Rust, is the same on both

[The head maintainer's brief](HEAD_MAINTAINER.md) says how both repositories and all their branches are kept from 2.0.0 to the Python edition's retirement and after.

## How to read this

A phase is `R` and a number, and an item `RW` and a number. A **Status** cell is the ledger. A decision for the owner is `B-D` and a number (section 10). There are no time estimates on this page.

## 1. The language

The question was what runs fastest and most stable. Measured against what StorageForge does:

| Choice | Fast | Stable | Verdict |
| :--- | :--- | :--- | :--- |
| **Rust** | Native code, no garbage collector, and async I/O for hundreds of SSH sessions at once | Stable language and editions since 2015, a compiler that refuses memory and data-race bugs, and the post-quantum crates already proven against the Python edition (ML-KEM-1024, ML-DSA-87) | **Chosen.** The agent, the enclave and their wire format are already Rust (decided 2026-11-18), so StorageForge becomes one language on the server and on hosts |
| Zig | As fast as Rust or C | Not at 1.0. Its language and standard library still change between releases, so code written today needs rework at each one | Rejected by the owner's stability test. Look at it again when it reaches 1.0, for small tools only |
| Assembly | Fast only where a hot loop is CPU-bound | Has to be written per architecture (x86-64 and arm64 at least), can't be audited at the size of StorageForge, and has no memory safety at all | Rejected. StorageForge spends its time waiting on SSH, disks, networks and databases, not on the CPU. Where assembly helps (hashing, AES, ML-KEM), the vetted crypto libraries already carry it |
| C or C++ | Fast | Memory bugs are the largest class of security flaws, and StorageForge runs as root on other people's machines | Rejected |
| Go | Fast enough | Stable | Not chosen: it adds a garbage-collected second language beside the Rust that already exists |

**The browser** runs only JavaScript and WebAssembly. The web UI is written again in TypeScript, compiled to plain JavaScript, against the API contract (decision B-D4). WebAssembly only where a measurement shows the map or graph layout needs it.

**Faster is measured, not claimed.** The contract (section 4) holds benchmarks, each run against both editions on the same lab hardware: scan ingest per second, search latency at a million files, a plan check of 500 steps, the map drawn at 200 hosts and 2,000 workloads (today's browser test), memory at rest, and cold start. The release notes give what was measured. They never promise a number that wasn't.

Build targets: static musl binaries for x86-64 and arm64, in Wolfi images, signed as today. Async runtime, HTTP server, database drivers and SSH library are the Rust workers' choice, recorded in the Rust repository's decisions, never in the contract.

## 2. The clean-room method

Clean room here means **the Rust edition's design is its own.** Its authors work from what StorageForge must do, never from how the Python edition does it. That way its bugs aren't copied, its structure suits Rust, and the spec is forced to be complete. Both editions are the owner's, under Apache 2.0, so this is a choice of method, not a legal need.

Three roles:

| Role | Reads | Writes |
| :--- | :--- | :--- |
| **Spec authors** | The Python repository (code, docs, tests), and the Python edition running in the lab | The contract repository only: spec sheets, the conformance suite, the API and data contracts, profiles |
| **Implementers** | The contract repository and the Rust repository. The Python edition only as a running black box in the lab: its API, CLI and what its scripts do to a lab host | The Rust repository |
| **Head maintainer** | Everything | The contract, briefs to both sides, merges ([the brief](HEAD_MAINTAINER.md), section 6) |

What crosses from the Python side to the Rust side is the contract, and nothing else: prose specs, tests written as data, OpenAPI, stored and wire formats, profiles (which are data), and the parity ledger. No code crosses. No pseudocode that follows the Python structure crosses either, and no Python module or function names. An implementer who has seen Python code reports it, and the work since is reviewed for copied structure before it merges (`barrier-log.md`).

**The agent is the same on both editions** (the owner, 2026-12-13). The agent, `storageforge-agentctl` and `wire`, the framing they share, are already Rust and were written to their own specs as a separate program. They move into the Rust repository as they are, with their history, and are not written again. Both editions run the same signed agent image, and the agent's side of everything (enrolment, the tunnel, signed manifests and plugins, readings) is a wire format in the contract that both controllers speak. A host's agent doesn't know or care which edition controls it, and nothing on it changes when an install moves from one to the other. Decision B-D1 asks only whether the key enclave goes the same way; the recommendation is yes, for the same reasons.

### 2.1 Full API compatibility

The Rust edition is fully compatible with the Python edition at the API level (the owner, 2026-12-13). The API contract (`api/openapi.yaml`) is the most rigid part of the contract:

1. **Same routes, same shapes.** Every path and method, every request and response field with its type and meaning, every status code, every error body (`{"turned_off": true, "feature": NAME}` included), pagination, sorting and filters, and the headers clients depend on.
2. **Same sign-in and tokens.** Sessions through Authelia forward-auth and the break-glass admin, API tokens, MCP tokens and step-up behave the same, so a script, an integration or the MCP server works against either edition without a change.
3. **Same permissions per route.** A role that may call a route on one edition may call it on the other, and is refused with the same status on both.
4. **Tested on both, every run.** The API half of the conformance suite runs against both editions in CI. A difference is a failure of the edition that differs from the contract.
5. **One API change, both editions.** From 2.0.0 an API change lands in the contract first, then in both editions in the same minor version. A route is removed only after a deprecation the release notes announced one minor version ahead, in both editions.

The CLI's commands, flags and output formats meant for scripts are held to the same rule. Internal choices behind the API (the database layout, the async runtime, how a step is coded) are the implementers'. The stored data is not compatible byte for byte; it moves by the export and import (RW-91).

## 3. The spec sheet

One sheet per feature, in the contract repository under `specs/<area>/`. Written by spec authors from the Python edition's docs, code and behaviour. It is the only thing an implementer gets about the feature.

| Section | Holds |
| :--- | :--- |
| **ID and title** | `F-AREA-NNN`, a plain title, the version that brought it, the branches that have it (`main`, `mcp`, `proxy`) |
| **For the user** | What it does and why someone wants it, in two or three sentences |
| **Who** | The permissions it needs, with their risk level; which roles have them by default |
| **Inputs** | UI screens (described, with a screenshot from the Python edition allowed), API routes (by OpenAPI reference), CLI commands and flags |
| **Behaviour** | Numbered rules, each testable: what *must* happen, what *never* happens, the order of effects, limits, what happens at each error |
| **Words** | The exact text a user sees where it matters: report-first words (`ok`, `missing`, `conflict`), refusals, labels such as *not lab-tested* |
| **Stored data** | What it keeps, by reference to the data contract: tables, fields, formats, retention |
| **On hosts** | What it puts on a host and runs there, by reference to the profiles it uses. The rendered result is defined by the profile and its golden tests, so both editions write the same file |
| **Boundary** | Whether it is a security boundary, and the rules that keep it one |
| **Not in scope** | What it doesn't do, on purpose |
| **Conformance** | The test IDs that prove it, and its lab tier |
| **Not lab-tested** | What of it has never run in the lab, carried from the Python edition's labels |
| **Open questions** | Anything the spec author couldn't settle. A sheet with open questions can't be handed to an implementer |

A spec sheet describes behaviour that can be seen from outside: through the API, the CLI, the UI, a stored format, or a host after a deploy. Anything that can't be seen that way is the implementer's choice.

## 4. The contract repository

Its own repository (decision B-D3), pinned by commit from both code repositories, with one branch, `main`:

| Folder | Holds |
| :--- | :--- |
| `specs/` | The spec sheets, by area (hosts, scanning, search, views, planning, deploying, jobs, shares, storage, backup, network, security, vault and enclave, agent, toolbox, platform APIs, workloads, cloud-init, accounts and sign-in, notifications, admin, the file browser), and `proxy/` and `mcp/` for the branch features |
| `api/` | `openapi.yaml`: every route, its permission, its request and response, its errors and status codes |
| `data/` | Stored formats a second edition must read to import an install; wire formats both editions speak (the agent's tunnel, the enclave's vsock protocol, the sfnet directory, SSHSIG and ML-DSA-87 signature formats, profile packs, the Toolbox catalog) |
| `profiles/` | The profile format, the Jinja subset, every shipped profile with its golden tests (from part A) |
| `conformance/` | Test cases as data, each with an ID and the spec rule it proves: HTTP exchanges, CLI runs with expected output, and lab cases (a host's state before, an action, the state after) |
| `runner/` | The conformance runner, written new for the contract from its own format spec. It drives an edition only through its API, its CLI and the lab hosts |
| `bench/` | The benchmarks (section 1) |
| `parity.md`, `decisions.md`, `barrier-log.md` | The ledgers ([the brief](HEAD_MAINTAINER.md), section 12) |

**The conformance suite decides.** An edition is right when it passes. When an edition and the spec disagree, the edition is wrong. When the spec is unclear, the spec is fixed first, and then both editions follow it.

## 5. The Python edition during the rewrite

From 1.5.0 to 2.0.0 the Python edition's features are frozen, for the most part (the owner, 2026-12-13). That keeps the target from moving while the Rust edition is built toward it.

1. **What still lands:** bug fixes, security fixes, profile pack updates (they are data, and keep installs working as upstream tools change), docs, and whatever the contract needs from the Python side: spec sheets, conformance fixes, and the export for migration (RW-91).
2. **An exception** to the freeze is the owner's call. An approved feature goes spec-first into the contract, then into both editions, and is in the Rust edition's scope for 2.0.0.
3. **Patch releases** continue as 1.5.x on all four branches, signed and tagged as today.
4. **The Python edition is the first one run against the conformance suite.** Every test passes there before an implementer is given it. A test that fails against the Python edition is either a spec error or a Python bug, and is settled before it reaches the Rust side.

## 6. The Rust repository

Working name `StorageForge-rs` (decision B-D2). From its first commit it has:

- the four maintained branches, `main`, `mcp`, `proxy` and `mcp-proxy`, with the same merge flow as the Python repository. The branch features stay empty until R9, but the habit starts on day one
- the same two remotes, `github` and `origin` (Forgejo). Only the four branches go to GitHub
- the same licence (Apache 2.0), NOTICE, SECURITY.md, CODE_OF_CONDUCT and contact address (`contact@gabemurk.com`)
- CI on every push: `cargo build` for both targets, `clippy` with warnings as errors, `cargo test`, `cargo deny` (licences and advisories), the conformance runner at the contract's pinned commit, Syft SBOMs and Grype on every image, the white-label scan of UI files
- `unsafe` only in modules listed in the repository's decisions, each with a reason
- signed releases with the same key and the same tag scheme, `vX.Y.Z` and `vX.Y.Z-<branch>` (pre-releases as `v2.0.0-alpha.N`, `-beta.N`, `-rc.N`)

## 7. Phases

Each phase ends with an alpha tag on the Rust repository's `main` and a report to the owner: what passes, what doesn't, what was measured. A phase is done when its conformance tests pass, not when its code is written.

| Phase | Theme | Items | Done when |
| :--- | :--- | :--- | :--- |
| **R0** | The contract, from part A | RW-01 to RW-05 | Every spec sheet has no open questions, and the whole suite passes against the Python edition on all four branches |
| **R1** | The repository and its foundations | RW-10 to RW-16 | CI green on all four branches, an empty server that starts, signs in and answers `/api/me` |
| **R2** | Accounts, audit, vault, enclave | RW-20 to RW-26 | The sign-in, roles, audit chain and vault tests pass; the enclave answers |
| **R3** | Hosts and scanning | RW-30 to RW-36 | Scans of every lab distro match the Python edition's index, field for field |
| **R4** | The web UI and the views | RW-40 to RW-45 | Every page of the Python edition exists, the browser tests pass, white label holds |
| **R5** | Planning and generated scripts | RW-50 to RW-55 | Every step kind renders, from the same profiles, the same host effects as the Python edition in the lab |
| **R6** | Deploying, jobs, schedules, alerts | RW-60 to RW-65 | The deploy, job and scheduler tiers pass |
| **R7** | Networks | RW-70 to RW-75 | The network tiers pass, on real RouterOS, OpenWrt and OPNsense |
| **R8** | The rest of `main` | RW-80 to RW-87 | Every feature of `main` in the ledger passes |
| **R9** | The branch features | RW-90a to RW-90c | `mcp`, `proxy` and `mcp-proxy` pass their own specs |
| **R10** | Migration, parity, 2.0.0 | RW-91 to RW-97 | Section 8 |

### R0: The contract

| Item | What | Status |
| :--- | :--- | :--- |
| **RW-01** | The contract repository made from part A's handover (XP-100 to XP-104), with its layout (section 4) | open |
| **RW-02** | Every spec sheet reviewed by a second spec author for gaps: a rule with no test, a behaviour seen in the lab that no rule names, an open question | open |
| **RW-03** | The suite green against the Python edition on `main`, `mcp`, `proxy` and `mcp-proxy` | open |
| **RW-04** | The benchmarks written and run against the Python edition, as the baseline | open |
| **RW-05** | The barrier written into every implementer's brief, and the barrier log started | open |

### R1: The repository and its foundations

| Item | What | Status |
| :--- | :--- | :--- |
| **RW-10** | The repository, its branches, remotes, licence, CI, signing (section 6) | open |
| **RW-11** | The agent, `storageforge-agentctl` and `wire` moved in with their history and recorded image checksums, and the enclave too if B-D1 is yes. The Python edition switches to their signed releases from the new repository; from then on one agent image serves both editions | open |
| **RW-12** | Configuration: the settings registry and install-time variables, from the data contract (part A, XP-05 and XP-18) | open |
| **RW-13** | The database layer for SQLite and PostgreSQL, and the Rust edition's own migrations. It reads nothing of the Python edition's except through the import (RW-91) | open |
| **RW-14** | The HTTP server, with the OpenAPI checks in CI against both editions from the first route (section 2.1): paths, fields, error shapes and status codes as the contract has them | open |
| **RW-15** | Logs, the feature switches, branding with no product name in the UI | open |
| **RW-16** | The profile engine: format, the Jinja subset rendered with MiniJinja, parsers, golden tests, all from the contract, passing every shipped profile's tests byte for byte | open |

### R2 to R9

Each item is one area of the spec sheets, built from them and done when its conformance tests pass. The areas follow the order things depend on each other.

| Item | Area | Status |
| :--- | :--- | :--- |
| **RW-20 to RW-26** | Accounts, roles and permissions, Authelia forward-auth and the break-glass admin, step-up, WebAuthn, the hash-chained audit log in the contract's format, the vault and the enclave client, the secret store | open |
| **RW-30 to RW-36** | SSH with the policy profiles, host pinning, read-only access, scans, the index and search, host facts, capacity and cleanup, Docker and Git inventories | open |
| **RW-40 to RW-45** | The web UI in TypeScript: shell and navigation, Topology, Graph, Details, the network dashboard and topology, Admin (with Integrations from part A) | open |
| **RW-50 to RW-55** | Designs and their versions, change plans and every step kind, Moves, shares, storage tasks, checks, script generation from profiles, the Why link | open |
| **RW-60 to RW-65** | The signed runner and deploy access, jobs and `storageforge-job`'s conf formats, the scheduler, the sync engine, drift, alerts and the notification center | open |
| **RW-70 to RW-75** | The StorageForge network and relays, overlays, tunnels, firewall writers and access rules, network devices and the transpiler, traffic | open |
| **RW-80 to RW-87** | The agent's controller side and its receiver, security depth (ransomware defence, playbooks, crypto inventory), the Toolbox and its catalog, platform APIs, workloads and VMs, backup jobs, cloud-init templates, host users, the file browser | open |
| **RW-90a** | `mcp`: the MCP server, from its spec | open |
| **RW-90b** | `proxy`: SF Edge, from its spec: the edge controller as its own program, exits, sites, devices, DNS and the PowerDNS-compatible API, encrypted DNS, relays, workers | open |
| **RW-90c** | `mcp-proxy`: both, merged as the flow says | open |

### R10: Migration, parity, 2.0.0

| Item | What | Status |
| :--- | :--- | :--- |
| **RW-91** | **Export and import.** The Python edition gets a signed export of an install (database, designs, plans, schedules, jobs, operator profiles, the audit chain with its verification state, the vault sealed for the enclave). The Rust edition imports it, verifies the audit chain across the move, and refuses a partial import. Hosts are not touched (B: the vault and keys) | open |
| **RW-92** | Everything deployed by the Python edition keeps working under the Rust one without a redeploy: scripts, units, job confs, tunnels, firewall rules, the agent. Proved in the lab from a real install of each of the two latest 1.5.x versions | open |
| **RW-93** | The conformance suite at 100% for every feature in the ledger, on all four branches, or a gap the owner accepted in writing | open |
| **RW-94** | The benchmarks run on both editions, and the results in the release notes | open |
| **RW-95** | The audit of the whole Rust edition to the audit rules, by reviewers who didn't write it; each High and Medium fixed or decided | open |
| **RW-96** | The full KVM lab against the Rust edition | open |
| **RW-97** | 2.0.0: the release notes, the parity ledger, every *not lab-tested* label, both editions released together (section 8) | open |

## 8. 2.0.0

2.0.0 is released when:

1. the Rust edition passes every conformance test of every feature in the ledger on all four branches, or each gap is one the owner accepted in writing and is in the release notes
2. an install of the Python edition imports into the Rust edition with its data whole, and nothing on its hosts needs a redeploy, its agents included (RW-91, RW-92)
3. every route of the API contract passes its tests on both editions, so a client, a script or the MCP server written against one works against the other (section 2.1)
4. no High or Critical finding is open
5. the full lab has passed against the Rust edition
6. the owner says so, and signs the tags

**Both editions are 2.0.0.** The version names a feature level, and the frozen Python edition has the same features. Python 2.0.0 is the last 1.5.x, plus the export (RW-91), plus the proof that it passes the same suite (decision B-D5). From 2.0.0 the two are kept in parallel as the head maintainer's brief says. New features are specified once and built in both, until the Python edition is retired at about 2.5.x.

## 9. Risks

| Risk | What keeps it small |
| :--- | :--- |
| **The second-system effect**: the rewrite grows features and slips | The rewrite adds nothing. An improvement an implementer wants goes into `decisions.md` as a proposal for 2.1, never into 2.0.0 |
| **The spec misses behaviour** users depend on | Spec authors work from running behaviour as well as docs; R0 runs the suite against the Python edition; implementers may observe the Python edition as a black box in the lab, and every question they ask becomes a spec rule |
| **Stored formats drift**, and an install can't move | The data contract (XP-103) and the import tests from real installs (RW-91, RW-92) |
| **Hosts break** on the switch | Rule 16 already means hosts depend on nothing of the controller's; the agent is one program for both editions (section 2); RW-92 proves it in the lab |
| **Clients break** on the switch | Full API compatibility (section 2.1), tested on both editions in every CI run |
| **Faster isn't faster** | The benchmarks, run on both editions on the same hardware, before any claim |
| **Agents drift from the spec**, or confidently report work as done | Conformance tests are the evidence, not reports. The head maintainer reviews every diff |
| **The barrier leaks** | One repository per worker, the barrier log, review of work after a breach ([the brief](HEAD_MAINTAINER.md), section 6) |
| **Two editions double the security work** | Embargoed fixes go to both editions at once, and the Python edition's retirement at about 2.5.x ends it |

## 10. Decisions for the owner

| # | Question | Recommendation |
| :--- | :--- | :--- |
| **B-D1** | The agent, `storageforge-agentctl` and `wire` are decided: the same on both editions, moved as they are (the owner, 2026-12-13). Does the key enclave go the same way, or get written again clean-room | Move it too, with its history. It is a security boundary built and lab-tested to its own spec, and one signed enclave image for both editions keeps the vault's move between them simple |
| **B-D2** | The Rust repository's name | Owner's choice. `StorageForge-rs` is the working name; product names are fine in repositories (the UI stays white-label) |
| **B-D3** | The contract in its own repository, or in a folder of the Rust repository | Its own repository. It keeps the barrier simple (implementers get two repositories, never the Python one), and both editions pin it the same way |
| **B-D4** | The web UI's language | TypeScript compiled to plain JavaScript, a small framework or none, chosen by the implementers; WebAssembly only where measured |
| **B-D5** | Does the frozen Python edition also release 2.0.0 | Yes: same feature level, same version, so "2.x" means one thing to users. Its patch numbers are its own |
| **B-D6** | How an exception to the Python freeze is asked for and approved | The head maintainer brings it with a spec sheet draft; the owner approves or not; approved ones are in the Rust edition's 2.0.0 scope |
| **B-D7** | The support period for the Python edition after it is retired | The owner's, at the retirement. To weigh: the EU Cyber Resilience Act's expectations for security updates if StorageForge is sold, and how long installs take to move |
| **B-D8** | Zig and assembly | Not used for 2.0.0 (section 1). Zig looked at again when it reaches 1.0 |
| **B-D9** | Both databases (SQLite and PostgreSQL) in the Rust edition | Yes, as today: SQLite for small installs, PostgreSQL for larger ones; the conformance suite runs on both |
