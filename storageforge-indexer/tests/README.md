# The unit suite

Run from `storageforge-indexer`, after `pip install -e ".[postgres,test]"`. Without `test` (Hypothesis and `shellcheck`) the random tests and the three `shellcheck` tests over the generated scripts skip, and everything else runs. `run.py` finds the venv's `shellcheck` whether or not the venv is activated.

```bash
python tests/run.py                  # light: the minute after any change
python tests/run.py light medium     # both
python tests/run.py all -j 8         # light, medium and heavy, eight classes at a time: what CI runs
python tests/run.py deep -j 8        # the random tests again, with many examples and a fresh seed
python tests/run.py --list heavy     # what is in a block
python -m unittest discover -s tests # everything in one process, as before
```

Every block also runs on PostgreSQL when `STORAGEFORGE_TEST_PG` names a server it may create databases on (see [Operations](../../docs/operations.md#tests)). There, each test's database is a copy of a template that already holds every migration ([`dbfactory.py`](dbfactory.py)); the template is rebuilt when a migration file changes. That took the full run on the owner's machine from 29 minutes to under 9 on 2026-11-18 (2,254 tests, `-j 6`). A test of the migrations themselves asks for an empty database with `dbfactory.make(..., empty=True)`, and `STORAGEFORGE_TEST_PG_TEMPLATE=0` migrates every database from nothing, as before. CI runs light, medium, heavy and deep as four steps on each database (`tests/ci.sh <block>`), and each step runs even when one before it failed.

## Never as root, never this machine

The suite runs as a normal user. It must never change the machine it runs on ([#32](https://git.oddlyfuntional.us/Gabe/StorageForge/issues/32)).

**Why.** The generated scripts (fence, sentinel, brake, agentctl, the security cleanroom, quarantine, forensics, managed tasks, the agent's setup, the scheduler, the Docker and Proxmox steps, and more) take their test paths from variables such as `SF_SEC_ROOT`, `STORAGEFORGE_AGENT_SETUP_ROOT`, `STORAGEFORGE_TASK_STATE` and `SF_SECRET_DIR`, about sixty in all. They read them only when `EUID != 0`. As root they ignore them and write the real paths. On 2026-12-19 three root runs on a dev container installed `sf-fence` and `sf-sentinel` units, `/usr/local/sbin/storageforge-{fence,sentinel,brake,agentctl}`, a sudoers line and its group, `/etc/storageforge` and `/var/lib/storageforge`. They also loaded the fence's nft tables.

**What the suite does about it** ([`rootguard.py`](rootguard.py)):

- **As root it refuses** and exits with status 2, unless `SF_TESTS_ALLOW_ROOT=1` is set.
- **With `SF_TESTS_ALLOW_ROOT=1` it drops root before any test is imported.** It becomes `SF_TESTS_USER` (a name or uid) if set. Otherwise it becomes the user `sudo` came from, then the checkout's owner, then `nobody`. Groups, gid and uid are all dropped, so no test can take root back. That user must be able to write the checkout. Use this only in a container or VM made for the tests. [`ci.sh`](ci.sh) still makes its own user and drops to it before Python starts.
- **The Docker `test` stage** (`docker build --target test .`) is a throwaway container. It opts in and drops to Wolfi's `nonroot` user. Then the one test that needs root runs alone as root: `test_platform`'s chroot test. `SF_TESTS_ROOT_ONLY=<its id>` allows that, only for a test listed in `rootguard.ROOT_TESTS` and only through `python -m unittest`: any other test in the run, or another class's set-up, ends it with status 2 before it starts. The test runs a copy of the job script whose folders are its temporary folder, and the host check at the end still runs.
- **Every way in is covered.** `run.py` calls the guard first. [`conftest.py`](conftest.py) does the same for `python -m pytest tests`. `python -m unittest discover -s tests` imports [`test_0_rootguard.py`](test_0_rootguard.py) first, because discovery sorts modules by name. Every `test_*.py` calls `rootguard.install()` as its first statement, before it imports anything, so running any one of them alone (`python -m unittest test_x` in `tests`, or `tests.test_x` from the project folder) is covered too. `test_0_rootguard.py` fails if a module lacks it or calls it late, and imports every module as a pretend root to see each one refuse.
- **At the end of the run, the host is checked.** The check compares `/etc/sudoers.d`, `/etc/systemd/system`, `/usr/local/sbin`, `/usr/local/bin`, `/etc/group`, `/var/cache/storageforge`, root's `~/.local/share/storageforge` and `nft list tables` with how they were at the start. It also notices if `/etc/storageforge` or `/var/lib/storageforge` appeared. Any change fails the run loudly and lists what changed. A folder this user may not list, such as `/etc/sudoers.d`, is checked by its own modification time. The nft tables are compared only where this user may list them. A change made by something else on the machine during the run, such as a package update, fails it too: run again.

**Why the scripts were not changed instead.** An override that root honoured, even behind a test-only marker, would let anyone who can set a root process's environment redirect a root tool's writes. That could happen through a unit's `Environment=`, an `env_keep` in sudoers or an `AcceptEnv` in sshd. `sudo` resets the environment by default, but not every setup keeps that default. Dropping root in the tests leaves every production script exactly as safe as it was: as root, nothing in its environment moves where it writes.

**For a new test** that runs a generated script: give it a temporary root through the script's own variables, as the tests beside it do. Never load nft tables, sudoers or units for real; use stand-in `nft` and `systemctl` on `PATH`, or `unshare -rn` for nft in a namespace of its own. A new test module starts, after its docstring, with the same five lines as the others: the `rootguard` import and `rootguard.install()`.

## Three blocks

[`blocks.py`](blocks.py) says which class is in which. A class it does not name is light. [`test_blocks.py`](test_blocks.py) fails when a name there is no longer a class, so a renamed class can't drop into light unseen.

| Block | What its tests need | On 2026-11-16, one core | With `-j 12` |
| :--- | :--- | ---: | ---: |
| **light** | Python and a temporary database: parsers, compilers, scripts as text, the API through Flask's test client | 1,223 tests, 83 s | 13 s |
| **medium** | local tools: bash running generated scripts, telnet and console sessions, the scheduler's runner, nft and iptables in check mode, longer API walks | 227 tests, 102 s | |
| **heavy** | real servers and real time: Chromium, sshd, Docker, the sentinel and its decoys, key rotation, scans end to end | 409 tests, 741 s | |
| all three | | 1,859 tests, 941 s | 125 s |

`run.py` lists, at the end of a run on one core, any light test over 1.5 s and any medium test over 6 s: move its class in `blocks.py`, or make it faster. Under `-j` the machine is shared and times say little, so it lists none. The longest class, `test_rotation.Rotation` at about 100 s, sets the floor for `all -j`.

`-j N` runs N worker processes, each taking the next class off a queue, so a class keeps its `setUpClass` and its order. Every test makes its own temporary folder, database and ports. A test that fails under `-j` and passes alone is a finding: say so rather than widening its margin.

## Controlled and random

Most tests are **controlled**: one input, one answer, named for what it shows (`test_a_redirect_read_from_a_firewall_reads_back_as_a_redirect`).

The **random** tests are the `test_props_*.py` modules, using [Hypothesis](https://hypothesis.readthedocs.io). Each says what must hold for every input of a kind, and Hypothesis looks for an input where it doesn't, then shrinks it to the smallest it can find.

| Module | What must hold |
| :--- | :--- |
| `test_props_netlang.py` | The network language reads back what it accepts, every target emits every statement or says why not, no accepted value holds a character a shell reads, a comment reaches `ufw` as one argument, and the shell targets run only their own commands |
| `test_props_search.py` | A pattern finds the same names by every road (extension, exact, prefix, trigram index, PostgreSQL regex) as a plain `fnmatch` does, through the scanner's own write path |
| `test_props_parsers.py` | Every parser of host and device output reads any text, keeping what it can, or refuses it with a `ValueError` that says why. Real fixtures are damaged too. A new `parse*` function fails the suite until it has a contract |
| `test_props_capacity.py` | Every byte of a pool's raw space is counted once, no pool survives losing all its disks, more disks never give less, and any route needs a known permission, with more permissions never allowing less |
| `test_props_paths.py` | A path is under a folder exactly when the folder's names are the first of its own, so `/tank2` is not under `/tank` and no relative path is under `/`, and the mount of a path is the deepest folder that holds it |
| `test_props_scripts.py` | A hostile value built from every piece of shell syntax is data in every send, task and plan script, or is refused. Checked as text by a scanner that follows Bash's quoting, with `bash -n`, and by running the send scripts |
| `test_props_cloudinit.py` | A cloud-init template's note, full name, file, command words and extra block are refused with a reason, or rendered into user-data that YAML reads back to exactly what was written, with no StorageForge marker from the template |

They run in two ways ([`props.py`](props.py)):

- **In light**, a small number of examples, the same ones every run, so a red light run is a change and not luck.
- **In `deep`**, 2,000 examples each (`--examples N` to change it) from a fresh seed. A failure is kept in `.hypothesis/` and tried first next time.

When one fails, Hypothesis prints the smallest input it found. **Add that input as a controlled test** (or an `@example` on the random test), so it stays pinned when the seed moves on. Each bug the random tests found on 2026-11-16 is pinned this way: see `test_routers.Language`, `test_indexer.Patterns`, `test_props_parsers.FoundByTheseTests`, `test_md_services` and `tests/vectors/capacity.json`.

## Stress runs

[`stress/`](stress/) puts a real server under load until it breaks, so it can be made to cope and pushed again. It is not part of the suite: it
loads the machine on purpose.

```bash
python tests/stress/seed.py /tmp/sf/big.db 20 100000        # 20 hosts of 100,000 files, written as a scan writes them (about 50 s)
python tests/stress/hammer.py /tmp/sf/big.db --stages 8,32,64,128,256,512 --seconds 30 --out /tmp/sf/run.json
python tests/stress/hammer.py /tmp/sf/big.db --stages 64 --only light            # one kind of route, to tell which slows the other
python tests/stress/hammer.py /tmp/sf/big.db --stages 32 --profile /tmp/sf/spy.txt   # where the server's time went (py-spy)
python tests/stress/hammer.py /tmp/sf/big.db --stages 64,128 --writer 10           # and a scan of a new host lands every 10 s
python tests/stress/seed.py postgresql://sf:sftest@127.0.0.1:55433/sfstress 20 100000   # the same on PostgreSQL (about 6 min)
```

`hammer.py` starts `storageforge-index serve` in a temporary folder of its own (database, data folder, home: a real install is never touched),
times the cold start (the folder index and the file map, built once), then runs each stage with that many clients asking with no pause, across
the routes that read the most. A client waits out a `503` with `Retry-After` as the page does. A stage breaks when:

| Limit | |
| :--- | :--- |
| light routes, p99 | 2 s: a list of hosts, the map, a host's logs must stay quick whatever else runs |
| queued routes, p99 | 30 s: searches, duplicate files and exports, admitted four at a time |
| folder analyses, p99 | 90 s: the file map, twin and cold folders, built one at a time |
| errors | 5 %, counting anything but an answer under 500 |
| memory | 6 GiB for the server, and 4 GiB left on the machine: past that the server is killed, and that is the finding |

What it found on 2026-11-16, at two million files, and what changed (each pinned in `test_under_load.py` or `test_props_folders.py`):

| Round | Broke at | Why | Now |
| :--- | :--- | :--- | :--- |
| 1 | 8 clients | Each request for the file map built it again: 5.7 GiB, past 30 s | One build per analysis; the others wait for it |
| 2-3 | 8 | The request that started a build held its thread for all of it | Built off the request; a request waits 2 s, then is asked back |
| 3 | 8 | The file map's twin folders waited for the slot the file map held | An analysis inside a build is made on its slot |
| 4 | 8 | Every host's twin folders repeated the fleet-wide comparison | Made once per folder index, filtered per host |
| 6 | 32 | `_noise()`, the system-folder test, was 3 s of a host's file map | One regular expression, held to the old rules by a random test |
| 8 | 32 | Fourteen connections, each with a 256 MiB SQLite cache: 4.6 GiB | 16 MiB for a request's connection |
| 8 | 32 | Searches and exports filled every thread; a list of hosts took 2 s | Four at a time, the rest asked back in a second |
| 9 | 128 | Waitress took 100 connections and kept idle ones 120 s | 500, and idle ones closed after 30 s |
| 10 | 64 | The analyses were Python in the web's process, sharing its interpreter with every request | A worker process of their own (`folderwork.py`), replaced if it dies; the folder index is its memory |
| 11 | 64 | A request waited 2 s for an analysis, holding a thread | 0.25 s under `serve()`, then asked back in 2 s; at most 32 builds waiting |
| 12, `--writer 10` | 64 | Each scan moved the scan id and emptied the analysis cache; mid-scan nothing was kept, so analyses never settled | The last result is answered at once, marked `stale`, while one build of the new one runs; during a scan it stands and nothing is built. One made mid-scan is never served as current (GM-25) |
| PostgreSQL 1 | 32 | Docker's 64 MiB `/dev/shm` ran out under parallel searches: a 500 | Class 53 errors (and SQLite's busy lock) are a `503` the page waits out; `docs/database.md` says to give the container `--shm-size=256m` |
| PostgreSQL 2, `--writer 10` | 64 | An analysis made for the first time took longer than the page's 20 retries | 40 retries, about 90 s |

SQLite and PostgreSQL side by side, two million files, 30 to 40 s stages:

| | SQLite | PostgreSQL 16 (Docker, default settings) |
| :--- | :--- | :--- |
| writing the fleet (`apply_diff`, 100,000 files a host) | 47 s, 0.9 s a host | 349 s, 10.7 s a host: 3.9 s of it is foreign-key checks, row by row, on `file_records` and `directories`; the rest is twelve indexes |
| database size | 0.74 GiB | 1.44 GiB |
| a scan of 20,000 files landing at 64-128 clients | 1.1 s | 4 to 8 s |
| 128 clients, every kind of route, light p99 | 1.6 s | 1.75 s |
| 128 clients, searches and exports p99 | 14 s | 7.7 s |
| 256 clients, answers a second | 39 | 51 |
| the web process's memory | about 2.5 GiB (SQLite's cache and mapped pages are in it) | 0.2 to 0.3 GiB |
| with a scan every 10 s, up to 128 clients | passes, no errors | passes, no errors |

The foreign-key checks are where PostgreSQL's scans lose most: the rows are joined to their parents in the same transaction, so the checks can't
fail. Dropping or reshaping those keys is a migration, and the owner's to decide.

Where it stands: on either database, with scans landing or not, 128 clients asking with no pause pass every limit (light routes 1.6 s at p99, queued ones
14 s, analyses 30 s, no errors, the web process under 2.5 GiB). 256 break the light routes at about 4 s: that is one Python process answering
about 40 requests a second, and the next step past it would be more than one web process, which the in-memory caches and sessions don't
allow yet.

## Where else tests live

- [`vectors/`](vectors/): capacity figures that `capacity.py` and the planner's JavaScript must both reach (`node tests/vectors/check.mjs`).
- [`feature_map.py`](feature_map.py): every feature, its unit tests and its lab check. `test_feature_map.py` holds it to the code and the docs.
- [`lab/`](lab/): the KVM lab's tiers, run by `examples/lab/lab.sh`, not by `run.py`. See [docs/kvm-lab.md](../../docs/kvm-lab.md).
