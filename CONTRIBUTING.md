# Contributing

## Set up and test

```bash
cd storageforge-indexer
python3 -m venv .venv && .venv/bin/pip install -e ".[postgres,test]"
.venv/bin/python tests/run.py                 # light: a minute, after any change
.venv/bin/python tests/run.py all -j 8        # the whole suite, before a merge
```

The suite is in three blocks, light, medium and heavy, of controlled tests, plus random tests that run in light with a few fixed examples and again in `deep` with many: see [tests/README.md](storageforge-indexer/tests/README.md). Without the install, every test that needs Flask errors with `ModuleNotFoundError`, so a bare `python3 -m unittest` says little. To run the suite on PostgreSQL as well, see [Operations](docs/operations.md#tests). CI runs each block on both databases, plus ruff and shellcheck, from `.forgejo/workflows/ci.yml`.

## Branches

Four branches are maintained, each pushed to both GitHub (`github`) and Forgejo (`origin`):

| Branch | Holds | Kept in step by |
| :--- | :--- | :--- |
| `main` | The baseline: storage and the basics. Mostly stable | — |
| `mcp` | `main` + the MCP server | merging `main` in |
| `proxy` | `main` + SF Edge | merging `main` in |
| `mcp-proxy` | `mcp` + `proxy` | merging `mcp` and `proxy` in |

A fix to anything `main` has goes to `main`, then flows out by those merges, never the other way. Work on the MCP server goes to `mcp`, on SF Edge to `proxy`, and only what needs both to `mcp-proxy`. Merge rather than rebase a maintained branch: each is pushed, and others build on it.

## Rules every change follows

[Concepts](docs/concepts.md) has the full list. The ones that catch people out:

- **Scripts look before they act.** With no flags a generated script only reports. Reruns are safe, and anything that destroys data also needs `--destructive`.
- **Values reach Bash as data.** Quote with `shlex.quote` in Python. `test_no_generator_lets_a_value_run_as_code` runs every task type with hostile values, so a new field kind must be added there.
- **Every table is in a backup list.** A migration adds its table to `backup.ESSENTIAL` or `backup.REBUILDABLE`, for both SQLite and PostgreSQL.
- **New scripts bring tests.** Commands that need root or a real pool are tested against stand-ins: see `tests/test_storage_ops.py`.

## Adding a filesystem operation

Change plan tasks (one-off, in order) live in `changes.py`: add the type to `TYPES`, its title, its checks in `_check_task`, its `ARGS`, a `t_<name>` Bash function, and an Ansible step. Storage task blocks (repeatable, on a timer) live in `tasks.py`. The web forms are built from `TYPES`, so most operations need no JavaScript.
