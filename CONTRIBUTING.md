# Contributing

## Set up and test

```bash
cd storageforge-indexer
python3 -m venv .venv && .venv/bin/pip install -e ".[postgres,test]"
.venv/bin/python tests/run.py                 # light: a minute, after any change
.venv/bin/python tests/run.py all -j 8        # the whole suite, before a merge
```

The suite is in three blocks, light, medium and heavy, of controlled tests, plus random tests that run in light with a few fixed examples and again in `deep` with many: see [tests/README.md](storageforge-indexer/tests/README.md). Without the install, every test that needs Flask errors with `ModuleNotFoundError`, so a bare `python3 -m unittest` says little. To run the suite on PostgreSQL as well, see [Operations](docs/operations.md#tests). CI runs each block on both databases, plus ruff and shellcheck, from `.forgejo/workflows/ci.yml`.

## Fork it

StorageForge is meant as a good building block. You don't have to send anything back to use it your way: fork it, cut it down, change it or build on it to fit what you need, under the Apache License 2.0. If a change could help others too, a pull request is welcome, and the rules below are what one needs to be merged here.

## Branches

Five branches are maintained, each pushed to both GitHub (`github`) and Forgejo (`origin`):

| Branch | Holds | Kept in step by |
| :--- | :--- | :--- |
| `main` | The baseline: storage and the basics. Mostly stable | — |
| `mcp` | `main` + the MCP server | merging `main` in |
| `proxy` | `main` + SF Edge | merging `main` in |
| `mcp-proxy` | `mcp` + `proxy` | merging `mcp` and `proxy` in |
| `sf-files` | `main` + SF Files (a file browser and editor) | merging `main` in |

A fix to anything `main` has goes to `main`, then flows out by those merges, never the other way. Work on the MCP server goes to `mcp`, on SF Edge to `proxy`, and only what needs both to `mcp-proxy`. Merge rather than rebase a maintained branch: each is pushed, and others build on it.

## Licence and sign-off

StorageForge is licensed under the [Apache License 2.0](LICENSE), and so is every contribution to it (section 5 of the licence). By
contributing you also certify the [Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change or
otherwise have the right to submit it under that licence. Say so by signing off every commit:

```bash
git commit -s        # adds "Signed-off-by: Your Name <you@example.com>"
```

**AI assistance is welcome, and must be said.** Much of StorageForge was written with AI assistance, and the commits say so with a
`Co-Authored-By:` (or `Assisted-by:`) trailer naming the tool. Do the same. You remain responsible for every line: read it, test it, and
don't submit code an assistant reproduced from somewhere else under a licence that doesn't fit Apache 2.0.

## Making a release

Each of the five maintained branches is released, with its own signed tag, so an installation of any of them can update itself ([Updates](docs/operations.md#updates)):

| Branch | Tag |
| :--- | :--- |
| `main` | `vX.Y.Z` (a fix to a release: `vX.Y.Z.N`) |
| `mcp` | `vX.Y.Z-mcp` |
| `proxy` | `vX.Y.Z-proxy` |
| `mcp-proxy` | `vX.Y.Z-mcp-proxy` |
| `sf-files` | `vX.Y.Z-sf-files` |

`X.Y.Z` is the same version on all five. The release workflow refuses a tag that is not on its branch, or whose version is not the one in the code it tags, and `storageforge-update` installs only a tag signed by the key in [`docker/update/release_signers`](storageforge-indexer/docker/update/release_signers), so sign every tag with `git tag -s` and the SSH signing key (`git config gpg.format ssh` and `user.signingkey` pointing at it).

1. On `main`, set the version in `storageforge_index/__init__.py`, `pyproject.toml`, the Dockerfile's `ARG VERSION` and every compose file's image tag (`test_bughunt_rest_a` checks they agree), turn the changelog's *Unreleased* heading into `## X.Y.Z — YYYY-MM-DD`, commit and push `main` to both forges.
2. Tag in this order, main first, then `mcp` and `proxy` once `main` is merged into them, then `mcp-proxy` once both are merged into it, so each branch carries the release's version and changelog. With `V=X.Y.Z`:

   ```bash
   git switch main && git pull --ff-only origin main
   git tag -s "v$V" -m "StorageForge $V"
   for b in mcp proxy; do
     git switch "$b" && git pull --ff-only origin "$b" && git merge --no-edit main
     git tag -s "v$V-$b" -m "StorageForge $V ($b)"
   done
   git switch mcp-proxy && git pull --ff-only origin mcp-proxy && git merge --no-edit mcp && git merge --no-edit proxy
   git tag -s "v$V-mcp-proxy" -m "StorageForge $V (mcp-proxy)"
   git switch sf-files && git pull --ff-only origin sf-files && git merge --no-edit main
   git tag -s "v$V-sf-files" -m "StorageForge $V (sf-files)"
   for t in "v$V" "v$V-mcp" "v$V-proxy" "v$V-mcp-proxy" "v$V-sf-files"; do
     git verify-tag "$t" && git cat-file tag "$t" | sed -n 's/^tag //p'    # signed, and the name inside is the tag's own
   done
   ```

   A merge that conflicts is resolved and tested on its branch before it is tagged. Then push the branches and the tags to both forges:

   ```bash
   for r in github origin; do
     git push "$r" main mcp proxy mcp-proxy sf-files
     git push "$r" "v$V" "v$V-mcp" "v$V-proxy" "v$V-mcp-proxy" "v$V-sf-files"
   done
   ```
3. On GitHub, [the release workflow](.github/workflows/release.yml) makes a **draft** release for each tag: the changelog section of `X.Y.Z` as its notes, a source tarball and its `SHA256SUMS`, titled `StorageForge X.Y.Z` for `main` and `StorageForge X.Y.Z (mcp)` and so on for the others. Only `main`'s is marked the latest release. It fails if the tag is not on its branch, isn't the version in the code, or the changelog has no section for it (`python tools/release_notes.py X.Y.Z` shows what it will use).
4. Sign what needs signing offline with `release/sign.sh` (the enclave image, the agent, the Toolbox catalog), add the signatures with `gh release upload TAG FILE...`, read each draft, and press **Publish**.

Forgejo has no release workflow yet: make its release by hand from the same notes.

## Rules every change follows

[Concepts](docs/concepts.md) has the full list. The ones that catch people out:

- **Scripts look before they act.** With no flags a generated script only reports. Reruns are safe, and anything that destroys data also needs `--destructive`.
- **Values reach Bash as data.** Quote with `shlex.quote` in Python. `test_no_generator_lets_a_value_run_as_code` runs every task type with hostile values, so a new field kind must be added there.
- **Every table is in a backup list.** A migration adds its table to `backup.ESSENTIAL` or `backup.REBUILDABLE`, for both SQLite and PostgreSQL.
- **New scripts bring tests.** Commands that need root or a real pool are tested against stand-ins: see `tests/test_storage_ops.py`.

## Adding a filesystem operation

Change plan tasks (one-off, in order) live in `changes.py`: add the type to `TYPES`, its title, its checks in `_check_task`, its `ARGS`, a `t_<name>` Bash function, and an Ansible step. Storage task blocks (repeatable, on a timer) live in `tasks.py`. The web forms are built from `TYPES`, so most operations need no JavaScript.
