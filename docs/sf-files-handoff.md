# SF Files development handoff — 2026-12-12

Resume on **`sf-files`**, not `main` or `proxy`. It is the fifth release channel (`3323dd1c`), built on `main` by merging upstream changes. Do not rebase the published branch. The historical design's references to shipping directly on `main` predate that decision. No release or lab deployment is implied by a branch push.

[Setup and usage](files.md) · [Design and build order](superpowers/specs/2026-12-12-sf-files-design.md#build-order) · [Branch and release policy](../CONTRIBUTING.md)

## Checkpoint

- Phase 1 implemented: separate stack and address, group roles and deny-by-default path rules. Browse and search the controller index; only check the visible folder over SSH. Scoped corrections require write-back permission. Open individual files on demand. No recursive host crawl.
- Phase 2 in progress. Guarded text saves, backup, audit, managed-file confirmation, scanned upload and quarantine APIs, custom editor, tree, tabs and split panes are implemented. `48f56b86` passed eight Chromium checks with synthetic fixtures; its clean snapshot passed 209 tests, one skipped. Tabs are in memory, not persisted drafts.
- `f710aae1` integrated `main` through `3323dd1c`, including trusted proxy proof, a dedicated Files secret and no implicit loopback trust. Its snapshot found two intermittent helper failures. `8f34d90a` fixes watchdog cancellation; both regression cases failed before the change and 50 focused tests passed afterward. Verify the full gate for the checked-out tip rather than relying on earlier counts.
- Not validated end to end: real SSH hosts, live Authelia login through nginx, scanner startup and large uploads. The offline rootless build lacked pinned Wolfi and Authelia images. Host saves require Python 3. Scanner limits are documented in the guide. Do not treat a simulated scan as a live ClamAV test.

## Next work, in order

1. Reproduce the gate below and rerun Chromium after the proxy change. In an isolated lab with trusted pinned images, verify login, rejection of missing or wrong proxy proof, role isolation, and a guarded save on disposable files. Test clean, flagged and scanner-offline uploads; only clean bytes may reach the destination. Check backup recovery and concurrent edits before enabling real writes.
2. Finish phase 2. Add fresh, user-bound confirmation before destructive actions; leave forced overwrite, delete and quarantine release blocked until supported. Add folder creation, rename and trash with path checks and audit. Add browser upload and quarantine controls. Finish quick open, command palette, folding, minimap, configurable shortcuts and conflict comparison without losing unsaved edits.
3. Build Markdown preview, structured config validation, CSV/TSV grid and binary editing, then a layered image editor. Reuse guarded saves. No terminal or Office suite.
4. Add FTP/FTPS/SFTP locations, then a persistent transfer/download queue with progress, cancellation, pause/resume, retry and checksums. External downloads run through SF Files staging and scanning, not directly on the destination. Apply destination permissions and outbound address restrictions. Follow with saved views, tags, duplicates, thumbnails and host onboarding.

## Resume and verify

Check `git status -sb`, `git log -3 --oneline` and the `sf-files` tip on both [GitHub](https://github.com/Cy3brnetics/StorageForge/tree/sf-files) and [Forgejo](https://git.oddlyfuntional.us/Gabe/StorageForge/src/branch/sf-files). Check for an existing merge or builder before editing. Start with the repository's development environment, not a copied virtualenv. From the repo root, with the indexer virtualenv installed, run this clean snapshot gate in Bash:

```bash
(
  set -eo pipefail
  sha=$(git rev-parse --verify 'HEAD^{commit}')
  py="$PWD/storageforge-indexer/.venv/bin/python"
  tmp=$(mktemp -d)
  trap 'rm -rf -- "$tmp"' EXIT
  git archive "$sha" | tar -x -C "$tmp"
  cd "$tmp/storageforge-indexer/tests"
  export PYTHONPATH="$tmp/storageforge-indexer" PATH="${py%/*}:$PATH"
  "$py" -c 'import os, pathlib, storageforge_files.authn as a; pathlib.Path(a.__file__).resolve().relative_to(os.environ["PYTHONPATH"])'
  "$py" -m unittest -v test_files_*.py test_props_files_buffer test_common test_route_rules test_roles test_consistency
)
```

Allow at least 30 minutes for local inventory fixtures. Also run `test_authelia`, `test_release_channels` and `test_browser_files_editor` from the same test directory with matching Playwright and Chromium installed. Inspect skipped tests. Keep secrets, temporary fixtures and logs out of Git.

After moving development machines, verify the repository watcher and test-gated publisher are running on only one instance. Rebind checkout paths, credentials and trusted host keys privately. The watcher checks `main`, `proxy`, `mcp` and `mcp-proxy` every ten minutes. Publish only tested `sf-files` commits, GitHub then Forgejo, fast-forward only. Stop on failure or divergence. Never assume a push reached both mirrors; compare both refs. No scheduled job should deploy or create tags.
