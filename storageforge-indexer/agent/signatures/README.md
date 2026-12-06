# Release signatures for the StorageForge agent

Place hybrid release signatures (`SFSIG-MLDSA87 v1`, produced by `sh release/sign.sh`) here:

- `x86_64/<plugin>.plugin.sig` — signatures for `x86_64` plugin descriptors (`storageforge-plugin` namespace)
- `aarch64/<plugin>.plugin.sig` — signatures for `aarch64` plugin descriptors (`storageforge-plugin` namespace)
- `image.sig` — signature for the agent container image digest (`storageforge-agent-image` namespace)

During the Docker build, `install.sh` checks every signature here with `python -m storageforge_index.pqsign verify`
against `agent/release_signers` (both Ed25519 and, once named in `release_signers`, ML-DSA-87) and copies verified
signatures into `/usr/share/storageforge/agent/`. A stale or invalid signature fails the build. When
`agent/release_signers` has no keys yet, the step skips cleanly and produces an unsigned image.
