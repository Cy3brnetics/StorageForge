"""The name rules that several modules check input against, defined once. Each caller keeps its own error sentence.

It imports nothing of StorageForge's, so the vault, the steps and the routes can all use it without an import cycle. A rule that
looks like one of these by coincidence (a web user's name, an API token's name, a Proxmox realm) keeps its own pattern, and the
generated scripts keep their own Bash copies: what lands on a host carries its checks with it.
"""
from __future__ import annotations

import re

SECRET = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')    # a secret's or a device credential's name in the vault: plan steps, shares, send-secret
LOGIN = re.compile(r'[a-z_][a-z0-9_.-]{0,31}')              # a Unix login the steps, shares and overlay keys create or act as
HEX32 = re.compile(r'[0-9a-f]{32}')                         # a machine id (/etc/machine-id), a nonce, a journal or report id
SHA256_HEX = re.compile(r'[0-9a-f]{64}')                    # a SHA-256 digest in lower-case hex
