#!/bin/sh
# Single release-signing command for StorageForge (5.1-no-release-sign-tool).
#
# Usage:
#   release/sign.sh KEY [MLDSA_KEY] \
#     [--agent-out DIR] [--enclave-out DIR]... [--enclave-sums] \
#     [--image-digest sha256:...] [--image-sig-out FILE] \
#     [--catalog-serial N] [--catalog-dir DIR] [--catalog-update OUT.json] \
#     [--agent-signers FILE] [--catalog-signers FILE] [--enclave-signers FILE] \
#     [--write-repo] [--print-signers] [--python BIN]
#
# Produces hybrid SFSIG-MLDSA87 v1 signatures (SSHSIG + ML-DSA-87 block via storageforge_index.pqsign)
# for every requested artifact and self-verifies every output with `pqsign verify` in its own namespace.
# Keys are passed only as file paths (never as argv values or inherited secret env vars).
# Refuses Ed25519-only signing whenever any target signers file names an mldsa87 key.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PY=${PYTHON:-python3}
export PYTHONPATH="$ROOT${PYTHONPATH:+:$PYTHONPATH}"

usage() {
  echo "usage: release/sign.sh KEY [MLDSA_KEY] [--agent-out DIR] [--enclave-out DIR]... [--enclave-sums] [--image-digest sha256:...] [--image-sig-out FILE] [--catalog-serial N] [--catalog-dir DIR] [--catalog-update OUT.json] [--write-repo] [--print-signers] [--python BIN]" >&2
  exit 2
}

[ $# -ge 1 ] || usage
KEY=$1
shift

MLDSA_KEY=""
if [ $# -ge 1 ]; then
  case $1 in
    --*) ;;
    *) MLDSA_KEY=$1; shift ;;
  esac
fi

AGENT_OUT=""
ENCLAVE_OUTS=""
ENCLAVE_SUMS=0
IMAGE_DIGEST=""
IMAGE_SIG_OUT=""
CATALOG_SERIAL=""
CATALOG_DIR="$ROOT/storageforge_index/catalog"
CATALOG_UPDATE=""
AGENT_SIGNERS="$ROOT/agent/release_signers"
CATALOG_SIGNERS="$ROOT/storageforge_index/catalog/release_signers"
ENCLAVE_SIGNERS="$ROOT/enclave/image/allowed_signers"
WRITE_REPO=0
PRINT_SIGNERS=0

while [ $# -gt 0 ]; do
  case $1 in
    --mldsa-key) MLDSA_KEY=${2:?}; shift 2 ;;
    --agent-out) AGENT_OUT=${2:?}; shift 2 ;;
    --enclave-out) ENCLAVE_OUTS="${ENCLAVE_OUTS}${ENCLAVE_OUTS:+
}${2:?}"; shift 2 ;;
    --enclave-sums) ENCLAVE_SUMS=1; shift ;;
    --image-digest) IMAGE_DIGEST=${2:?}; shift 2 ;;
    --image-sig-out) IMAGE_SIG_OUT=${2:?}; shift 2 ;;
    --catalog-serial) CATALOG_SERIAL=${2:?}; shift 2 ;;
    --catalog-dir) CATALOG_DIR=${2:?}; shift 2 ;;
    --catalog-update) CATALOG_UPDATE=${2:?}; shift 2 ;;
    --agent-signers) AGENT_SIGNERS=${2:?}; shift 2 ;;
    --catalog-signers) CATALOG_SIGNERS=${2:?}; shift 2 ;;
    --enclave-signers) ENCLAVE_SIGNERS=${2:?}; shift 2 ;;
    --write-repo) WRITE_REPO=1; shift ;;
    --print-signers) PRINT_SIGNERS=1; shift ;;
    --python) PY=${2:?}; shift 2 ;;
    *) echo "unknown option: $1" >&2; usage ;;
  esac
done

[ -r "$KEY" ] && [ -f "$KEY" ] || { echo "release/sign.sh: unreadable private key: $KEY" >&2; exit 2; }
if [ -n "$MLDSA_KEY" ]; then
  [ -r "$MLDSA_KEY" ] && [ -f "$MLDSA_KEY" ] || { echo "release/sign.sh: unreadable ML-DSA key: $MLDSA_KEY" >&2; exit 2; }
fi

# Refuse Ed25519-only whenever any target signers file names an mldsa87 key.
if [ -z "$MLDSA_KEY" ]; then
  "$PY" - "$AGENT_SIGNERS" "$CATALOG_SIGNERS" "$ENCLAVE_SIGNERS" <<'PYEOF'
import pathlib, sys
from storageforge_index import pqsign

for path_str in sys.argv[1:]:
    p = pathlib.Path(path_str)
    if not p.is_file():
        continue
    parsed = pqsign.parse_signers(p.read_text(encoding='ascii'))
    if parsed.mldsa:
        print(f'release/sign.sh: refused to sign with Ed25519 alone because {path_str} names an mldsa87 key; pass MLDSA_KEY', file=sys.stderr)
        sys.exit(1)
PYEOF
  echo "release/sign.sh: warning: signing with Ed25519 alone (no signers file names an mldsa87 key yet)" >&2
fi

TMPDIR_WORK=$(mktemp -d "${TMPDIR:-/tmp}/sf-release-sign.XXXXXX")
trap 'rm -rf "$TMPDIR_WORK"' EXIT

# Derive public halves and build self-verification signers files per namespace.
SSH_PUB=$(ssh-keygen -y -f "$KEY")
MLDSA_PUB_KEY=""
if [ -n "$MLDSA_KEY" ]; then
  MLDSA_PUB_KEY=$("$PY" - "$MLDSA_KEY" <<'PYEOF'
import base64, pathlib, sys
from storageforge_index import pqsign
seed_path = pathlib.Path(sys.argv[1])
pub_path = pathlib.Path(str(seed_path) + '.pub')
if pub_path.is_file():
    for line in pub_path.read_text(encoding='ascii').splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        parsed = pqsign.parse_signers(s + '\n')
        if parsed.mldsa:
            print(base64.b64encode(parsed.mldsa[0].public).decode('ascii'))
            sys.exit(0)
# Fall back to deriving public key from seed
seed = pqsign.load_seed(seed_path)
print(base64.b64encode(pqsign.public_from_seed(seed)).decode('ascii'))
PYEOF
)
fi

write_signers_file() {
  out_file=$1
  namespaces=$2
  printf 'storageforge namespaces="%s" %s\n' "$namespaces" "$SSH_PUB" >"$out_file"
  if [ -n "$MLDSA_PUB_KEY" ]; then
    printf 'storageforge namespaces="%s" mldsa87 %s\n' "$namespaces" "$MLDSA_PUB_KEY" >>"$out_file"
  fi
}

SELF_AGENT_SIGNERS="$TMPDIR_WORK/agent_signers"
SELF_CATALOG_SIGNERS="$TMPDIR_WORK/catalog_signers"
SELF_ENCLAVE_SIGNERS="$TMPDIR_WORK/enclave_signers"
write_signers_file "$SELF_AGENT_SIGNERS" "storageforge-plugin,storageforge-agent-image"
write_signers_file "$SELF_CATALOG_SIGNERS" "storageforge-catalog"
write_signers_file "$SELF_ENCLAVE_SIGNERS" "storageforge-enclave"

if [ "$PRINT_SIGNERS" -eq 1 ]; then
  echo "# agent/release_signers"
  cat "$SELF_AGENT_SIGNERS"
  echo "# storageforge_index/catalog/release_signers"
  cat "$SELF_CATALOG_SIGNERS"
  echo "# enclave/image/allowed_signers"
  cat "$SELF_ENCLAVE_SIGNERS"
fi

verify_sig() {
  signers_file=$1
  namespace=$2
  sig_file=$3
  data_file=$4
  "$PY" -m storageforge_index.pqsign verify \
    --signers "$signers_file" \
    --namespace "$namespace" \
    --principal storageforge \
    --signature "$sig_file" \
    "$data_file" >/dev/null
}

# 1. Agent plugins
if [ -n "$AGENT_OUT" ]; then
  PYTHON="$PY" sh "$ROOT/agent/plugins.sh" sign "$AGENT_OUT" "$KEY" ${MLDSA_KEY:+"$MLDSA_KEY"}
  found_plugin=0
  for desc in "$AGENT_OUT"/*/*.plugin.json; do
    [ -f "$desc" ] || continue
    found_plugin=1
    sig="${desc%.json}.sig"
    verify_sig "$SELF_AGENT_SIGNERS" "storageforge-plugin" "$sig" "$desc"
    if [ "$WRITE_REPO" -eq 1 ]; then
      arch=$(basename "$(dirname "$desc")")
      mkdir -p "$ROOT/agent/signatures/$arch"
      cp "$sig" "$ROOT/agent/signatures/$arch/$(basename "$sig")"
    fi
  done
  [ "$found_plugin" -eq 1 ] || { echo "release/sign.sh: no *.plugin.json found under $AGENT_OUT" >&2; exit 1; }
fi

# 2. Enclave build outputs
if [ -n "$ENCLAVE_OUTS" ]; then
  printf '%s\n' "$ENCLAVE_OUTS" | while IFS= read -r edir; do
    [ -n "$edir" ] || continue
    PYTHON="$PY" sh "$ROOT/enclave/image/sign.sh" "$edir" "$KEY" ${MLDSA_KEY:+"$MLDSA_KEY"}
    verify_sig "$SELF_ENCLAVE_SIGNERS" "storageforge-enclave" "$edir/SHA256SUMS.sig" "$edir/SHA256SUMS"
  done
fi

# 3. Committed enclave SHA256SUMS and SHA256SUMS.arm64
if [ "$ENCLAVE_SUMS" -eq 1 ]; then
  for sums in "$ROOT/enclave/image/SHA256SUMS" "$ROOT/enclave/image/SHA256SUMS.arm64"; do
    [ -f "$sums" ] || continue
    rm -f "$sums.sig"
    ssh-keygen -Y sign -q -f "$KEY" -n storageforge-enclave "$sums"
    if [ -n "$MLDSA_KEY" ]; then
      "$PY" -m storageforge_index.pqsign sign --key "$MLDSA_KEY" --namespace storageforge-enclave "$sums" >>"$sums.sig"
    fi
    verify_sig "$SELF_ENCLAVE_SIGNERS" "storageforge-enclave" "$sums.sig" "$sums"
  done
fi

# 4. Agent image digest
if [ -n "$IMAGE_DIGEST" ]; then
  digest_file="$TMPDIR_WORK/digest"
  printf '%s\n' "$IMAGE_DIGEST" >"$digest_file"
  ssh-keygen -Y sign -q -f "$KEY" -n storageforge-agent-image "$digest_file"
  if [ -n "$MLDSA_KEY" ]; then
    "$PY" -m storageforge_index.pqsign sign --key "$MLDSA_KEY" --namespace storageforge-agent-image "$digest_file" >>"$digest_file.sig"
  fi
  verify_sig "$SELF_AGENT_SIGNERS" "storageforge-agent-image" "$digest_file.sig" "$digest_file"
  dest=${IMAGE_SIG_OUT:-"$ROOT/agent/signatures/image.sig"}
  mkdir -p "$(dirname "$dest")"
  cp "$digest_file.sig" "$dest"
fi

# 5. Toolbox catalog manifest and optional update payload
if [ -n "$CATALOG_SERIAL" ]; then
  "$PY" - "$CATALOG_DIR" "$CATALOG_SERIAL" <<'PYEOF'
import pathlib, sys
from storageforge_index import toolbox
toolbox.write_manifest(int(sys.argv[2]), pathlib.Path(sys.argv[1]))
PYEOF
  manifest="$CATALOG_DIR/catalog.json"
  rm -f "$manifest.sig"
  ssh-keygen -Y sign -q -f "$KEY" -n storageforge-catalog "$manifest"
  if [ -n "$MLDSA_KEY" ]; then
    "$PY" -m storageforge_index.pqsign sign --key "$MLDSA_KEY" --namespace storageforge-catalog "$manifest" >>"$manifest.sig"
  fi
  verify_sig "$SELF_CATALOG_SIGNERS" "storageforge-catalog" "$manifest.sig" "$manifest"
  if [ -n "$CATALOG_UPDATE" ]; then
    "$PY" - "$CATALOG_DIR" "$CATALOG_UPDATE" <<'PYEOF'
import json, pathlib, sys
cat_dir = pathlib.Path(sys.argv[1])
out_path = pathlib.Path(sys.argv[2])
entries = {p.stem: p.read_text(encoding='utf-8') for p in sorted(cat_dir.glob('*.yaml'))}
payload = {
    'manifest': (cat_dir / 'catalog.json').read_text(encoding='utf-8'),
    'signature': (cat_dir / 'catalog.json.sig').read_text(encoding='ascii'),
    'entries': entries,
}
out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
PYEOF
  fi
fi
