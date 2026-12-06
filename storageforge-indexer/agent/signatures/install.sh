#!/bin/sh
# Verifies and installs committed release signatures during the Docker build (5.1-no-signature-shipping-path).
#
#   install.sh plugins SIG_DIR PLUGINS_DIR SIGNERS
#   install.sh enclave SRC_DIR DST_DIR SIGNERS TARGETARCH
#
# Uses storageforge_index.pqsign verify so both SSHSIG and (where signers name mldsa87) the ML-DSA-87 block
# are checked identically to runtime verification. When SIGNERS is absent or holds no active key lines, skips
# cleanly so unsigned builds without a release key still succeed.
set -eu

PY=${PYTHON:-python3}

has_keys() {
  [ -f "$1" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$1"
}

case ${1:-} in
plugins)
  sig_dir=${2:?} plugins_dir=${3:?} signers=${4:?}
  if ! has_keys "$signers"; then
    echo "install.sh: no release keys in $signers; skipping plugin signatures"
    exit 0
  fi
  for arch in x86_64 aarch64; do
    [ -d "$sig_dir/$arch" ] || continue
    for sig in "$sig_dir/$arch"/*.plugin.sig; do
      [ -f "$sig" ] || continue
      base=$(basename "$sig" .sig)
      desc="$plugins_dir/$arch/$base.json"
      if [ ! -f "$desc" ]; then
        echo "install.sh: signature $sig has no matching descriptor $desc" >&2
        exit 1
      fi
      "$PY" -m storageforge_index.pqsign verify \
        --signers "$signers" \
        --principal storageforge \
        --namespace storageforge-plugin \
        --signature "$sig" \
        "$desc" >/dev/null
      cp "$sig" "$plugins_dir/$arch/$base.sig"
    done
  done
  if [ -f "$sig_dir/image.sig" ]; then
    cp "$sig_dir/image.sig" "$(dirname "$plugins_dir")/image.sig"
  fi
  ;;
enclave)
  src_dir=${2:?} dst_dir=${3:?} signers=${4:?} arch=${5:-amd64}
  if [ "$arch" = "arm64" ] || [ "$arch" = "aarch64" ]; then
    sig="$src_dir/SHA256SUMS.arm64.sig"
  else
    sig="$src_dir/SHA256SUMS.sig"
  fi
  if [ ! -f "$sig" ]; then
    echo "install.sh: no enclave signature at $sig; skipping"
    exit 0
  fi
  if ! has_keys "$signers"; then
    echo "install.sh: no release keys in $signers; skipping enclave signature"
    exit 0
  fi
  "$PY" -m storageforge_index.pqsign verify \
    --signers "$signers" \
    --principal storageforge \
    --namespace storageforge-enclave \
    --signature "$sig" \
    "$dst_dir/SHA256SUMS" >/dev/null
  cp "$sig" "$dst_dir/SHA256SUMS.sig"
  cp "$signers" "$dst_dir/allowed_signers"
  ;;
*)
  echo "usage: install.sh plugins SIG_DIR PLUGINS_DIR SIGNERS | enclave SRC_DIR DST_DIR SIGNERS TARGETARCH" >&2
  exit 2
  ;;
esac
