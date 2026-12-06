#!/bin/sh
# Signs the key enclave's image, and checks a signature (roadmap section 14, "The image").
#
#   image/sign.sh OUT KEY [MLDSA_KEY]           writes OUT/SHA256SUMS.sig, made with the SSH private key KEY (the release key), and
#                                               with the ML-DSA-87 release key (pqsign.py keygen) after it when one is given
#   image/sign.sh --verify OUT SIGNERS [NAME]   checks OUT/SHA256SUMS.sig against an allowed-signers file, and every file against SHA256SUMS
#
# What is signed is SHA256SUMS, which names the kernel, the initramfs and the program by their hashes: one signature for the image.
# The signature is ssh-keygen's, as release tags have (docs/operations.md, "Updates"), in a namespace of its own, so it counts for
# nothing else and nothing else counts for it. An allowed-signers line for it:  storageforge namespaces="storageforge-enclave" ssh-ed25519 AAAA...
# The server checks the same signature before it starts the image when STORAGEFORGE_ENCLAVE_SIGNERS names that file. Where that file
# also has an mldsa87 line for the namespace, the ML-DSA-87 block is required too, by the server and by --verify here. --verify runs
# python3 -m storageforge_index.pqsign from this tree (it needs python3 with cryptography), which checks exactly what the server does.
set -eu
NAMESPACE=storageforge-enclave
PY=${PYTHON:-python3}
if [ "${1:-}" = --verify ]; then
  out=${2:?the image folder} signers=${3:?an allowed-signers file} name=${4:-storageforge}
  ( cd "$out" && sha256sum -c SHA256SUMS >/dev/null ) || { echo "a file in $out is not the one SHA256SUMS lists" >&2; exit 1; }
  # pqsign checks what the server checks, the same way (enclave_vm.image_signed): the shape of the text first, whatever the signers
  # name, then the SSH signature with ssh-keygen, then the ML-DSA-87 block where the signers name an mldsa87 key; a signers line
  # written wrong refuses the file. So an image this passes is one the server starts.
  PYTHONPATH="$(cd "$(dirname "$0")/../.." && pwd)${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m storageforge_index.pqsign verify --signers "$signers" \
    --namespace "$NAMESPACE" --principal "$name" --signature "$out/SHA256SUMS.sig" "$out/SHA256SUMS" >/dev/null \
    || { echo "$out/SHA256SUMS is not signed by $name of $signers as the server checks it (the reason is above)" >&2; exit 1; }
  echo "$out: signed by $name, and every file is the one that was signed"
  exit 0
fi
out=${1:?the image folder} key=${2:?the SSH private key to sign with}
rm -f "$out/SHA256SUMS.sig"
ssh-keygen -Y sign -q -f "$key" -n "$NAMESPACE" "$out/SHA256SUMS"
if [ -n "${3:-}" ]; then
  PYTHONPATH="$(cd "$(dirname "$0")/../.." && pwd)${PYTHONPATH:+:$PYTHONPATH}" "$PY" -m storageforge_index.pqsign sign --key "$3" \
    --namespace "$NAMESPACE" "$out/SHA256SUMS" >>"$out/SHA256SUMS.sig"
fi
echo "$out/SHA256SUMS.sig written"
