//! SSH signatures (OpenSSH's PROTOCOL.sshsig), made and checked here without `ssh-keygen` or OpenSSL.
//!
//! Everything StorageForge signs is signed this way, with an SSH key and a namespace that says what the signature is for:
//! release tags, the enclave image, signed deploys. So what the agent checks can be made with `ssh-keygen -Y sign` by whoever
//! holds the release key, and what the agent signs can be checked with `ssh-keygen -Y verify`.
//!
//! Only ed25519, only the hashes OpenSSH itself uses (sha512, sha256), and a namespace always: a signature made for one use is
//! worth nothing for another. A signers file is OpenSSH's allowed-signers format, and a line that does not name its namespaces is
//! refused, since "any namespace" is never what is meant here.
//!
//! Post-quantum: a signers file may also hold `mldsa87` lines, the ML-DSA-87 (FIPS 204) keys of the SFSIG-MLDSA87 v1 format. Where
//! one is listed for a namespace, a signature for it is the SSH signature and, after it, exactly one ML-DSA-87 block by one of those
//! keys, and both have to verify: a flaw in the young lattice maths or in ed25519 alone then lets nobody sign. Where none is listed,
//! an ML-DSA-87 block is not read, so a host set up before them goes on working as it did.
//!
//! The shape of a signature text is one grammar, kept the same by every verifier (here, storageforge_index/pqsign.py, the bash of
//! storageforge-run and the sfnet-directory step, the roaming peer's pull script; docs/security.md, "Post-quantum signatures"):
//! - at most MAX_SIGNATURE bytes, and only printable ASCII, space, tab, CR and LF;
//! - lines end in LF, and space, tab and CR at either end of a line are not read (so CRLF and indented lines are taken);
//! - blank lines, the SSH armor, blank lines, at most one ML-DSA-87 armor, blank lines, and nothing else: each marker alone on its
//!   line, no block before the SSH one, no second block of either kind, no other line before, between or after;
//! - each body is base64 once its spaces, tabs and CRs are taken out: the standard alphabet, padded once at its end, nothing after
//!   the last whole byte (it encodes back to the same text), not empty.
//!
//! The shape is checked first, whatever the signers name; what is inside the ML-DSA-87 block is read only where a key is pinned.

use base64::engine::general_purpose::{STANDARD as B64, STANDARD_NO_PAD as B64_NOPAD};
use base64::Engine;
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa87};
use sha2::{Digest, Sha256, Sha512};

/// A plugin's descriptor, signed by the release key or by an operator's own.
pub const NS_PLUGIN: &str = "storageforge-plugin";
/// The agent image's digest, signed by the release key or by an operator's own: which image may be run at all.
pub const NS_IMAGE: &str = "storageforge-agent-image";
/// A host's manifest, signed by the controller.
pub const NS_MANIFEST: &str = "storageforge-agent-manifest";
/// A request to storageforge-agentctl, signed by the controller.
pub const NS_AGENTCTL: &str = "storageforge-agentctl";
/// What the agent sends, signed with its own key. The receiver of roadmap section 11.2 checks it.
pub const NS_BATCH: &str = "storageforge-agent-batch";

/// The most an armored signature may be. One of ed25519 is about 300 bytes, and the ML-DSA-87 block after it about 10 KiB.
pub const MAX_SIGNATURE: usize = 16 << 10;
/// The most a signers file may be.
pub const MAX_SIGNERS: usize = 64 << 10;
const KEY_TYPE: &[u8] = b"ssh-ed25519";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
/// The key type of an ML-DSA-87 line in a signers file.
pub const MLDSA87: &str = "mldsa87";
/// The sizes of an ML-DSA-87 public key and signature, raw (FIPS 204).
pub const MLDSA87_PUBLIC: usize = 2592;
pub const MLDSA87_SIGNATURE: usize = 4627;
const PQ_BEGIN: &str = "-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----";
const PQ_END: &str = "-----END STORAGEFORGE MLDSA87 SIGNATURE-----";
const PQ_MAGIC: &[u8] = b"SFSIG1";
/// What the ML-DSA-87 signature is made over begins with this, then the namespace, a zero byte and the message's sha512.
const PQ_DOMAIN: &[u8] = b"STORAGEFORGE-MLDSA87-V1\x00";

/// One line of a signers file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    pub name: String,
    pub namespaces: Vec<String>,
    pub key: [u8; 32],
}

/// An `mldsa87` line of a signers file: an ML-DSA-87 public key, raw (MLDSA87_PUBLIC bytes), and what it may sign for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqSigner {
    pub name: String,
    pub namespaces: Vec<String>,
    pub key: Vec<u8>,
}

/// A signers file: who may sign, and for what. The ed25519 keys, then the ML-DSA-87 keys; a signature is checked against the
/// first always, and against the second for a namespace that has one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Signers(pub Vec<Signer>, pub Vec<PqSigner>);

impl Signers {
    /// Reads an allowed-signers file. Empty lines and `#` comments are skipped; any other line that is not
    /// `name namespaces="a,b" ssh-ed25519 KEY [comment]` or `name namespaces="a,b" mldsa87 KEY [comment]` is an error, so a file
    /// with a line this program does not understand trusts nobody rather than somebody else than was meant.
    pub fn parse(text: &str) -> Result<Signers, String> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Reads an allowed-signers file from its bytes, as `parse` does. Its lines are one grammar, kept the same here and in
    /// storageforge_index/pqsign.py's parse_signers: lines are separated by LF alone, and one CR right before an LF is dropped; any
    /// other control character (a CR anywhere else, VT, FF, 0x1c to 0x1f, NUL, DEL) or any byte that is not ASCII (so NEL, U+2028
    /// and U+2029 too), anywhere, comments included, refuses the whole file. That is checked before a line is trimmed or split at
    /// whitespace, so nothing but LF ends a line: a file Python would read as one mldsa87 line more than this does is refused by
    /// both, never taken here with the ML-DSA-87 half left out.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Signers, String> {
        if bytes.len() > MAX_SIGNERS {
            return Err("the signers file is too large".into());
        }
        let mut out = Vec::new();
        let mut pq = Vec::new();
        for (n, raw) in bytes.split(|&b| b == b'\n').enumerate() {
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let text = match std::str::from_utf8(raw) {
                Ok(text) if raw.iter().all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b)) => text,
                _ => {
                    return Err(format!(
                        "signers line {}: it holds a control character or a byte that is not ASCII (a signers file is printable ASCII, \
                         space and tab, with LF or CRLF line ends): write it again as plain ASCII text",
                        n + 1
                    ))
                }
            };
            let line = text.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = |why: &str| format!("signers line {}: {why}", n + 1);
            let words: Vec<&str> = line.split_whitespace().collect();
            if words.len() < 4 {
                return Err(bad("it is not: name namespaces=\"...\" ssh-ed25519 KEY, or mldsa87 KEY"));
            }
            let name = words[0];
            if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._@-".contains(&b)) {
                return Err(bad("the name is not letters, digits, . _ @ and -"));
            }
            let Some(list) = words[1].strip_prefix("namespaces=\"").and_then(|s| s.strip_suffix('"')) else {
                return Err(bad("it has to name its namespaces, and no other option is read"));
            };
            let namespaces: Vec<String> = list.split(',').map(str::to_string).collect();
            if namespaces.iter().any(|s| s.is_empty() || !s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')) {
                return Err(bad("a namespace is lower-case letters, digits and -"));
            }
            if words[2] == MLDSA87 {
                let key = B64.decode(words[3]).map_err(|_| bad("the key is not base64"))?;
                pq_key(&key).ok_or_else(|| bad("the key is not an ML-DSA-87 public key"))?;
                pq.push(PqSigner { name: name.to_string(), namespaces, key });
                continue;
            }
            if words[2].as_bytes() != KEY_TYPE {
                return Err(bad("only ssh-ed25519 and mldsa87 keys are read"));
            }
            let key = key_from_blob(&B64.decode(words[3]).map_err(|_| bad("the key is not base64"))?).ok_or_else(|| bad("the key is not an ed25519 public key"))?;
            out.push(Signer { name: name.to_string(), namespaces, key });
        }
        Ok(Signers(out, pq))
    }

    /// The signer that holds `key` and may sign for `namespace`.
    pub fn allows(&self, key: &[u8; 32], namespace: &str) -> Option<&Signer> {
        self.0.iter().find(|s| &s.key == key && s.namespaces.iter().any(|n| n == namespace))
    }

    /// The ML-DSA-87 keys that may sign for `namespace`. When there is one, a signature for it needs an ML-DSA-87 block too.
    pub fn pq_for<'a>(&'a self, namespace: &'a str) -> impl Iterator<Item = &'a PqSigner> + 'a {
        self.1.iter().filter(move |s| s.namespaces.iter().any(|n| n == namespace))
    }

    /// Whether nobody is trusted: no ed25519 key, without which no signature verifies, whatever ML-DSA-87 keys are listed.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Why a signature was refused. The text is for a log; nothing in it comes from the signature itself.
#[derive(Debug, PartialEq, Eq)]
pub struct Refused(pub &'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A reader of SSH's length-prefixed strings that never reads past the end.
struct Blob<'a>(&'a [u8]);

impl<'a> Blob<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize;
        self.take(n)
    }
}

fn key_blob(key: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(51);
    put(&mut out, KEY_TYPE);
    put(&mut out, key);
    out
}

fn key_from_blob(blob: &[u8]) -> Option<[u8; 32]> {
    let mut b = Blob(blob);
    if b.string()? != KEY_TYPE {
        return None;
    }
    let key: [u8; 32] = b.string()?.try_into().ok()?;
    b.0.is_empty().then_some(key)
}

/// `ssh-ed25519 AAAA...`, the public key as OpenSSH writes it.
pub fn public_line(key: &[u8; 32]) -> String {
    format!("ssh-ed25519 {}", B64.encode(key_blob(key)))
}

/// The key of a public key line. A comment after the key is allowed and ignored.
pub fn parse_public_line(line: &str) -> Option<[u8; 32]> {
    if line.len() > 512 {
        return None;
    }
    let mut words = line.split_whitespace();
    if words.next()?.as_bytes() != KEY_TYPE {
        return None;
    }
    key_from_blob(&B64.decode(words.next()?).ok()?)
}

/// `SHA256:...`, the fingerprint `ssh-keygen -l` shows.
pub fn fingerprint(key: &[u8; 32]) -> String {
    format!("SHA256:{}", B64_NOPAD.encode(Sha256::digest(key_blob(key))))
}

/// `SHA256:...` of an ML-DSA-87 public key: the sha256 of its raw bytes, as the controller's key list shows it.
pub fn pq_fingerprint(key: &[u8]) -> String {
    format!("SHA256:{}", B64_NOPAD.encode(Sha256::digest(key)))
}

/// An ML-DSA-87 public key from its raw bytes, or None when it is not MLDSA87_PUBLIC of them.
fn pq_key(raw: &[u8]) -> Option<ml_dsa::VerifyingKey<MlDsa87>> {
    if raw.len() != MLDSA87_PUBLIC {
        return None;
    }
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(raw).ok()?;
    Some(ml_dsa::VerifyingKey::<MlDsa87>::decode(&encoded))
}

/// What an ML-DSA-87 signature of `message` for `namespace` is made over (SFSIG-MLDSA87 v1): the domain, the namespace, a zero
/// byte and the message's sha512. Signed in pure mode with an empty context.
pub fn pq_message(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PQ_DOMAIN.len() + namespace.len() + 1 + 64);
    out.extend_from_slice(PQ_DOMAIN);
    out.extend_from_slice(namespace.as_bytes());
    out.push(0);
    out.extend_from_slice(&Sha512::digest(message));
    out
}

fn signed_data(namespace: &str, hash_name: &[u8], digest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    out.extend_from_slice(b"SSHSIG");
    put(&mut out, namespace.as_bytes());
    put(&mut out, b"");
    put(&mut out, hash_name);
    put(&mut out, digest);
    out
}

/// The base64 of a block's body, its spaces, tabs and CRs taken out, when it is canonical: what it decodes to encodes back to it.
fn canonical(lines: &[&str], what: &'static str) -> Result<String, Refused> {
    let body: String = lines.concat().chars().filter(|c| !matches!(c, ' ' | '\t' | '\r')).collect();
    match B64.decode(&body) {
        Ok(raw) if !raw.is_empty() && B64.encode(&raw) == body => Ok(body),
        _ => Err(Refused(what)),
    }
}

/// The SSH signature's base64 and the ML-DSA-87 block's after it, if there is one, by the grammar in the module docs. Nothing else
/// may be in the text: no block before the SSH signature, no second block of either kind (no honest signer makes one), and nothing
/// between or after them.
fn split(armored: &str) -> Result<(String, Option<String>), Refused> {
    if armored.bytes().any(|b| !(b == b'\t' || b == b'\r' || b == b'\n' || (b' '..=b'~').contains(&b))) {
        return Err(Refused("the signature holds a character that is not printable ASCII"));
    }
    #[derive(Clone, Copy, PartialEq)]
    enum At {
        Before,
        Ssh,
        Between,
        Pq,
        After,
    }
    let (mut at, mut ssh, mut pq) = (At::Before, Vec::new(), Vec::new());
    for line in armored.split('\n') {
        let s = line.trim_matches(|c| matches!(c, ' ' | '\t' | '\r'));
        match at {
            At::Ssh | At::Pq => {
                let end = if at == At::Ssh { END } else { PQ_END };
                if s == end {
                    at = if at == At::Ssh { At::Between } else { At::After };
                } else if !s.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/= \t\r".contains(&b)) {
                    return Err(Refused(if at == At::Ssh { "a line inside the SSH signature is not base64" } else { "a line inside the ML-DSA-87 signature is not base64" }));
                } else if at == At::Ssh {
                    ssh.push(s);
                } else {
                    pq.push(s);
                }
            }
            _ if s.is_empty() => {}
            At::Before if s == BEGIN => at = At::Ssh,
            At::Between if s == PQ_BEGIN => at = At::Pq,
            At::Before if s == PQ_BEGIN => return Err(Refused("the ML-DSA-87 signature comes before the SSH signature")),
            At::Before => return Err(Refused("there is something before the SSH signature")),
            At::Between if s == BEGIN => return Err(Refused("there is more than one SSH signature")),
            At::Between => return Err(Refused("there is something after the SSH signature that is not an ML-DSA-87 signature")),
            At::After if s == PQ_BEGIN => return Err(Refused("there is more than one ML-DSA-87 signature")),
            At::After => return Err(Refused("there is something after the ML-DSA-87 signature")),
        }
    }
    match at {
        At::Before => Err(Refused("it is not an SSH signature")),
        At::Ssh => Err(Refused("the SSH signature has no END line")),
        At::Pq => Err(Refused("the ML-DSA-87 signature is malformed")),
        At::Between => Ok((canonical(&ssh, "the signature is not base64")?, None)),
        At::After => Ok((canonical(&ssh, "the signature is not base64")?, Some(canonical(&pq, "the ML-DSA-87 signature is not base64")?))),
    }
}

/// The ML-DSA-87 half: when `signers` hold an ML-DSA-87 key for `namespace`, the block must be there, be for this namespace, carry
/// one of those keys byte for byte, and verify. When they hold none, the block is not read.
fn verify_pq(signers: &Signers, namespace: &str, message: &[u8], block: Option<&str>) -> Result<(), Refused> {
    let pinned: Vec<&PqSigner> = signers.pq_for(namespace).collect();
    if pinned.is_empty() {
        return Ok(());
    }
    let block = block.ok_or(Refused("the ML-DSA-87 signature this needs is missing"))?;
    let raw = B64.decode(block).map_err(|_| Refused("the ML-DSA-87 signature is not base64"))?;
    let bad = Refused("the ML-DSA-87 signature is malformed");
    let mut b = Blob(&raw);
    if b.take(PQ_MAGIC.len()) != Some(PQ_MAGIC) {
        return Err(bad);
    }
    let (Some(their_namespace), Some(key), Some(sig)) = (b.string(), b.string(), b.string()) else {
        return Err(bad);
    };
    if !b.0.is_empty() || key.len() != MLDSA87_PUBLIC || sig.len() != MLDSA87_SIGNATURE {
        return Err(bad);
    }
    if their_namespace != namespace.as_bytes() {
        return Err(Refused("the ML-DSA-87 signature was made for another use"));
    }
    let signer = pinned.into_iter().find(|s| s.key == key).ok_or(Refused("the ML-DSA-87 key is not one that is trusted for this"))?;
    let verifying = pq_key(&signer.key).ok_or(Refused("the ML-DSA-87 key is not an ML-DSA-87 public key"))?;
    let sig = EncodedSignature::<MlDsa87>::try_from(sig).ok().and_then(|e| ml_dsa::Signature::<MlDsa87>::decode(&e)).ok_or(bad)?;
    if !verifying.verify_with_context(&pq_message(namespace, message), b"", &sig) {
        return Err(Refused("the ML-DSA-87 signature does not verify"));
    }
    Ok(())
}

/// Checks an armored SSH signature of `message`, made for `namespace` by one of `signers`, and the ML-DSA-87 signature after it
/// where `signers` hold an ML-DSA-87 key for `namespace`. Returns who signed with ed25519.
pub fn verify<'a>(signers: &'a Signers, namespace: &str, message: &[u8], armored: &str) -> Result<&'a Signer, Refused> {
    if armored.len() > MAX_SIGNATURE {
        return Err(Refused("the signature is too large"));
    }
    let (body, pq_block) = split(armored)?;
    let raw = B64.decode(body).map_err(|_| Refused("the signature is not base64"))?;
    let mut b = Blob(&raw);
    let bad = Refused("the signature is malformed");
    if b.take(6) != Some(b"SSHSIG") || b.take(4) != Some(&[0, 0, 0, 1]) {
        return Err(bad);
    }
    let (Some(key_part), Some(their_namespace), Some(reserved), Some(hash_name), Some(sig_part)) = (b.string(), b.string(), b.string(), b.string(), b.string()) else {
        return Err(bad);
    };
    if !b.0.is_empty() || !reserved.is_empty() {
        return Err(bad);
    }
    if their_namespace != namespace.as_bytes() {
        return Err(Refused("the signature was made for another use"));
    }
    let key = key_from_blob(key_part).ok_or(Refused("the signing key is not ed25519"))?;
    let signer = signers.allows(&key, namespace).ok_or(Refused("the signing key is not one that is trusted for this"))?;
    let digest: Vec<u8> = match hash_name {
        b"sha512" => Sha512::digest(message).to_vec(),
        b"sha256" => Sha256::digest(message).to_vec(),
        _ => return Err(Refused("the signature names a hash that is not read")),
    };
    let mut s = Blob(sig_part);
    if s.string() != Some(KEY_TYPE) {
        return Err(Refused("the signature is not ed25519"));
    }
    let sig: [u8; 64] = s.string().and_then(|x| x.try_into().ok()).ok_or(Refused("the signature is malformed"))?;
    if !s.0.is_empty() {
        return Err(Refused("the signature is malformed"));
    }
    let verifying = VerifyingKey::from_bytes(&key).map_err(|_| Refused("the signing key is not a point on the curve"))?;
    verifying
        .verify_strict(&signed_data(namespace, hash_name, &digest), &Signature::from_bytes(&sig))
        .map_err(|_| Refused("the signature does not verify"))?;
    verify_pq(signers, namespace, message, pq_block.as_deref())?;
    Ok(signer)
}

/// An armored SSH signature of `message` for `namespace`, as `ssh-keygen -Y sign` writes it (sha512).
pub fn sign(key: &SigningKey, namespace: &str, message: &[u8]) -> String {
    let public = key.verifying_key().to_bytes();
    let signature = key.sign(&signed_data(namespace, b"sha512", &Sha512::digest(message)));
    let mut sig_part = Vec::with_capacity(83);
    put(&mut sig_part, KEY_TYPE);
    put(&mut sig_part, &signature.to_bytes());
    let mut blob = Vec::with_capacity(256);
    blob.extend_from_slice(b"SSHSIG");
    blob.extend_from_slice(&1u32.to_be_bytes());
    put(&mut blob, &key_blob(&public));
    put(&mut blob, namespace.as_bytes());
    put(&mut blob, b"");
    put(&mut blob, b"sha512");
    put(&mut blob, &sig_part);
    armor(BEGIN, &blob, END)
}

/// `bytes` in base64 between two armor lines, wrapped at 70 columns as ssh-keygen wraps it.
fn armor(begin: &str, bytes: &[u8], end: &str) -> String {
    let b64 = B64.encode(bytes);
    let mut out = String::from(begin);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

/// The armored ML-DSA-87 block of a signature `sig` by `public` for `namespace`, as SFSIG-MLDSA87 v1 lays it out. Its signing
/// is not here: the agent never signs with ML-DSA, the controller does (its key in the enclave or the vault).
pub fn pq_block(namespace: &str, public: &[u8], sig: &[u8]) -> String {
    let mut blob = Vec::with_capacity(PQ_MAGIC.len() + 12 + namespace.len() + public.len() + sig.len());
    blob.extend_from_slice(PQ_MAGIC);
    put(&mut blob, namespace.as_bytes());
    put(&mut blob, public);
    put(&mut blob, sig);
    armor(PQ_BEGIN, &blob, PQ_END)
}

/// `bytes` in lower-case hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The lower-case hex sha256 of `bytes`: how a manifest names a descriptor and a descriptor names its program.
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `text` is a lower-case hex sha256.
pub fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// ML-DSA-87 keys from fixed seeds and their signatures, for tests only: the agent itself never signs with ML-DSA.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use ml_dsa::Keypair as _;

    pub(crate) struct PqKey {
        key: ml_dsa::SigningKey<MlDsa87>,
        pub(crate) public: Vec<u8>,
    }

    impl PqKey {
        pub(crate) fn from_seed(seed: u8) -> PqKey {
            let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&ml_dsa::B32::from([seed; 32]));
            let public = key.verifying_key().encode().to_vec();
            PqKey { key, public }
        }

        /// Its line in a signers file.
        pub(crate) fn line(&self, name: &str, namespaces: &str) -> String {
            format!("{name} namespaces=\"{namespaces}\" {MLDSA87} {} a comment\n", B64.encode(&self.public))
        }

        /// Its raw signature of `message` for `namespace`, hedged with `rnd` as FIPS 204's ML-DSA.Sign (empty context) makes one.
        pub(crate) fn raw(&self, namespace: &str, message: &[u8], rnd: [u8; 32]) -> Vec<u8> {
            self.key.expanded_key().sign_internal(&[&[0, 0], &pq_message(namespace, message)], &ml_dsa::B32::from(rnd)).encode().to_vec()
        }

        /// Its armored block for `message` and `namespace`.
        pub(crate) fn block(&self, namespace: &str, message: &[u8]) -> String {
            pq_block(namespace, &self.public, &self.raw(namespace, message, [7; 32]))
        }

        pub(crate) fn key_for_test(&self) -> &ml_dsa::SigningKey<MlDsa87> {
            &self.key
        }
    }

    /// The SSH signature by `ed` and the ML-DSA-87 block by `pq` after it: what a controller that pinned both sends.
    pub(crate) fn hybrid(ed: &SigningKey, pq: &PqKey, namespace: &str, message: &[u8]) -> String {
        sign(ed, namespace, message) + &pq.block(namespace, message)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{hybrid, PqKey};
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn signers(k: &SigningKey, namespaces: &str) -> Signers {
        Signers::parse(&format!("someone namespaces=\"{namespaces}\" {}\n", public_line(&k.verifying_key().to_bytes()))).unwrap()
    }

    #[test]
    fn a_signature_verifies_for_its_namespace_and_key_only() {
        let k = key(1);
        let sig = sign(&k, NS_PLUGIN, b"the message");
        let trusted = signers(&k, NS_PLUGIN);
        assert_eq!(verify(&trusted, NS_PLUGIN, b"the message", &sig).unwrap().name, "someone");
        assert_eq!(verify(&trusted, NS_PLUGIN, b"another message", &sig), Err(Refused("the signature does not verify")));
        assert_eq!(verify(&trusted, NS_MANIFEST, b"the message", &sig), Err(Refused("the signature was made for another use")));
        assert_eq!(verify(&signers(&key(2), NS_PLUGIN), NS_PLUGIN, b"the message", &sig), Err(Refused("the signing key is not one that is trusted for this")));
        // a key trusted for manifests is not trusted for plugins
        let other = sign(&k, NS_MANIFEST, b"the message");
        assert!(verify(&trusted, NS_MANIFEST, b"the message", &other).is_err());
        assert!(verify(&Signers::default(), NS_PLUGIN, b"the message", &sig).is_err());
    }

    #[test]
    fn what_no_honest_signer_sends_is_refused_without_a_panic() {
        let k = key(3);
        let trusted = signers(&k, NS_PLUGIN);
        let good = sign(&k, NS_PLUGIN, b"m");
        for bad in ["", "hello", BEGIN, &format!("{BEGIN}\n!!!\n{END}"), &format!("{BEGIN}\nAAAA\n{END}"), &"A".repeat(MAX_SIGNATURE + 1)] {
            assert!(verify(&trusted, NS_PLUGIN, b"m", bad).is_err(), "{bad:?}");
        }
        // every prefix of a good signature's bytes, armored again: cut anywhere, it is refused and nothing is read past the end
        let b64: String = good.lines().filter(|l| !l.starts_with("-----")).collect();
        let raw = B64.decode(b64).unwrap();
        for cut in 0..raw.len() {
            let armored = format!("{BEGIN}\n{}\n{END}\n", B64.encode(&raw[..cut]));
            assert!(verify(&trusted, NS_PLUGIN, b"m", &armored).is_err(), "cut at {cut}");
        }
        // and a byte added after the end
        let mut longer = raw.clone();
        longer.push(0);
        assert!(verify(&trusted, NS_PLUGIN, b"m", &format!("{BEGIN}\n{}\n{END}\n", B64.encode(longer))).is_err());
    }

    #[test]
    fn a_signers_line_must_name_its_namespaces() {
        let line = public_line(&key(4).verifying_key().to_bytes());
        assert!(Signers::parse(&format!("someone {line}")).is_err());
        assert!(Signers::parse(&format!("someone cert-authority {line}")).is_err());
        assert!(Signers::parse(&format!("someone namespaces=\"a\" ssh-rsa {}", line.split(' ').nth(1).unwrap())).is_err());
        assert!(Signers::parse("someone namespaces=\"a\" ssh-ed25519 AAAA").is_err());
        let s = Signers::parse(&format!("# a comment\n\nsomeone namespaces=\"a,b-c\" {line} a comment\n")).unwrap();
        assert_eq!(s.0[0].namespaces, ["a", "b-c"]);
        assert!(Signers::parse("").unwrap().is_empty());
    }

    fn both(ed: &SigningKey, pq: &PqKey, namespaces: &str) -> Signers {
        Signers::parse(&format!("someone namespaces=\"{namespaces}\" {}\n{}", public_line(&ed.verifying_key().to_bytes()), pq.line("someone", namespaces))).unwrap()
    }

    /// The raw bytes of an armored ML-DSA-87 block.
    fn unarmor(block: &str) -> Vec<u8> {
        B64.decode(block.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap()
    }

    #[test]
    fn where_both_keys_are_pinned_both_signatures_are_needed() {
        let (ed, pq) = (key(10), PqKey::from_seed(1));
        let trusted = both(&ed, &pq, NS_AGENTCTL);
        let good = hybrid(&ed, &pq, NS_AGENTCTL, b"the request");
        assert!(good.len() < MAX_SIGNATURE / 4 * 3, "a hybrid signature is far under the cap: {}", good.len());
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &good).unwrap().name, "someone");
        // the ed25519 signature alone, as an old controller sends it
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &sign(&ed, NS_AGENTCTL, b"the request")), Err(Refused("the ML-DSA-87 signature this needs is missing")));
        // the ML-DSA-87 signature of another message, or for another use, beside a good ed25519 one
        let other_message = sign(&ed, NS_AGENTCTL, b"the request") + &pq.block(NS_AGENTCTL, b"another request");
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &other_message), Err(Refused("the ML-DSA-87 signature does not verify")));
        let other_use = sign(&ed, NS_AGENTCTL, b"the request") + &pq.block(NS_MANIFEST, b"the request");
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &other_use), Err(Refused("the ML-DSA-87 signature was made for another use")));
        // a block whose namespace says this one but whose signature was made for another: the namespace is in what is signed
        let relabelled = sign(&ed, NS_AGENTCTL, b"the request") + &pq_block(NS_AGENTCTL, &pq.public, &pq.raw(NS_MANIFEST, b"the request", [1; 32]));
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &relabelled), Err(Refused("the ML-DSA-87 signature does not verify")));
        // a key that is not pinned, and a pinned key trusted for another namespace only
        let stranger = sign(&ed, NS_AGENTCTL, b"the request") + &PqKey::from_seed(2).block(NS_AGENTCTL, b"the request");
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &stranger), Err(Refused("the ML-DSA-87 key is not one that is trusted for this")));
        let mixed = Signers::parse(&format!("someone namespaces=\"{NS_AGENTCTL}\" {}\n{}", public_line(&ed.verifying_key().to_bytes()), PqKey::from_seed(2).line("other", NS_AGENTCTL)))
            .unwrap();
        assert!(verify(&mixed, NS_AGENTCTL, b"the request", &good).is_err());
        // a good ML-DSA-87 signature does not stand in for a bad ed25519 one
        let bad_ed = sign(&key(11), NS_AGENTCTL, b"the request") + &pq.block(NS_AGENTCTL, b"the request");
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &bad_ed), Err(Refused("the signing key is not one that is trusted for this")));
        let wrong_message = sign(&ed, NS_AGENTCTL, b"another request") + &pq.block(NS_AGENTCTL, b"the request");
        assert_eq!(verify(&trusted, NS_AGENTCTL, b"the request", &wrong_message), Err(Refused("the signature does not verify")));
    }

    #[test]
    fn a_changed_cut_doubled_or_oversized_block_is_refused_without_a_panic() {
        let (ed, pq) = (key(12), PqKey::from_seed(3));
        let trusted = both(&ed, &pq, NS_PLUGIN);
        let ssh = sign(&ed, NS_PLUGIN, b"m");
        let block = pq.block(NS_PLUGIN, b"m");
        assert!(verify(&trusted, NS_PLUGIN, b"m", &format!("{ssh}{block}")).is_ok());
        let raw = unarmor(&block);
        let again = |bytes: &[u8]| format!("{ssh}{}", armor(PQ_BEGIN, bytes, PQ_END));
        // any one byte changed: the magic, a length, the namespace, the key, the signature
        for at in [0, 6, 9, 10, 30, 40, 1000, raw.len() - MLDSA87_SIGNATURE - 1, raw.len() - 2000, raw.len() - 1] {
            let mut changed = raw.clone();
            changed[at] ^= 1;
            assert!(verify(&trusted, NS_PLUGIN, b"m", &again(&changed)).is_err(), "byte {at}");
        }
        // cut anywhere, and a byte added after the end
        let mut cuts: Vec<usize> = (0..raw.len()).step_by(61).collect();
        cuts.extend([1, 5, 6, 9, 10, raw.len() - MLDSA87_SIGNATURE, raw.len() - 1]);
        for cut in cuts {
            assert!(verify(&trusted, NS_PLUGIN, b"m", &again(&raw[..cut])).is_err(), "cut at {cut}");
        }
        let mut longer = raw.clone();
        longer.push(0);
        assert!(verify(&trusted, NS_PLUGIN, b"m", &again(&longer)).is_err());
        // armor that is not whole, two blocks, a block first, text after
        let cut_armor = format!("{ssh}{}", &block[..block.len() - 10]);
        for bad in [cut_armor.as_str(), &format!("{ssh}{block}{block}"), &format!("{block}{ssh}"), &format!("{ssh}{block}hello\n"), &format!("{ssh}hello\n{block}"), &format!("{ssh}{PQ_BEGIN}\n!!!\n{PQ_END}\n")] {
            assert!(verify(&trusted, NS_PLUGIN, b"m", bad).is_err(), "{bad:?}");
        }
        // two blocks are over the cap already, and would be refused without it
        assert_eq!(verify(&trusted, NS_PLUGIN, b"m", &format!("{ssh}{block}{block}")), Err(Refused("the signature is too large")));
        assert_eq!(split(&format!("{ssh}{block}{block}")), Err(Refused("there is more than one ML-DSA-87 signature")));
        // the cap is on the whole text
        let padded = format!("{ssh}{block}{}", " ".repeat(MAX_SIGNATURE));
        assert_eq!(verify(&trusted, NS_PLUGIN, b"m", &padded), Err(Refused("the signature is too large")));
    }

    #[test]
    fn the_shape_of_the_text_is_the_one_grammar() {
        let (ed, pq) = (key(15), PqKey::from_seed(7));
        let trusted = both(&ed, &pq, NS_PLUGIN);
        let ed_only = signers(&ed, NS_PLUGIN);
        let ssh = sign(&ed, NS_PLUGIN, b"m");
        let block = pq.block(NS_PLUGIN, b"m");
        let good = format!("{ssh}{block}");
        let ok = |text: &str| verify(&trusted, NS_PLUGIN, b"m", text).is_ok() && verify(&ed_only, NS_PLUGIN, b"m", text).is_ok();
        // taken: CRLF, indented markers and lines, blank lines around and between, no newline at the end, spaces inside a body line
        assert!(ok(&good));
        assert!(ok(&good.replace('\n', "\r\n")));
        assert!(ok(&good.lines().map(|l| format!("  {l}\t")).collect::<Vec<_>>().join("\n")));
        assert!(ok(&format!("\n\n{ssh}\n \n{block}\n\n")));
        assert!(ok(good.trim_end()));
        let spaced = good.replacen(&good.lines().nth(1).unwrap()[..8], &format!("{} {}", &good.lines().nth(1).unwrap()[..4], &good.lines().nth(1).unwrap()[4..8]), 1);
        assert!(ok(&spaced));
        // refused, whatever the signers name: each is a reformatted good signature, never a forgery, and every verifier refuses it
        let ssh_end = ssh.trim_end().strip_suffix(END).unwrap();
        let pq_b64: String = block.lines().filter(|l| !l.starts_with("-----")).collect();
        let tail = pq_b64.trim_end_matches('=');
        let last = tail.chars().last().unwrap();
        // the low bit of the last character before the padding is one of the bits after the last whole byte: the same bytes, not canonical
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let flipped = ALPHABET[ALPHABET.iter().position(|&c| c as char == last).unwrap() ^ 1] as char;
        assert!(pq_b64.ends_with('='), "this block is padded");
        let bumped = format!("{}{}{}", &tail[..tail.len() - 1], flipped, &pq_b64[tail.len()..]);
        let lenient = base64::engine::GeneralPurpose::new(&base64::alphabet::STANDARD, base64::engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true));
        assert_eq!(lenient.decode(&bumped).ok(), B64.decode(&pq_b64).ok(), "the same bytes");
        let non_canonical = format!("{ssh}{PQ_BEGIN}\n{bumped}\n{PQ_END}\n");
        let raw = B64.decode(&pq_b64).unwrap();
        let mid_padded = format!("{ssh}{PQ_BEGIN}\n{}\n{}\n{PQ_END}\n", B64.encode(&raw[..1000]), B64.encode(&raw[1000..]));
        for (name, bad) in [
            ("junk between", format!("{ssh}hello\n{block}")),
            ("junk after", format!("{good}hello\n")),
            ("a second block", format!("{ssh}{block}  {PQ_BEGIN}\nAAAA\n  {PQ_END}\n")),
            ("the block first", format!("{block}{ssh}")),
            ("two ssh blocks", format!("{ssh}{ssh}{block}")),
            ("ssh end and block begin on one line", format!("{ssh_end}{END}{PQ_BEGIN}\n{}", block.split_once('\n').unwrap().1)),
            ("a marker with text after it", good.replace(PQ_END, &format!("{PQ_END} x"))),
            ("a vertical tab", good.replacen('\n', "\u{b}\n", 3)),
            ("a no-break space", good.replacen('\n', "\u{a0}\n", 3)),
            ("a line separator", good.replacen('\n', "\u{2028}\n", 3)),
            ("a form feed", good.replacen('\n', "\u{c}\n", 3)),
            ("a non-canonical last character", non_canonical),
            ("padding in the middle", mid_padded),
            ("an empty block", format!("{ssh}{PQ_BEGIN}\n{PQ_END}\n")),
            ("no end", format!("{ssh}{PQ_BEGIN}\n{}", &pq_b64[..80])),
        ] {
            assert!(verify(&ed_only, NS_PLUGIN, b"m", &bad).is_err(), "{name}");
            assert!(verify(&trusted, NS_PLUGIN, b"m", &bad).is_err(), "{name}");
        }
    }

    #[test]
    fn where_no_ml_dsa_key_is_pinned_a_block_is_not_read() {
        let (ed, pq) = (key(13), PqKey::from_seed(4));
        let ed_only = signers(&ed, NS_PLUGIN);
        assert!(verify(&ed_only, NS_PLUGIN, b"m", &hybrid(&ed, &pq, NS_PLUGIN, b"m")).is_ok());
        // even one that would not verify: an old verifier's rule, and nothing it pinned asks for more
        let mut raw = unarmor(&pq.block(NS_PLUGIN, b"m"));
        let last = raw.len() - 1;
        raw[last] ^= 1;
        assert!(verify(&ed_only, NS_PLUGIN, b"m", &format!("{}{}", sign(&ed, NS_PLUGIN, b"m"), armor(PQ_BEGIN, &raw, PQ_END))).is_ok());
        // an ML-DSA-87 key pinned for manifests asks nothing of plugins
        let for_manifests = Signers::parse(&format!("someone namespaces=\"{NS_PLUGIN},{NS_MANIFEST}\" {}\n{}", public_line(&ed.verifying_key().to_bytes()), pq.line("someone", NS_MANIFEST))).unwrap();
        assert!(verify(&for_manifests, NS_PLUGIN, b"m", &sign(&ed, NS_PLUGIN, b"m")).is_ok());
        assert!(verify(&for_manifests, NS_MANIFEST, b"m", &sign(&ed, NS_MANIFEST, b"m")).is_err());
        assert!(verify(&for_manifests, NS_MANIFEST, b"m", &hybrid(&ed, &pq, NS_MANIFEST, b"m")).is_ok());
        // an ML-DSA-87 key alone trusts nobody: the ed25519 signature is always needed
        let pq_only = Signers::parse(&pq.line("someone", NS_PLUGIN)).unwrap();
        assert!(pq_only.is_empty());
        assert!(verify(&pq_only, NS_PLUGIN, b"m", &hybrid(&ed, &pq, NS_PLUGIN, b"m")).is_err());
    }

    #[test]
    fn an_mldsa87_line_is_read_and_a_bad_one_refuses_the_file() {
        let (ed, pq) = (key(14), PqKey::from_seed(5));
        let s = both(&ed, &pq, "a,b-c");
        assert_eq!((s.0.len(), s.1.len()), (1, 1));
        assert_eq!(s.1[0].key, pq.public);
        assert_eq!(s.1[0].namespaces, ["a", "b-c"]);
        assert_eq!(s.pq_for("a").count(), 1);
        assert_eq!(s.pq_for("d").count(), 0);
        let b64 = B64.encode(&pq.public);
        for bad in [
            format!("someone {MLDSA87} {b64}"),
            format!("someone namespaces=\"\" {MLDSA87} {b64}"),
            format!("someone namespaces=\"a\" {MLDSA87} {}", &b64[..b64.len() - 4]),
            format!("someone namespaces=\"a\" {MLDSA87} {}", B64.encode([0u8; MLDSA87_PUBLIC + 3])),
            format!("someone namespaces=\"a\" {MLDSA87} !{}", &b64[1..]),
            format!("someone namespaces=\"a\" mldsa65 {b64}"),
            format!("someone namespaces=\"a\" {MLDSA87}"),
        ] {
            let file = format!("{}{bad}\n", pq.line("fine", "a"));
            assert!(Signers::parse(&file).is_err(), "{bad:.60}");
        }
        assert_eq!(pq_fingerprint(&pq.public).len(), 7 + 43);
    }

    #[test]
    fn a_signers_file_has_one_line_grammar() {
        let (ed, pq) = (key(15), PqKey::from_seed(7));
        let ed_line = format!("someone namespaces=\"{NS_PLUGIN}\" {}", public_line(&ed.verifying_key().to_bytes()));
        let pq_line = pq.line("someone", NS_PLUGIN);
        // LF and CRLF line ends, tabs and spaces: the ML-DSA-87 key is read
        for sep in ["\n", "\r\n"] {
            let s = Signers::parse(&format!("# release{sep}{ed_line}\tits comment{sep}{pq_line}{sep}")).unwrap();
            assert_eq!((s.0.len(), s.pq_for(NS_PLUGIN).count()), (1, 1), "{sep:?}");
        }
        // any other line break refuses the file, with or without a comment on the ssh-ed25519 line: never one line whose comment
        // holds the mldsa87 line, which would take an Ed25519 signature alone
        for sep in ["\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x1f", "\u{85}", "\u{2028}", "\u{2029}"] {
            for comment in ["", " a comment"] {
                let file = format!("{ed_line}{comment}{sep}{pq_line}\n");
                assert!(Signers::parse(&file).is_err(), "{sep:?} {comment:?}");
            }
        }
        // a control or non-ASCII byte anywhere, a comment included, and bytes that are not UTF-8
        for bad in [&b"# a \x00 comment\n"[..], b"# caf\xc3\xa9\n", b"# \x7f\n", b"# \xff\n", b"\r\r\n"] {
            let mut file = bad.to_vec();
            file.extend_from_slice(ed_line.as_bytes());
            assert!(Signers::parse_bytes(&file).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_message_signed_with_ml_dsa_is_the_formats() {
        let m = pq_message(NS_AGENTCTL, b"abc");
        assert_eq!(&m[..24], b"STORAGEFORGE-MLDSA87-V1\0");
        assert_eq!(&m[24..24 + NS_AGENTCTL.len()], NS_AGENTCTL.as_bytes());
        assert_eq!(m[24 + NS_AGENTCTL.len()], 0);
        assert_eq!(&m[25 + NS_AGENTCTL.len()..], Sha512::digest(b"abc").as_slice());
        // hedged signing with nothing random in it is the deterministic variant: the context prefix is FIPS 204's
        let pq = PqKey::from_seed(6);
        let deterministic = pq.key_for_test().expanded_key().sign_deterministic(&m, b"").unwrap().encode().to_vec();
        assert_eq!(pq.raw(NS_AGENTCTL, b"abc", [0; 32]), deterministic);
        assert_ne!(pq.raw(NS_AGENTCTL, b"abc", [1; 32]), deterministic);
    }

    #[test]
    fn a_public_line_reads_back() {
        let public = key(5).verifying_key().to_bytes();
        assert_eq!(parse_public_line(&format!("{} storageforge-agent", public_line(&public))), Some(public));
        assert_eq!(parse_public_line("ssh-rsa AAAA"), None);
        assert!(fingerprint(&public).starts_with("SHA256:"));
        assert_eq!(fingerprint(&public).len(), 7 + 43);
    }
}
