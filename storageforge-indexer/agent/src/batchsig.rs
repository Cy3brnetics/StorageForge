//! The agent's batches, signed twice: with its Ed25519 identity key (an SSH signature, as before) and with an ML-DSA-87 key of its
//! own beside it (SFSIG-MLDSA87 v1), so that what an agent reports stays its own against a quantum computer too. Both ends are
//! StorageForge's, so the controller asks for both once it has pinned the ML-DSA-87 key, and refuses a batch without it.
//!
//! The ML-DSA-87 key is made the way the Ed25519 one is: by the agent, the first time it starts, from 32 bytes of the operating
//! system's randomness, kept in the same file as the Ed25519 seed, readable by the agent alone. storageforge-agentctl reads the
//! public half from the host's side of the state folder over the pinned SSH connection, in the same answer as the Ed25519 key, and the
//! controller pins it there.
//!
//! ```text
//! agent_key       64 hex digits, the Ed25519 seed; then "mldsa87 " and 64 hex digits, the ML-DSA-87 seed (FIPS 204's xi); mode 0600
//! agent_key.pub   ssh-ed25519 AAAA... storageforge-agent; then mldsa87 <base64 of the 2592-byte public key> storageforge-agent
//! ```
//!
//! The same two files, and no new one: storageforge-agentctl's check from outside takes any other file in the state folder for
//! tampering, and a host set up before this change runs that check with the list of files it knew (apply does not replace
//! storageforge-agentctl; the setup does). Such a check never reads the key file, and reads the public key file only up to 200 bytes:
//! with the second line it skips comparing the public key until the host is set up again, and finds nothing to wipe the agent for.
//!
//! A batch's signature text is the SSH signature, then the ML-DSA-87 block: namespace `storageforge-agent-batch`, over
//! M' = "STORAGEFORGE-MLDSA87-V1\0" || namespace || "\0" || SHA-512(body), in pure mode with an empty context, and hedged: FIPS 204's
//! ML-DSA.Sign_internal over 0, 0 and M' with 32 fresh bytes from the OS, as the key enclave signs. The seed stays in memory, wiped
//! when it is dropped; the expanded key is made for each signature and wiped as soon as it is made.

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use ml_dsa::MlDsa87;
use rand_core::RngCore;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::identity::{read_small, write_whole, KEY_FILE, PUBLIC_FILE};
use crate::sig::{self, MLDSA87, MLDSA87_PUBLIC, MLDSA87_SIGNATURE, NS_BATCH};

/// The most the key file and the public key file may be, with both keys.
pub const MAX_KEY_FILE: usize = 256;
pub const MAX_PUBLIC_FILE: usize = 8 << 10;
/// What M' starts with (SFSIG-MLDSA87 v1).
pub const DOMAIN: &[u8] = b"STORAGEFORGE-MLDSA87-V1\0";
const MAGIC: &[u8] = b"SFSIG1";
const BEGIN: &str = "-----BEGIN STORAGEFORGE MLDSA87 SIGNATURE-----";
const END: &str = "-----END STORAGEFORGE MLDSA87 SIGNATURE-----";

/// The agent's ML-DSA-87 key: its seed, wiped when dropped, and its public key.
pub struct PqKey {
    seed: Zeroizing<[u8; 32]>,
    public: Vec<u8>,
}

impl PqKey {
    /// The key of a seed. The expanded key made on the way is wiped when it goes out of scope.
    pub fn from_seed(seed: &[u8; 32]) -> PqKey {
        let seed = Zeroizing::new(*seed);
        let public = expand(&seed).verifying_key().encode().to_vec();
        PqKey { seed, public }
    }

    /// The raw public key, 2592 bytes.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// The raw signature (4627 bytes) of `message` for `namespace`, hedged with `rnd`.
    pub fn sign_with(&self, namespace: &str, message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        let rnd = Zeroizing::new(ml_dsa::B32::from(*rnd));
        expand(&self.seed).sign_internal(&[&[0, 0], &signed_message(namespace, message)], &rnd).encode().to_vec()
    }

    /// The armored block for `message` and `namespace`, hedged with 32 bytes from the OS.
    pub fn block(&self, namespace: &str, message: &[u8]) -> Result<String, String> {
        let mut rnd = Zeroizing::new([0u8; 32]);
        rand_core::OsRng.try_fill_bytes(rnd.as_mut()).map_err(|e| format!("the system gave no randomness to sign with: {e}"))?;
        Ok(block(namespace, &self.public, &self.sign_with(namespace, message, &rnd)))
    }
}

/// FIPS 204's ML-DSA.KeyGen_internal from the seed: the expanded key, which the crate wipes when it is dropped.
fn expand(seed: &[u8; 32]) -> ml_dsa::ExpandedSigningKey<MlDsa87> {
    let mut xi = Zeroizing::new(ml_dsa::B32::default());
    xi.copy_from_slice(seed);
    ml_dsa::ExpandedSigningKey::<MlDsa87>::from_seed(&xi)
}

/// M': what the ML-DSA-87 signature is made over.
pub fn signed_message(namespace: &str, message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(DOMAIN.len() + namespace.len() + 1 + 64);
    out.extend_from_slice(DOMAIN);
    out.extend_from_slice(namespace.as_bytes());
    out.push(0);
    out.extend_from_slice(&Sha512::digest(message));
    out
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// The armored block: "SFSIG1", then the namespace, the public key and the signature, each with its length, in base64 wrapped at
/// 70 columns between the markers.
pub fn block(namespace: &str, public: &[u8], signature: &[u8]) -> String {
    let mut blob = Vec::with_capacity(MAGIC.len() + 12 + namespace.len() + MLDSA87_PUBLIC + MLDSA87_SIGNATURE);
    blob.extend_from_slice(MAGIC);
    put(&mut blob, namespace.as_bytes());
    put(&mut blob, public);
    put(&mut blob, signature);
    let b64 = B64.encode(&blob);
    let mut out = String::with_capacity(b64.len() + b64.len() / 70 + BEGIN.len() + END.len() + 4);
    out.push_str(BEGIN);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(70) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(END);
    out.push('\n');
    out
}

/// A batch's signature text: the SSH signature by the Ed25519 key, then the ML-DSA-87 block by `pq`.
pub fn sign_batch(key: &SigningKey, pq: &PqKey, body: &[u8]) -> Result<String, String> {
    Ok(sig::sign(key, NS_BATCH, body) + &pq.block(NS_BATCH, body)?)
}

/// `mldsa87 <base64>`, the public key as a signers file and the controller write it.
pub fn public_line(public: &[u8]) -> String {
    format!("{MLDSA87} {}", B64.encode(public))
}

/// The raw public key of a public key line, when it is one. A comment after the key is allowed and ignored.
pub fn parse_public_line(line: &str) -> Option<Vec<u8>> {
    if line.len() > 4096 {
        return None;
    }
    let mut words = line.split_whitespace();
    if words.next()? != MLDSA87 {
        return None;
    }
    let raw = B64.decode(words.next()?).ok()?;
    (raw.len() == MLDSA87_PUBLIC).then_some(raw)
}

fn unhex(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    let b = text.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

/// The key file's text, when it is a plain file only its owner can read.
fn read_key_file(path: &Path) -> Result<Zeroizing<String>, String> {
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("cannot look at the agent's key: {e}"))?;
    if !meta.is_file() || meta.mode() & 0o077 != 0 {
        return Err("the agent's key is not a file only its owner can read".into());
    }
    let bytes = Zeroizing::new(read_small(path, MAX_KEY_FILE).map_err(|e| format!("cannot read the agent's key: {e}"))?);
    std::str::from_utf8(&bytes).map(|t| Zeroizing::new(t.to_string())).map_err(|_| "the agent's key file is not a key".to_string())
}

/// The agent's ML-DSA-87 key, from the second line of its key file; made now and written there when the line is not there yet (the
/// first start, or the first start of an agent enrolled before it had one). `key` is the Ed25519 key `identity` read from the same
/// file. The public half is written as the second line of the public key file, where storageforge-agentctl reads it.
pub fn load_or_generate(state: &Path, key: &SigningKey) -> Result<PqKey, String> {
    let path = state.join(KEY_FILE);
    let text = read_key_file(&path)?;
    let mut lines = text.lines();
    let first = lines.next().ok_or("the agent's key file is not a key")?;
    let pq = match lines.next() {
        Some(line) => {
            let seed = line.strip_prefix("mldsa87 ").and_then(unhex).ok_or("the agent's ML-DSA-87 key is not a key")?;
            if lines.next().is_some() {
                return Err("the agent's key file holds more than its two keys".into());
            }
            PqKey::from_seed(&seed)
        }
        None => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rand_core::OsRng.try_fill_bytes(seed.as_mut()).map_err(|e| format!("the system gave no randomness for the agent's ML-DSA-87 key: {e}"))?;
            let pq = PqKey::from_seed(&seed);
            let both = Zeroizing::new(format!("{first}\nmldsa87 {}\n", sig::hex(seed.as_ref())));
            write_whole(&path, both.as_bytes(), 0o600).map_err(|e| format!("cannot write the agent's ML-DSA-87 key: {e}"))?;
            pq
        }
    };
    let public = public_file(&key.verifying_key().to_bytes(), pq.public());
    if read_small(&state.join(PUBLIC_FILE), MAX_PUBLIC_FILE).ok().as_deref() != Some(public.as_bytes()) {
        write_whole(&state.join(PUBLIC_FILE), public.as_bytes(), 0o644).map_err(|e| format!("cannot write the agent's public keys: {e}"))?;
    }
    Ok(pq)
}

/// The public key file: the Ed25519 key as OpenSSH writes it, then the ML-DSA-87 key.
pub fn public_file(ed: &[u8; 32], pq: &[u8]) -> String {
    format!("{} storageforge-agent\n{} storageforge-agent\n", sig::public_line(ed), public_line(pq))
}

/// The two keys of a public key file as storageforge-agentctl reads it: the Ed25519 key of its first line, and the ML-DSA-87 key of
/// its second when it has one.
pub fn read_public_file(text: &str) -> Option<([u8; 32], Option<Vec<u8>>)> {
    let mut lines = text.lines();
    let ed = sig::parse_public_line(lines.next()?)?;
    Some((ed, lines.next().and_then(parse_public_line)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sig::Signers;
    use std::os::unix::fs::PermissionsExt;

    fn signers(ed: &SigningKey, pq: &PqKey) -> Signers {
        Signers::parse(&format!(
            "agent namespaces=\"{NS_BATCH}\" {}\nagent namespaces=\"{NS_BATCH}\" {} storageforge-agent\n",
            sig::public_line(&ed.verifying_key().to_bytes()),
            public_line(pq.public())
        ))
        .unwrap()
    }

    #[test]
    fn a_fixed_seed_gives_a_fixed_key_and_signs_as_fips_204_says() {
        let pq = PqKey::from_seed(&[5; 32]);
        assert_eq!(pq.public().len(), MLDSA87_PUBLIC);
        assert_eq!(PqKey::from_seed(&[5; 32]).public(), pq.public(), "the same seed, the same key");
        assert_ne!(PqKey::from_seed(&[6; 32]).public(), pq.public());
        let one = pq.sign_with(NS_BATCH, b"body", &[1; 32]);
        assert_eq!(one.len(), MLDSA87_SIGNATURE);
        assert_eq!(one, pq.sign_with(NS_BATCH, b"body", &[1; 32]), "the same randomness, the same signature");
        assert_ne!(one, pq.sign_with(NS_BATCH, b"body", &[2; 32]), "hedged: other randomness, another signature");
        // the crate's own verifier over M', pure mode with an empty context
        let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(pq.public()).unwrap());
        let s = ml_dsa::Signature::<MlDsa87>::decode(&ml_dsa::EncodedSignature::<MlDsa87>::try_from(one.as_slice()).unwrap()).unwrap();
        assert!(vk.verify_with_context(&signed_message(NS_BATCH, b"body"), b"", &s));
        assert!(!vk.verify_with_context(&signed_message(NS_BATCH, b"other"), b"", &s));
        assert!(!vk.verify_with_context(&signed_message("storageforge-agentctl", b"body"), b"", &s), "bound to its namespace");
    }

    #[test]
    fn m_prime_is_the_domain_the_namespace_a_zero_and_sha512() {
        let m = signed_message(NS_BATCH, b"abc");
        assert_eq!(&m[..DOMAIN.len()], DOMAIN);
        assert_eq!(&m[DOMAIN.len()..DOMAIN.len() + NS_BATCH.len()], NS_BATCH.as_bytes());
        assert_eq!(m[DOMAIN.len() + NS_BATCH.len()], 0);
        assert_eq!(&m[DOMAIN.len() + NS_BATCH.len() + 1..], Sha512::digest(b"abc").as_slice());
        assert_eq!(m, sig::pq_message(NS_BATCH, b"abc"), "what the agent's own verifier checks");
    }

    #[test]
    fn a_batch_signed_twice_verifies_with_both_keys_and_not_with_one_changed() {
        let (ed, pq) = (SigningKey::from_bytes(&[3; 32]), PqKey::from_seed(&[4; 32]));
        let text = sign_batch(&ed, &pq, b"{\"counter\":1}").unwrap();
        assert!(text.len() <= sig::MAX_SIGNATURE, "under the format's 16 KiB: {}", text.len());
        assert!(sig::verify(&signers(&ed, &pq), NS_BATCH, b"{\"counter\":1}", &text).is_ok());
        assert!(sig::verify(&signers(&ed, &pq), NS_BATCH, b"{\"counter\":2}", &text).is_err());
        // another ML-DSA-87 key pinned: the block is refused although the SSH signature is good
        assert!(sig::verify(&signers(&ed, &PqKey::from_seed(&[9; 32])), NS_BATCH, b"{\"counter\":1}", &text).is_err());
        // the SSH signature alone, where the ML-DSA-87 key is pinned: refused
        assert!(sig::verify(&signers(&ed, &pq), NS_BATCH, b"{\"counter\":1}", &sig::sign(&ed, NS_BATCH, b"{\"counter\":1}")).is_err());
    }

    #[test]
    fn the_key_is_made_once_beside_the_ed25519_seed_and_its_public_half_read_back() {
        let dir = crate::identity::tests::folder("batchsig");
        let ed = crate::identity::load_or_generate(&dir).unwrap();
        let pq = load_or_generate(&dir, &ed).unwrap();
        assert_eq!(std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(load_or_generate(&dir, &ed).unwrap().public(), pq.public(), "made once");
        assert_eq!(crate::identity::load(&dir).unwrap().unwrap().to_bytes(), ed.to_bytes(), "the Ed25519 key reads as before");
        let text = std::fs::read_to_string(dir.join(PUBLIC_FILE)).unwrap();
        assert_eq!(read_public_file(&text), Some((ed.verifying_key().to_bytes(), Some(pq.public().to_vec()))));
        assert_eq!(sig::parse_public_line(text.lines().next().unwrap()), Some(ed.verifying_key().to_bytes()), "its first line is an OpenSSH key line");
        // a public file that was removed or changed is written again from the seeds
        std::fs::write(dir.join(PUBLIC_FILE), "ssh-ed25519 AAAA\n").unwrap();
        assert_eq!(load_or_generate(&dir, &ed).unwrap().public(), pq.public());
        assert_eq!(std::fs::read_to_string(dir.join(PUBLIC_FILE)).unwrap(), text);
        std::fs::set_permissions(dir.join(KEY_FILE), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_generate(&dir, &ed).is_err(), "a key others can read is not used");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn an_agent_enrolled_before_gets_its_key_added_and_keeps_its_ed25519_one() {
        let dir = crate::identity::tests::folder("batchsig-old");
        let ed = crate::identity::generate(&dir).unwrap();
        let before = std::fs::read_to_string(dir.join(KEY_FILE)).unwrap();
        assert_eq!(before.lines().count(), 1, "as an agent from before wrote it");
        let pq = load_or_generate(&dir, &ed).unwrap();
        let after = std::fs::read_to_string(dir.join(KEY_FILE)).unwrap();
        assert!(after.starts_with(&before), "the Ed25519 seed is kept as it was");
        assert!(after.lines().nth(1).unwrap().starts_with("mldsa87 "));
        assert_eq!(PqKey::from_seed(&unhex(&after.lines().nth(1).unwrap()[8..]).unwrap()).public(), pq.public());
        assert_eq!(std::fs::metadata(dir.join(KEY_FILE)).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_key_file_whose_second_line_is_not_a_key_or_a_link_is_refused() {
        let dir = crate::identity::tests::folder("batchsig-bad");
        let ed = crate::identity::generate(&dir).unwrap();
        let first = std::fs::read_to_string(dir.join(KEY_FILE)).unwrap();
        for bad in ["mldsa87 zz\n", "mldsa87 00\n", "ed25519 0000000000000000000000000000000000000000000000000000000000000000\n",
                    "mldsa87 0000000000000000000000000000000000000000000000000000000000000000\nmore\n"] {
            crate::identity::write_whole(&dir.join(KEY_FILE), format!("{first}{bad}").as_bytes(), 0o600).unwrap();
            assert!(load_or_generate(&dir, &ed).is_err(), "{bad}");
        }
        std::fs::rename(dir.join(KEY_FILE), dir.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join(KEY_FILE)).unwrap();
        assert!(load_or_generate(&dir, &ed).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_line_that_is_not_a_key_is_none() {
        for bad in ["", "ssh-ed25519 AAAA", "mldsa87", "mldsa87 !!!", "mldsa87 AAAA"] {
            assert!(parse_public_line(bad).is_none(), "{bad}");
        }
    }

    /// The vector tests/test_wave_fixnoise.py verifies in Python with agenttunnel.verify_batch: a batch signed by this code with fixed
    /// keys and fixed randomness. SF_WRITE_VECTORS=1 writes it again; otherwise it must match byte for byte.
    #[test]
    fn fixed_keys_give_the_batch_vector_byte_for_byte() {
        let (ed, pq) = (SigningKey::from_bytes(&[11; 32]), PqKey::from_seed(&[12; 32]));
        let body = br#"{"counter":1,"run":7,"sent":1795000000,"dropped":0,"records":[]}"#;
        let text = sig::sign(&ed, NS_BATCH, body) + &block(NS_BATCH, pq.public(), &pq.sign_with(NS_BATCH, body, &[13; 32]));
        let file = format!(
            "# agent batch signature vector, written by agent/src/batchsig.rs (fixed_keys_give_the_batch_vector_byte_for_byte). name hex\n\
             ed25519_seed {}\nmldsa87_seed {}\nmldsa87_public {}\nbody {}\nsignature {}\n",
            sig::hex(&[11; 32]),
            sig::hex(&[12; 32]),
            sig::hex(pq.public()),
            sig::hex(body),
            sig::hex(text.as_bytes())
        );
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/batchsig_vector.txt");
        if std::env::var_os("SF_WRITE_VECTORS").is_some() {
            std::fs::write(&path, &file).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap(), file);
    }
}
