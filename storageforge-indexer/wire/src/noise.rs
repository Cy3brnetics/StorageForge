//! The agent's tunnel: hybrid post-quantum Noise IK over the framing above (roadmap section 11.1, "Delivery", and 11.2, "Its own
//! tunnel").
//!
//! `Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256`: the IK pattern of the Noise specification (revision 34) with the KEM tokens of its
//! hybrid forward secrecy extension (`e1`, `ekem1`), so the keys of a session come from an X25519 exchange and an ML-KEM-1024
//! encapsulation together. Traffic recorded today cannot be read by whoever later breaks X25519 with a quantum computer ("harvest
//! now, decrypt later"), and a flaw found in the young lattice maths exposes nothing either, since X25519 still stands beside it.
//! The same primitives as the key enclave's channel (X25519, ML-KEM-1024, AES-256-GCM, SHA-256, its HKDF), so the two are read and
//! audited the same way:
//!
//! ```text
//! <- s                       the agent knows the controller's static key before it dials: pinned at enrollment
//! ...
//! -> e, es, e1, s, ss        the agent's ephemeral X25519 key, then its ephemeral ML-KEM-1024 key and its static key, both
//!                            encrypted under the es key
//! <- e, ee, ekem1, se        the controller's ephemeral key and an ML-KEM ciphertext to the agent's: from here both sides have
//!                            proved they hold their static secrets, and the session keys hold the KEM's shared secret
//! ```
//!
//! This is the HFS extension's own IKhfs: its rule puts `e1` directly after the first DH of a message that has one, so that the
//! ML-KEM key goes sealed (Noise HFS, revision 1, section 5, and its table of patterns; snow builds it the same way).
//!
//! Sizes: the first message is 32 + 1584 + 48 + (payload + 16) bytes, the answer 32 + 1584 + (payload + 16). There is no classical
//! handshake beside this one and no fallback to one: an agent from before this tunnel sends a first message of 96 bytes, which is
//! refused unread for its size.
//!
//! The responder learns who the initiator is from the static key in the first message and nothing else: `respond` hands that key
//! to the caller's `admit` before any more work is done, and a key that is not admitted ends the handshake. Every frame after the
//! handshake is sealed under keys of this connection alone, with a count that never repeats, so a frame cannot be replayed into
//! another connection or played twice in this one.
//!
//! A peer that sends what no honest peer sends (a frame of the wrong size, a point of small order, an ML-KEM key that is not valid,
//! a frame that does not open) ends the conversation: these functions return an error and the caller hangs up.

use std::io::{self, Read, Write};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use ml_kem::array::Array;
use ml_kem::{Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem1024};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{read_frame, write_frame, FrameError, MAX_FRAME};

pub const PROTOCOL_NAME: &[u8] = b"Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256";
/// The size of an AES-GCM tag.
pub const TAG: usize = 16;
/// The size of an ML-KEM-1024 encapsulation key, and of its ciphertext.
pub const KEM_PUBLIC: usize = 1568;
pub const KEM_CIPHERTEXT: usize = 1568;
/// The least a first message may be: `e`, `e1` sealed, `s` sealed, and an empty payload sealed.
pub const FIRST_LEAST: usize = 32 + KEM_PUBLIC + TAG + 32 + TAG + TAG;
/// The least an answer may be: `e`, `ekem1` sealed, and an empty payload sealed.
pub const ANSWER_LEAST: usize = 32 + KEM_CIPHERTEXT + TAG + TAG;
/// The most a handshake message may carry as its payload.
pub const MAX_HANDSHAKE_PAYLOAD: usize = 4096;
/// The most a sealed frame may be: a frame of `MAX_FRAME` and its tag.
pub const MAX_SEALED: usize = MAX_FRAME + TAG;

/// Why a handshake or a frame failed. Every one ends the conversation.
#[derive(Debug)]
pub enum NoiseError {
    /// The stream ended or failed.
    Io(io::Error),
    /// A frame of a size no honest peer sends.
    Size(usize),
    /// A point of small order, a frame that does not open, or a nonce that would repeat.
    Bad(&'static str),
    /// The responder's `admit` did not accept the initiator's static key.
    Refused,
}

impl std::fmt::Display for NoiseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoiseError::Io(e) => write!(f, "the connection ended or failed: {e}"),
            NoiseError::Size(n) => write!(f, "a frame of {n} bytes is outside what is accepted"),
            NoiseError::Bad(why) => write!(f, "{why}"),
            NoiseError::Refused => write!(f, "the key is not one this end accepts"),
        }
    }
}

impl std::error::Error for NoiseError {}

impl From<FrameError> for NoiseError {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Io(e) => NoiseError::Io(e),
            FrameError::Size(n) => NoiseError::Size(n),
        }
    }
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes a key of any length");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// X25519. A result of all zeros is a point of small order and is refused, as the enclave refuses it.
pub fn dh(secret: &[u8; 32], public: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, NoiseError> {
    let out = Zeroizing::new(curve25519_dalek::montgomery::MontgomeryPoint(*public).mul_clamped(*secret).to_bytes());
    if out.ct_eq(&[0u8; 32]).unwrap_u8() == 1 {
        return Err(NoiseError::Bad("a key of small order"));
    }
    Ok(out)
}

/// The public half of an X25519 secret.
pub fn public_of(secret: &[u8; 32]) -> [u8; 32] {
    curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(*secret).to_bytes()
}

/// A fresh X25519 secret.
pub fn generate() -> Zeroizing<[u8; 32]> {
    use rand_core::RngCore;
    let mut secret = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(secret.as_mut());
    secret
}

/// Fresh random bytes from the operating system, wiped when dropped: an ML-KEM seed (64) or an encapsulation's randomness (32).
pub fn random<const N: usize>() -> Zeroizing<[u8; N]> {
    use rand_core::RngCore;
    let mut out = Zeroizing::new([0u8; N]);
    rand_core::OsRng.fill_bytes(out.as_mut());
    out
}

/// An ML-KEM-1024 key pair from its 64-byte seed (d and z): the decapsulation key, which wipes itself when dropped, and the
/// encapsulation key's bytes.
pub fn kem_pair(seed: &[u8; 64]) -> (DecapsulationKey<MlKem1024>, Vec<u8>) {
    let mut seed = Array::from(*seed);
    let dk = DecapsulationKey::<MlKem1024>::from_seed(seed);
    seed.as_mut_slice().zeroize();
    let ek = dk.encapsulation_key().to_bytes().to_vec();
    (dk, ek)
}

/// The other side's encapsulation key, checked as FIPS 203 says (every coefficient below q): a key that is not valid is an error.
pub fn kem_key(bytes: &[u8]) -> Result<EncapsulationKey<MlKem1024>, NoiseError> {
    let key = bytes.try_into().map_err(|_| NoiseError::Bad("an ML-KEM key of the wrong size"))?;
    EncapsulationKey::<MlKem1024>::new(&key).map_err(|_| NoiseError::Bad("an ML-KEM key that is not valid"))
}

/// Encapsulates to `ek` with the randomness `m`: the ciphertext and the shared secret. `m` is 32 fresh bytes from the OS (`random`);
/// only the test vectors fix it.
pub fn kem_encapsulate(ek: &EncapsulationKey<MlKem1024>, m: &[u8; 32]) -> (Vec<u8>, Zeroizing<[u8; 32]>) {
    let mut m = Array::from(*m);
    let (ct, mut ss) = ek.encapsulate_deterministic(&m);
    m.as_mut_slice().zeroize();
    let out = Zeroizing::new(ss.into());
    ss.as_mut_slice().zeroize();
    (ct.to_vec(), out)
}

/// The shared secret of a ciphertext. ML-KEM never fails here: a changed ciphertext gives another secret (implicit rejection), and
/// the next sealed part of the handshake does not open.
pub fn kem_decapsulate(dk: &DecapsulationKey<MlKem1024>, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, NoiseError> {
    let ct = ml_kem::Ciphertext::<MlKem1024>::try_from(ct).map_err(|_| NoiseError::Bad("an ML-KEM ciphertext of the wrong size"))?;
    let mut ss = dk.decapsulate(&ct);
    let out = Zeroizing::new(ss.into());
    ss.as_mut_slice().zeroize();
    Ok(out)
}

fn nonce(n: u64) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[4..].copy_from_slice(&n.to_be_bytes());
    out
}

/// One direction of a connection: a key, and the count of frames it has sealed or opened.
pub struct Cipher {
    key: Zeroizing<[u8; 32]>,
    n: u64,
}

impl Cipher {
    fn new(key: Zeroizing<[u8; 32]>) -> Cipher {
        Cipher { key, n: 0 }
    }

    fn next(&mut self) -> Result<u64, NoiseError> {
        // 2^64-1 is reserved by the specification; a connection never gets near it, and if it did it ends rather than repeat
        if self.n == u64::MAX {
            return Err(NoiseError::Bad("the connection has used every nonce"));
        }
        let n = self.n;
        self.n += 1;
        Ok(n)
    }

    fn seal_ad(&mut self, ad: &[u8], plain: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let n = self.next()?;
        Aes256Gcm::new_from_slice(self.key.as_ref())
            .map_err(|_| NoiseError::Bad("no key"))?
            .encrypt(Nonce::from_slice(&nonce(n)), Payload { msg: plain, aad: ad })
            .map_err(|_| NoiseError::Bad("cannot seal"))
    }

    fn open_ad(&mut self, ad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        let n = self.next()?;
        Aes256Gcm::new_from_slice(self.key.as_ref())
            .map_err(|_| NoiseError::Bad("no key"))?
            .decrypt(Nonce::from_slice(&nonce(n)), Payload { msg: sealed, aad: ad })
            .map(Zeroizing::new)
            .map_err(|_| NoiseError::Bad("a frame that does not open: changed on the way, or not sealed for this connection"))
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>, NoiseError> {
        self.seal_ad(&[], plain)
    }

    pub fn open(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        self.open_ad(&[], sealed)
    }
}

/// The handshake's state, as the specification names its parts.
struct Symmetric {
    h: [u8; 32],
    ck: Zeroizing<[u8; 32]>,
    k: Option<Cipher>,
}

/// InitializeSymmetric's first step: a protocol name of 32 bytes or less is padded with zeros to 32, a longer one is hashed. This
/// one is 41 bytes long, so it is hashed.
fn initial_hash(name: &[u8]) -> [u8; 32] {
    let mut h = [0u8; 32];
    if name.len() <= 32 {
        h[..name.len()].copy_from_slice(name);
    } else {
        h = Sha256::digest(name).into();
    }
    h
}

impl Symmetric {
    fn new(prologue: &[u8]) -> Symmetric {
        let h = initial_hash(PROTOCOL_NAME);
        let mut s = Symmetric { h, ck: Zeroizing::new(h), k: None };
        s.mix_hash(prologue);
        s
    }

    fn mix_hash(&mut self, data: &[u8]) {
        self.h = Sha256::new().chain_update(self.h).chain_update(data).finalize().into();
    }

    fn hkdf(ck: &[u8; 32], ikm: &[u8]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
        let temp = Zeroizing::new(hmac256(ck, &[ikm]));
        let one = Zeroizing::new(hmac256(temp.as_ref(), &[&[1u8]]));
        let two = Zeroizing::new(hmac256(temp.as_ref(), &[one.as_ref(), &[2u8]]));
        (one, two)
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = Self::hkdf(&self.ck, ikm);
        self.ck = ck;
        self.k = Some(Cipher::new(k));
    }

    fn encrypt_and_hash(&mut self, plain: &[u8]) -> Result<Vec<u8>, NoiseError> {
        let h = self.h;
        let out = match &mut self.k {
            Some(k) => k.seal_ad(&h, plain)?,
            None => plain.to_vec(),
        };
        self.mix_hash(&out);
        Ok(out)
    }

    fn decrypt_and_hash(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        let h = self.h;
        let out = match &mut self.k {
            Some(k) => k.open_ad(&h, sealed)?,
            None => Zeroizing::new(sealed.to_vec()),
        };
        self.mix_hash(sealed);
        Ok(out)
    }

    /// The two keys of the connection: the initiator sends with the first.
    fn split(&self) -> (Cipher, Cipher) {
        let (one, two) = Self::hkdf(&self.ck, &[]);
        (Cipher::new(one), Cipher::new(two))
    }
}

/// A connection after the handshake.
pub struct Session {
    pub send: Cipher,
    pub recv: Cipher,
    /// The handshake hash: the same on both ends, and on no other connection.
    pub hash: [u8; 32],
    /// The other end's static key.
    pub remote: [u8; 32],
}

impl Session {
    /// Seals `plain` and writes it as one frame.
    pub fn write(&mut self, conn: &mut impl Write, plain: &[u8]) -> Result<(), NoiseError> {
        if plain.len() > MAX_FRAME {
            return Err(NoiseError::Size(plain.len()));
        }
        let sealed = self.send.seal(plain)?;
        write_frame(conn, &sealed).map_err(NoiseError::Io)
    }

    /// Reads one frame of at most `most` bytes once opened, and opens it.
    pub fn read(&mut self, conn: &mut impl Read, most: usize) -> Result<Zeroizing<Vec<u8>>, NoiseError> {
        let sealed = read_frame(conn, TAG, most.min(MAX_FRAME) + TAG)?;
        self.recv.open(&sealed)
    }
}

fn exact<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[..N]);
    out
}

/// The initiator's side: the agent. `local` is its static secret, `remote` the responder's static key it pinned. Returns the
/// connection and the payload of the responder's message.
pub fn initiate(conn: &mut (impl Read + Write), prologue: &[u8], local: &[u8; 32], remote: &[u8; 32], payload: &[u8]) -> Result<(Session, Zeroizing<Vec<u8>>), NoiseError> {
    initiate_with(conn, prologue, local, remote, payload, &generate(), &random::<64>())
}

fn initiate_with(
    conn: &mut (impl Read + Write),
    prologue: &[u8],
    local: &[u8; 32],
    remote: &[u8; 32],
    payload: &[u8],
    ephemeral: &[u8; 32],
    kem_seed: &[u8; 64],
) -> Result<(Session, Zeroizing<Vec<u8>>), NoiseError> {
    if payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(NoiseError::Size(payload.len()));
    }
    let mut s = Symmetric::new(prologue);
    s.mix_hash(remote); //                                   <- s
    let e_pub = public_of(ephemeral);
    let mut first = Vec::with_capacity(FIRST_LEAST + payload.len());
    first.extend_from_slice(&e_pub); //                      -> e
    s.mix_hash(&e_pub);
    s.mix_key(dh(ephemeral, remote)?.as_ref()); //           es
    let (dk, ek) = kem_pair(kem_seed);
    first.extend(s.encrypt_and_hash(&ek)?); //               e1: sealed under the es key, as the HFS rule places it
    first.extend(s.encrypt_and_hash(&public_of(local))?); // s
    s.mix_key(dh(local, remote)?.as_ref()); //               ss
    first.extend(s.encrypt_and_hash(payload)?);
    write_frame(conn, &first).map_err(NoiseError::Io)?;
    let reply = read_frame(conn, ANSWER_LEAST, ANSWER_LEAST + MAX_HANDSHAKE_PAYLOAD)?;
    let re: [u8; 32] = exact(&reply);
    s.mix_hash(&re); //                                      <- e
    s.mix_key(dh(ephemeral, &re)?.as_ref()); //              ee
    let at = 32 + KEM_CIPHERTEXT + TAG;
    let ct = s.decrypt_and_hash(&reply[32..at])?; //         ekem1
    let ss = kem_decapsulate(&dk, &ct)?;
    drop(dk);
    s.mix_key(ss.as_ref());
    drop(ss);
    s.mix_key(dh(local, &re)?.as_ref()); //                  se
    let theirs = s.decrypt_and_hash(&reply[at..])?;
    let (send, recv) = s.split();
    Ok((Session { send, recv, hash: s.h, remote: *remote }, theirs))
}

/// The responder's side: the controller's receiver. `admit` is shown the initiator's static key as soon as it is known, and the
/// handshake goes on only if it says yes. `payload` is what to answer with, given that key and the initiator's payload.
pub fn respond(
    conn: &mut (impl Read + Write),
    prologue: &[u8],
    local: &[u8; 32],
    admit: impl FnOnce(&[u8; 32]) -> bool,
    payload: impl FnOnce(&[u8; 32], &[u8]) -> Vec<u8>,
) -> Result<(Session, Zeroizing<Vec<u8>>), NoiseError> {
    respond_with(conn, prologue, local, admit, payload, &generate(), &random::<32>())
}

fn respond_with(
    conn: &mut (impl Read + Write),
    prologue: &[u8],
    local: &[u8; 32],
    admit: impl FnOnce(&[u8; 32]) -> bool,
    payload: impl FnOnce(&[u8; 32], &[u8]) -> Vec<u8>,
    ephemeral: &[u8; 32],
    kem_m: &[u8; 32],
) -> Result<(Session, Zeroizing<Vec<u8>>), NoiseError> {
    let first = read_frame(conn, FIRST_LEAST, FIRST_LEAST + MAX_HANDSHAKE_PAYLOAD)?;
    let mut s = Symmetric::new(prologue);
    s.mix_hash(&public_of(local)); //                        <- s
    let re: [u8; 32] = exact(&first);
    s.mix_hash(&re); //                                      -> e
    s.mix_key(dh(local, &re)?.as_ref()); //                  es
    let at = 32 + KEM_PUBLIC + TAG;
    let ek = kem_key(&s.decrypt_and_hash(&first[32..at])?)?; // e1
    let rs: [u8; 32] = exact(&s.decrypt_and_hash(&first[at..at + 32 + TAG])?); // s
    if !admit(&rs) {
        return Err(NoiseError::Refused);
    }
    s.mix_key(dh(local, &rs)?.as_ref()); //                  ss
    let theirs = s.decrypt_and_hash(&first[at + 32 + TAG..])?;
    let answer = payload(&rs, &theirs);
    if answer.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(NoiseError::Size(answer.len()));
    }
    let e_pub = public_of(ephemeral);
    s.mix_hash(&e_pub); //                                   <- e
    s.mix_key(dh(ephemeral, &re)?.as_ref()); //              ee
    let (ct, ss) = kem_encapsulate(&ek, kem_m);
    let mut reply = Vec::with_capacity(ANSWER_LEAST + answer.len());
    reply.extend_from_slice(&e_pub);
    reply.extend(s.encrypt_and_hash(&ct)?); //               ekem1
    s.mix_key(ss.as_ref());
    drop(ss);
    s.mix_key(dh(ephemeral, &rs)?.as_ref()); //              se
    reply.extend(s.encrypt_and_hash(&answer)?);
    write_frame(conn, &reply).map_err(NoiseError::Io)?;
    let (recv, send) = s.split();
    Ok((Session { send, recv, hash: s.h, remote: rs }, theirs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::os::unix::net::UnixStream;

    const PROLOGUE: &[u8] = b"test-prologue";

    fn pair() -> (UnixStream, UnixStream) {
        UnixStream::pair().unwrap()
    }

    #[test]
    fn both_ends_agree_and_each_knows_the_other() {
        let (agent, controller) = (generate(), generate());
        let controller_pub = public_of(&controller);
        let agent_pub = public_of(&agent);
        let (mut a, mut b) = pair();
        let server = std::thread::spawn(move || {
            let (mut session, got) = respond(&mut b, PROLOGUE, &controller, |k| *k == agent_pub, |_, p| [p, b" back"].concat()).unwrap();
            assert_eq!(&got[..], b"hello");
            assert_eq!(session.remote, agent_pub, "the responder learns the initiator from its key");
            let frame = session.read(&mut b, 100).unwrap();
            session.write(&mut b, &[&frame[..], b"!"].concat()).unwrap();
            session.hash
        });
        let (mut session, answer) = initiate(&mut a, PROLOGUE, &agent, &controller_pub, b"hello").unwrap();
        assert_eq!(&answer[..], b"hello back");
        session.write(&mut a, b"ping").unwrap();
        assert_eq!(&session.read(&mut a, 100).unwrap()[..], b"ping!");
        assert_eq!(session.hash, server.join().unwrap(), "the same handshake hash on both ends");
    }

    #[test]
    fn a_key_not_admitted_ends_the_handshake_before_the_reply() {
        let (agent, controller) = (generate(), generate());
        let controller_pub = public_of(&controller);
        let (mut a, mut b) = pair();
        let server = std::thread::spawn(move || respond(&mut b, PROLOGUE, &controller, |_| false, |_, _| Vec::new()).err());
        assert!(initiate(&mut a, PROLOGUE, &agent, &controller_pub, b"").is_err(), "no reply comes");
        assert!(matches!(server.join().unwrap(), Some(NoiseError::Refused)));
    }

    #[test]
    fn a_controller_that_is_not_the_pinned_one_cannot_answer() {
        let (agent, controller, other) = (generate(), generate(), generate());
        let pinned = public_of(&controller);
        let (mut a, mut b) = pair();
        // whoever sits at the address holds another key: it cannot even read who the agent is
        let server = std::thread::spawn(move || respond(&mut b, PROLOGUE, &other, |_| true, |_, _| Vec::new()).err());
        assert!(initiate(&mut a, PROLOGUE, &agent, &pinned, b"").is_err());
        assert!(matches!(server.join().unwrap(), Some(NoiseError::Bad(_))));
    }

    #[test]
    fn another_prologue_does_not_meet() {
        let (agent, controller) = (generate(), generate());
        let pinned = public_of(&controller);
        let (mut a, mut b) = pair();
        let server = std::thread::spawn(move || respond(&mut b, b"other", &controller, |_| true, |_, _| Vec::new()).err());
        assert!(initiate(&mut a, PROLOGUE, &agent, &pinned, b"").is_err());
        assert!(server.join().unwrap().is_some());
    }

    #[test]
    fn a_frame_changed_replayed_or_reordered_does_not_open() {
        let (agent, controller) = (generate(), generate());
        let controller_pub = public_of(&controller);
        let (mut a, mut b) = pair();
        let server = std::thread::spawn(move || respond(&mut b, PROLOGUE, &controller, |_| true, |_, _| Vec::new()).unwrap().0);
        let (mut mine, _) = initiate(&mut a, PROLOGUE, &agent, &controller_pub, b"").unwrap();
        let mut theirs = server.join().unwrap();
        let one = mine.send.seal(b"one").unwrap();
        let two = mine.send.seal(b"two").unwrap();
        assert!(theirs.recv.open(&two).is_err(), "out of order");
        let mut theirs2 = theirs; // the count moved on: the same frame cannot be opened again either
        assert!(theirs2.recv.open(&one).is_err());
        let mut changed = one.clone();
        changed[0] ^= 1;
        assert!(theirs2.recv.open(&changed).is_err());
    }

    #[test]
    fn a_small_order_point_is_refused() {
        let secret = generate();
        assert!(dh(&secret, &[0u8; 32]).is_err());
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(dh(&secret, &one).is_err());
    }

    #[test]
    fn a_handshake_frame_of_the_wrong_size_is_refused_unread() {
        let controller = generate();
        let (mut a, mut b) = pair();
        write_frame(&mut a, &[0u8; 10]).unwrap();
        assert!(matches!(respond(&mut b, PROLOGUE, &controller, |_| true, |_, _| Vec::new()), Err(NoiseError::Size(10))));
    }

    #[test]
    fn a_long_protocol_name_is_hashed_and_a_short_one_padded() {
        assert!(PROTOCOL_NAME.len() > 32);
        let want: [u8; 32] = Sha256::digest(b"Noise_IKhfs_25519+MLKEM1024_AESGCM_SHA256").into();
        assert_eq!(initial_hash(PROTOCOL_NAME), want);
        let mut short = [0u8; 32];
        short[..28].copy_from_slice(b"Noise_IK_25519_AESGCM_SHA256");
        assert_eq!(initial_hash(b"Noise_IK_25519_AESGCM_SHA256"), short);
        let exactly = [b'x'; 32];
        assert_eq!(initial_hash(&exactly), exactly, "32 bytes is padded with nothing, not hashed");
    }

    /// A stream that hands out what it was given to read, and keeps what is written to it.
    struct Tape(Vec<u8>, Cursor<Vec<u8>>);
    impl Tape {
        fn reading(frame: Option<&[u8]>) -> Tape {
            let mut input = Vec::new();
            if let Some(f) = frame {
                write_frame(&mut input, f).unwrap();
            }
            Tape(Vec::new(), Cursor::new(input))
        }
        fn written(&self) -> Vec<u8> {
            self.0[4..].to_vec()
        }
    }
    impl Read for Tape {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.1.read(buf)
        }
    }
    impl Write for Tape {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn unhex(text: &str) -> Vec<u8> {
        (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
    }

    const VECTOR_PROLOGUE: &[u8] = b"storageforge-agent-tunnel-v2";
    const I_STATIC: [u8; 32] = [1; 32];
    const R_STATIC: [u8; 32] = [2; 32];
    const I_EPHEMERAL: [u8; 32] = [3; 32];
    const R_EPHEMERAL: [u8; 32] = [4; 32];
    const M: [u8; 32] = [6; 32];
    const I_PAYLOAD: &[u8] = b"hello";
    const R_PAYLOAD: &[u8] = b"{\"last_counter\":0}";
    const I_FRAME: &[u8] = b"the first transport frame, agent to controller";
    const R_FRAME: &[u8] = b"the first transport frame, controller to agent";

    fn seed() -> [u8; 64] {
        std::array::from_fn(|i| i as u8)
    }

    /// The whole handshake with every random value fixed: both messages, the hash, and the first transport frame each way.
    fn fixed(seed: &[u8; 64], m: &[u8; 32]) -> Vec<(&'static str, Vec<u8>)> {
        let mut first = Tape::reading(None);
        assert!(initiate_with(&mut first, VECTOR_PROLOGUE, &I_STATIC, &public_of(&R_STATIC), I_PAYLOAD, &I_EPHEMERAL, seed).is_err(), "no answer on the tape yet");
        let msg1 = first.written();
        let mut answer = Tape::reading(Some(&msg1));
        let (mut responder, got) = respond_with(&mut answer, VECTOR_PROLOGUE, &R_STATIC, |k| *k == public_of(&I_STATIC), |_, _| R_PAYLOAD.to_vec(), &R_EPHEMERAL, m).unwrap();
        assert_eq!(&got[..], I_PAYLOAD);
        let msg2 = answer.written();
        let mut done = Tape::reading(Some(&msg2));
        let (mut initiator, theirs) = initiate_with(&mut done, VECTOR_PROLOGUE, &I_STATIC, &public_of(&R_STATIC), I_PAYLOAD, &I_EPHEMERAL, seed).unwrap();
        assert_eq!(&theirs[..], R_PAYLOAD);
        assert_eq!(done.written(), msg1, "the same first message again");
        assert_eq!(initiator.hash, responder.hash);
        let i_frame = initiator.send.seal(I_FRAME).unwrap();
        let r_frame = responder.send.seal(R_FRAME).unwrap();
        assert_eq!(&responder.recv.open(&i_frame).unwrap()[..], I_FRAME);
        assert_eq!(&initiator.recv.open(&r_frame).unwrap()[..], R_FRAME);
        vec![
            ("protocol", PROTOCOL_NAME.to_vec()),
            ("prologue", VECTOR_PROLOGUE.to_vec()),
            ("initiator_static", I_STATIC.to_vec()),
            ("responder_static", R_STATIC.to_vec()),
            ("initiator_ephemeral", I_EPHEMERAL.to_vec()),
            ("responder_ephemeral", R_EPHEMERAL.to_vec()),
            ("kem_seed", seed.to_vec()),
            ("kem_m", m.to_vec()),
            ("initiator_payload", I_PAYLOAD.to_vec()),
            ("responder_payload", R_PAYLOAD.to_vec()),
            ("message_1", msg1),
            ("message_2", msg2),
            ("handshake_hash", initiator.hash.to_vec()),
            ("initiator_to_responder_key", initiator.send.key.to_vec()),
            ("responder_to_initiator_key", initiator.recv.key.to_vec()),
            ("initiator_frame_plain", I_FRAME.to_vec()),
            ("initiator_frame", i_frame),
            ("responder_frame_plain", R_FRAME.to_vec()),
            ("responder_frame", r_frame),
        ]
    }

    /// The vector file: what tests/test_agent_tunnel.py and tests/test_wave_pqnoise.py replay in Python. SF_WRITE_VECTORS=1 writes it
    /// again from this code; otherwise every line must match byte for byte.
    #[test]
    fn fixed_values_give_the_vector_byte_for_byte() {
        let got = fixed(&seed(), &M);
        let text: String = std::iter::once(format!("# {} test vector, written by wire/src/noise.rs (fixed_values_give_the_vector_byte_for_byte). name hex\n", String::from_utf8_lossy(PROTOCOL_NAME)))
            .chain(got.iter().map(|(k, v)| format!("{k} {}\n", hex(v))))
            .collect();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/noise_ikhfs_vector.txt");
        if std::env::var_os("SF_WRITE_VECTORS").is_some() {
            std::fs::write(&path, &text).unwrap();
        }
        let want = include_str!("noise_ikhfs_vector.txt");
        for (k, v) in &got {
            let line = want.lines().find(|l| l.split(' ').next() == Some(k)).unwrap_or_else(|| panic!("{k} is not in the vector file"));
            assert_eq!(unhex(line.split(' ').nth(1).unwrap()), *v, "{k}");
        }
        let sizes: Vec<usize> = got.iter().filter(|(k, _)| k.starts_with("message_")).map(|(_, v)| v.len()).collect();
        assert_eq!(sizes, vec![32 + 1584 + 48 + I_PAYLOAD.len() + TAG, 32 + 1584 + R_PAYLOAD.len() + TAG]);
    }

    #[test]
    fn the_kem_secret_is_mixed_into_the_keys() {
        let one = fixed(&seed(), &M);
        let other_m = fixed(&seed(), &[7; 32]);
        let mut other_seed = seed();
        other_seed[0] ^= 1;
        let other_seed = fixed(&other_seed, &M);
        let key = |v: &Vec<(&str, Vec<u8>)>, name: &str| v.iter().find(|(k, _)| *k == name).unwrap().1.clone();
        for name in ["handshake_hash", "initiator_to_responder_key", "responder_to_initiator_key", "initiator_frame"] {
            assert_ne!(key(&one, name), key(&other_m, name), "another encapsulation, the same X25519 keys: {name} differs");
            assert_ne!(key(&one, name), key(&other_seed, name), "another ML-KEM key, the same X25519 keys: {name} differs");
        }
        // the initiator's message is the same with the same seed: only the answer, which carries the ciphertext, differs
        assert_eq!(key(&one, "message_1"), key(&other_m, "message_1"));
        assert_ne!(key(&one, "message_2"), key(&other_m, "message_2"));
    }

    fn first_message() -> Vec<u8> {
        let mut first = Tape::reading(None);
        let _ = initiate_with(&mut first, PROLOGUE, &I_STATIC, &public_of(&R_STATIC), b"", &I_EPHEMERAL, &seed());
        first.written()
    }

    fn respond_to(msg1: &[u8]) -> Result<(Session, Zeroizing<Vec<u8>>), NoiseError> {
        respond(&mut Tape::reading(Some(msg1)), PROLOGUE, &R_STATIC, |_| true, |_, _| Vec::new())
    }

    /// A first message built by hand step by step, with `ek` sent as the ML-KEM key whatever it is: so that a key that is not
    /// valid can still be sealed properly, and the responder's own check of it is what is tested.
    fn first_message_carrying(ek: &[u8]) -> Vec<u8> {
        let mut s = Symmetric::new(PROLOGUE);
        s.mix_hash(&public_of(&R_STATIC));
        let e = public_of(&I_EPHEMERAL);
        let mut out = e.to_vec();
        s.mix_hash(&e);
        s.mix_key(dh(&I_EPHEMERAL, &public_of(&R_STATIC)).unwrap().as_ref());
        out.extend(s.encrypt_and_hash(ek).unwrap());
        out.extend(s.encrypt_and_hash(&public_of(&I_STATIC)).unwrap());
        s.mix_key(dh(&I_STATIC, &public_of(&R_STATIC)).unwrap().as_ref());
        out.extend(s.encrypt_and_hash(b"").unwrap());
        out
    }

    #[test]
    fn e1_goes_sealed_after_es() {
        let msg1 = first_message();
        let (_, ek) = kem_pair(&seed());
        assert_eq!(msg1.len(), FIRST_LEAST);
        assert_eq!(msg1, first_message_carrying(&ek), "the hand-built e, es, e1, s, ss message is the one sent");
        assert!(!msg1.windows(64).any(|w| w == &ek[..64]), "the ML-KEM key is not in clear anywhere in the message");
    }

    #[test]
    fn a_first_message_with_a_changed_kem_key_is_refused() {
        assert!(respond_to(&first_message()).is_ok());
        // a coefficient of q or more, sealed properly: the first 12 bits of the key set to 4095, which FIPS 203's check refuses
        let (_, mut ek) = kem_pair(&seed());
        ek[0] = 0xff;
        ek[1] |= 0x0f;
        assert!(matches!(respond_to(&first_message_carrying(&ek)), Err(NoiseError::Bad("an ML-KEM key that is not valid"))));
        // a sealed key changed on the way: it does not open
        let mut changed = first_message();
        changed[32 + 100] ^= 0x01;
        assert!(matches!(respond_to(&changed), Err(NoiseError::Bad(_))));
        // its tag changed: the same
        let mut tag = first_message();
        tag[32 + KEM_PUBLIC + TAG - 1] ^= 0x80;
        assert!(matches!(respond_to(&tag), Err(NoiseError::Bad(_))));
    }

    #[test]
    fn a_first_message_cut_short_or_too_long_or_from_before_is_refused() {
        let msg1 = first_message();
        assert!(matches!(respond_to(&msg1[..msg1.len() - 1]), Err(NoiseError::Size(_))), "one byte short of the least");
        let long = [&msg1[..], &vec![0u8; MAX_HANDSHAKE_PAYLOAD + 1]].concat();
        assert!(matches!(respond_to(&long), Err(NoiseError::Size(_))));
        // the length says more than comes: the stream ends, an error and no hang
        let mut cut = Vec::new();
        write_frame(&mut cut, &msg1).unwrap();
        cut.truncate(cut.len() - 10);
        assert!(matches!(respond(&mut Tape(Vec::new(), Cursor::new(cut)), PROLOGUE, &R_STATIC, |_| true, |_, _| Vec::new()), Err(NoiseError::Io(_))));
        // the classical Noise IK first message of an agent from before this tunnel: 32 + 48 + 16 bytes, refused for its size
        let mut old = Vec::with_capacity(96);
        old.extend_from_slice(&public_of(&I_EPHEMERAL));
        old.extend_from_slice(&[0x5a; 64]);
        assert!(matches!(respond_to(&old), Err(NoiseError::Size(96))));
        // and an old message padded out to the new size does not open
        let padded = [&old[..], &vec![0u8; FIRST_LEAST - 96]].concat();
        assert!(matches!(respond_to(&padded), Err(NoiseError::Bad(_))));
    }

    #[test]
    fn an_answer_with_a_changed_ciphertext_cut_short_or_too_long_is_refused() {
        let msg1 = first_message();
        let mut answer = Tape::reading(Some(&msg1));
        respond_with(&mut answer, PROLOGUE, &R_STATIC, |_| true, |_, _| Vec::new(), &R_EPHEMERAL, &M).unwrap();
        let msg2 = answer.written();
        let finish = |reply: &[u8]| initiate_with(&mut Tape::reading(Some(reply)), PROLOGUE, &I_STATIC, &public_of(&R_STATIC), b"", &I_EPHEMERAL, &seed());
        assert!(finish(&msg2).is_ok());
        let mut changed = msg2.clone();
        changed[32 + 7] ^= 0x01;
        assert!(matches!(finish(&changed), Err(NoiseError::Bad(_))));
        assert!(matches!(finish(&msg2[..msg2.len() - 1]), Err(NoiseError::Size(_))));
        assert!(matches!(finish(&[&msg2[..], &vec![0u8; MAX_HANDSHAKE_PAYLOAD + 1]].concat()), Err(NoiseError::Size(_))));
    }

    /// A responder that seals a ciphertext properly but encapsulates to another key than the initiator's: the AEAD around the
    /// ciphertext opens, the KEM's implicit rejection gives the initiator another secret, and the rest does not open.
    #[test]
    fn a_ciphertext_for_another_kem_key_gives_another_secret_and_is_refused() {
        let msg1 = first_message();
        let mut s = Symmetric::new(PROLOGUE);
        s.mix_hash(&public_of(&R_STATIC));
        let re: [u8; 32] = exact(&msg1);
        s.mix_hash(&re);
        s.mix_key(dh(&R_STATIC, &re).unwrap().as_ref());
        let at = 32 + KEM_PUBLIC + TAG;
        let _ = s.decrypt_and_hash(&msg1[32..at]).unwrap();
        let rs: [u8; 32] = exact(&s.decrypt_and_hash(&msg1[at..at + 48]).unwrap());
        s.mix_key(dh(&R_STATIC, &rs).unwrap().as_ref());
        let _ = s.decrypt_and_hash(&msg1[at + 48..]).unwrap();
        s.mix_hash(&public_of(&R_EPHEMERAL));
        s.mix_key(dh(&R_EPHEMERAL, &re).unwrap().as_ref());
        let (_, other) = kem_pair(&[9; 64]);
        let (ct, ss) = kem_encapsulate(&kem_key(&other).unwrap(), &M);
        let mut reply = public_of(&R_EPHEMERAL).to_vec();
        reply.extend(s.encrypt_and_hash(&ct).unwrap());
        s.mix_key(ss.as_ref());
        s.mix_key(dh(&R_EPHEMERAL, &rs).unwrap().as_ref());
        reply.extend(s.encrypt_and_hash(b"").unwrap());
        let got = initiate_with(&mut Tape::reading(Some(&reply)), PROLOGUE, &I_STATIC, &public_of(&R_STATIC), b"", &I_EPHEMERAL, &seed());
        assert!(matches!(got, Err(NoiseError::Bad(_))));
    }

    #[test]
    fn rust_and_python_kem_seeds_agree_on_the_key() {
        // MLKEM1024PrivateKey.from_seed_bytes(bytes(range(64))) in Python gives this key too: tests/test_wave_pqnoise.py checks it
        let (_, ek) = kem_pair(&seed());
        assert_eq!(ek.len(), KEM_PUBLIC);
        assert!(kem_key(&ek).is_ok());
    }
}
