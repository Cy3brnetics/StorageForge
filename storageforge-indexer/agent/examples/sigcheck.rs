//! The agent's signature check on its own, for the tests that make signatures in another language and for anyone checking a
//! release's signatures the way the agent will: `sigcheck SIGNERS NAMESPACE MESSAGE SIGNATURE`, where SIGNERS, MESSAGE and
//! SIGNATURE are files. It is no part of any image.
//!
//! Exit 0 and the ed25519 signer's name when the signature verifies (both halves, where SIGNERS pins an ML-DSA-87 key for the
//! namespace), 1 and the reason when the signers file or the signature is refused, 2 when a file cannot be read.

use std::io::Read;

use storageforge_agent::sig::{self, Signers};

/// A file's bytes, or exit 2 when it cannot be read. One over `most` bytes is refused, as the agent refuses it.
fn read(path: &str, most: u64) -> Vec<u8> {
    let mut out = Vec::new();
    match std::fs::File::open(path).and_then(|f| f.take(most + 1).read_to_end(&mut out)) {
        Ok(n) if n as u64 > most => {
            eprintln!("sigcheck: {path} is larger than the agent reads");
            std::process::exit(1);
        }
        Ok(_) => out,
        Err(e) => {
            eprintln!("sigcheck: {path}: {e}");
            std::process::exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [signers, namespace, message, signature] = args.as_slice() else {
        eprintln!("usage: sigcheck SIGNERS NAMESPACE MESSAGE SIGNATURE");
        std::process::exit(2);
    };
    let signers = match Signers::parse(&String::from_utf8_lossy(&read(signers, sig::MAX_SIGNERS as u64))) {
        Ok(s) => s,
        Err(why) => {
            eprintln!("sigcheck: signers: {why}");
            std::process::exit(1);
        }
    };
    let message = read(message, 1 << 30);
    // the agent reads a signature as text and refuses one over MAX_SIGNATURE; one a little over is read, to be refused by the check
    let signature = String::from_utf8_lossy(&read(signature, 2 * sig::MAX_SIGNATURE as u64)).into_owned();
    match sig::verify(&signers, namespace, &message, &signature) {
        Ok(signer) => println!("{}", signer.name),
        Err(why) => {
            eprintln!("sigcheck: {why}");
            std::process::exit(1);
        }
    }
}
