//! The join password, which keeps strangers out of a network.
//!
//! Every connection between two nodes proves that both know it, so without it a node can
//! neither introduce itself nor store, fetch or delete anything. See [`Channel`].
//!
//! [`Channel`]: crate::network::channel::Channel

use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::box_::SecretKey;
use sodiumoxide::crypto::pwhash::argon2id13 as pwhash;
use sodiumoxide::crypto::secretbox;
use std::fs;
use std::path::Path;

pub const MIN_LEN: usize = 12;
const MAX_LEN: usize = 128;
/// Every node must get the same key from the same password without asking anyone, so
/// this cannot be random.
const SALT: pwhash::Salt = pwhash::Salt(*b"amny-network-v1\0");
/// Without letters and digits that look alike.
const ALPHABET: &[u8] = b"abcdefghjkmnpqrstuvwxyz23456789";

pub struct JoinPassword {
    text: String,
    key: [u8; 32],
}

impl JoinPassword {
    pub fn new(text: &str) -> Result<JoinPassword, String> {
        let text = text.trim();
        if text.len() < MIN_LEN || text.len() > MAX_LEN {
            return Err(format!("A join password has {} to {} characters", MIN_LEN, MAX_LEN));
        }
        // Keyboards differ in how they write other characters, even if they look the same.
        if !text.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
            return Err("Use only English letters, digits, spaces and ordinary symbols".to_string());
        }
        sodiumoxide::init().map_err(|_| "Failed to initialize crypto library".to_string())?;
        // Slow on purpose: whoever tries many passwords pays this for each of them.
        let mut key = [0u8; 32];
        pwhash::derive_key(&mut key, text.as_bytes(), &SALT, pwhash::OPSLIMIT_MODERATE, pwhash::MEMLIMIT_MODERATE)
            .map_err(|_| "Not enough memory to use a join password".to_string())?;
        Ok(JoinPassword { text: text.to_string(), key })
    }

    /// A password that nobody can guess: 20 random characters, about 99 bits.
    pub fn generate() -> String {
        let group = || (0..4).map(|_| *ALPHABET.choose(&mut OsRng).unwrap() as char).collect::<String>();
        (0..5).map(|_| group()).collect::<Vec<_>>().join("-")
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub(crate) fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Only the node's own key opens the file, and that is protected by the keystore password.
    fn file_key(secret: &SecretKey) -> secretbox::Key {
        let mut h = Sha256::new();
        h.update(b"amny-join-password-v1");
        h.update(secret.0);
        secretbox::Key(h.finalize().into())
    }

    pub fn save(&self, path: &Path, secret: &SecretKey) -> Result<(), String> {
        let nonce = secretbox::gen_nonce();
        let mut data = nonce.0.to_vec();
        data.extend(secretbox::seal(self.text.as_bytes(), &nonce, &Self::file_key(secret)));
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, data)
            .and_then(|_| fs::rename(&tmp, path))
            .map_err(|e| format!("Cannot save the join password: {}", e))
    }

    /// None if there is no join password. One that cannot be read is an error, because
    /// going on without it would let everyone in.
    pub fn load(path: &Path, secret: &SecretKey) -> Result<Option<JoinPassword>, String> {
        let data = match fs::read(path) {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("Cannot read {}: {}", path.display(), e)),
        };
        let text = data
            .split_at_checked(secretbox::NONCEBYTES)
            .and_then(|(nonce, sealed)| secretbox::open(sealed, &secretbox::Nonce::from_slice(nonce)?, &Self::file_key(secret)).ok())
            .and_then(|text| String::from_utf8(text).ok())
            .ok_or_else(|| format!(
                "The saved join password cannot be read. It is damaged, or belongs to an older key of yours.\n\
                 Delete {}, start AMNY again and enter the join password again.",
                path.display()
            ))?;
        JoinPassword::new(&text).map(Some)
    }
}
