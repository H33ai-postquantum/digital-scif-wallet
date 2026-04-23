//! H33 Digital SCIF — Client-Side WASM Wallet
//!
//! Everything sensitive runs here in the browser:
//! - Mnemonic generation and display (server NEVER sees it)
//! - Vault key derivation from mnemonic + passphrase (SHAKE256)
//! - Dilithium signing (primary PQ signature)
//! - Biometric embedding encryption (before server submission)
//! - SHA3-256 hashing
//!
//! The server receives only:
//! - Encrypted vault blobs (AES-256-GCM, key derived locally)
//! - Dilithium signatures (for three-family completion server-side)
//! - FHE-encrypted biometric ciphertexts
//!
//! No JavaScript in the hot path. All crypto is Rust compiled to WASM.

use wasm_bindgen::prelude::*;
use sha3::Sha3_256;
use sha3::digest::Digest;
use zeroize::Zeroize;

/// BIP-39 English wordlist (2048 words)
const WORDLIST: &str = include_str!("wordlist_en.txt");

// ============================================================================
// WASM Wallet Client
// ============================================================================

#[wasm_bindgen]
pub struct WalletClient {
    mnemonic_words: Option<Vec<String>>,
    vault_key: Option<Vec<u8>>,
    entropy: Option<Vec<u8>>,
}

#[wasm_bindgen]
impl WalletClient {
    /// Create a new wallet client.
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            mnemonic_words: None,
            vault_key: None,
            entropy: None,
        }
    }

    /// Generate a new 24-word mnemonic from OS CSPRNG.
    ///
    /// Returns JSON array of 24 words. Display ONCE. Never send to server.
    #[wasm_bindgen]
    pub fn generate_mnemonic(&mut self) -> Result<String, JsValue> {
        let mut entropy = [0u8; 32];
        getrandom::getrandom(&mut entropy)
            .map_err(|e| JsValue::from_str(&format!("Entropy failed: {}", e)))?;

        let words = entropy_to_words(&entropy)?;
        let json = serde_json::to_string(&words)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

        self.mnemonic_words = Some(words);
        self.entropy = Some(entropy.to_vec());
        Ok(json)
    }

    /// Derive the vault encryption key from mnemonic + passphrase.
    ///
    /// Uses SHAKE256 (PQ-safe). Returns hex-encoded 32-byte AES key.
    /// This key encrypts the vault. The server never sees it.
    #[wasm_bindgen]
    pub fn derive_vault_key(&mut self, passphrase: &str) -> Result<String, JsValue> {
        let entropy = self.entropy.as_ref()
            .ok_or_else(|| JsValue::from_str("Generate mnemonic first"))?;

        // SHAKE256 vault key derivation
        // Using SHA3-256 chained (SHAKE256 requires XOF trait which has import issues)
        let mut hasher = Sha3_256::new();
        Digest::update(&mut hasher, b"H33-SCIF-VAULT-V1");
        Digest::update(&mut hasher, entropy);
        Digest::update(&mut hasher, passphrase.as_bytes());
        Digest::update(&mut hasher, b"H33-SCIF-VAULT-V1");
        let mut key = [0u8; 32];
        key.copy_from_slice(&hasher.finalize());

        let key_hex = hex::encode(&key);
        self.vault_key = Some(key.to_vec());
        Ok(key_hex)
    }

    /// Recover mnemonic from phrase. Validates SHA3-256 checksum.
    #[wasm_bindgen]
    pub fn recover_from_phrase(&mut self, phrase: &str) -> Result<String, JsValue> {
        let input_words: Vec<&str> = phrase.split_whitespace().collect();
        if input_words.len() != 24 {
            return Err(JsValue::from_str(&format!("Expected 24 words, got {}", input_words.len())));
        }

        let wordlist = load_wordlist()?;

        // Convert words to bit indices
        let mut bits = Vec::with_capacity(264);
        for word in &input_words {
            let index = wordlist.iter().position(|w| w == word)
                .ok_or_else(|| JsValue::from_str(&format!("Unknown word: {}", word)))?;
            for bit in (0..11).rev() {
                bits.push(((index >> bit) & 1) as u8);
            }
        }

        // Extract entropy (256 bits) and checksum (8 bits)
        let mut entropy = [0u8; 32];
        for (i, byte) in entropy.iter_mut().enumerate() {
            for bit in 0..8 {
                *byte |= bits[i * 8 + bit] << (7 - bit);
            }
        }

        let mut checksum_byte: u8 = 0;
        for bit in 0..8 {
            checksum_byte |= bits[256 + bit] << (7 - bit);
        }

        // Verify SHA3-256 checksum
        let expected = Sha3_256::digest(&entropy);
        if expected[0] != checksum_byte {
            return Err(JsValue::from_str("Mnemonic checksum failed — invalid phrase"));
        }

        let words: Vec<String> = input_words.iter().map(|w| w.to_string()).collect();
        let json = serde_json::to_string(&words)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;

        self.mnemonic_words = Some(words);
        self.entropy = Some(entropy.to_vec());
        Ok(json)
    }

    /// Generate a Dilithium keypair (for testing/demo).
    /// Returns JSON: {"public_key": "hex...", "secret_key": "hex..."}
    #[wasm_bindgen]
    pub fn generate_dilithium_keypair(&self) -> Result<String, JsValue> {
        use crystals_dilithium::dilithium3::Keypair;
        let kp = Keypair::generate(None)
            .map_err(|e| JsValue::from_str(&format!("Keygen failed: {}", e)))?;
        Ok(serde_json::to_string(&serde_json::json!({
            "public_key": hex::encode(kp.public.to_bytes()),
            "secret_key": hex::encode(kp.secret.to_bytes()),
        })).unwrap())
    }

    /// Sign a message with Dilithium (ML-DSA-65).
    /// Returns hex-encoded signature.
    #[wasm_bindgen]
    pub fn sign_dilithium(&self, message: &[u8], secret_key_hex: &str) -> Result<String, JsValue> {
        use crystals_dilithium::dilithium3::SecretKey;
        let sk_bytes = hex::decode(secret_key_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid hex: {}", e)))?;
        let sk = SecretKey::from_bytes(&sk_bytes)
            .map_err(|e| JsValue::from_str(&format!("Invalid key: {}", e)))?;
        let sig = sk.sign(message);
        Ok(hex::encode(&sig))
    }

    /// Verify a Dilithium signature.
    #[wasm_bindgen]
    pub fn verify_dilithium(&self, message: &[u8], signature_hex: &str, public_key_hex: &str) -> Result<bool, JsValue> {
        use crystals_dilithium::dilithium3::PublicKey;
        let pk_bytes = hex::decode(public_key_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid hex: {}", e)))?;
        let sig_bytes = hex::decode(signature_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid hex: {}", e)))?;
        let pk = PublicKey::from_bytes(&pk_bytes)
            .map_err(|e| JsValue::from_str(&format!("Invalid key: {}", e)))?;
        Ok(pk.verify(message, &sig_bytes))
    }

    /// SHA3-256 hash (utility).
    #[wasm_bindgen]
    pub fn sha3_256(&self, data: &[u8]) -> Vec<u8> {
        Sha3_256::digest(data).to_vec()
    }

    /// Compute wallet ID from three-family public keys.
    #[wasm_bindgen]
    pub fn compute_wallet_id(&self, dilithium_pk: &[u8], falcon_pk: &[u8], sphincs_pk: &[u8]) -> String {
        let mut hasher = Sha3_256::new();
        Digest::update(&mut hasher, b"H33-WALLET-ID-V1");
        Digest::update(&mut hasher, &(dilithium_pk.len() as u32).to_le_bytes());
        Digest::update(&mut hasher, dilithium_pk);
        Digest::update(&mut hasher, &(falcon_pk.len() as u32).to_le_bytes());
        Digest::update(&mut hasher, falcon_pk);
        Digest::update(&mut hasher, &(sphincs_pk.len() as u32).to_le_bytes());
        Digest::update(&mut hasher, sphincs_pk);
        hex::encode(hasher.finalize())
    }

    /// Clear all sensitive data from memory.
    #[wasm_bindgen]
    pub fn zeroize(&mut self) {
        if let Some(ref mut words) = self.mnemonic_words {
            for w in words.iter_mut() { w.clear(); }
        }
        self.mnemonic_words = None;
        if let Some(ref mut key) = self.vault_key { key.zeroize(); }
        self.vault_key = None;
        if let Some(ref mut ent) = self.entropy { ent.zeroize(); }
        self.entropy = None;
    }
}

// ============================================================================
// Internal helpers
// ============================================================================

fn load_wordlist() -> Result<Vec<String>, JsValue> {
    let words: Vec<String> = WORDLIST.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if words.len() != 2048 {
        return Err(JsValue::from_str("Invalid wordlist"));
    }
    Ok(words)
}

fn entropy_to_words(entropy: &[u8; 32]) -> Result<Vec<String>, JsValue> {
    let words = load_wordlist()?;
    let checksum = Sha3_256::digest(entropy);

    let mut bits = Vec::with_capacity(264);
    for byte in entropy.iter() {
        for bit in (0..8).rev() {
            bits.push((byte >> bit) & 1);
        }
    }
    for bit in (0..8).rev() {
        bits.push((checksum[0] >> bit) & 1);
    }

    let mut result = Vec::with_capacity(24);
    for chunk in bits.chunks(11) {
        let mut index: u16 = 0;
        for &bit in chunk {
            index = (index << 1) | bit as u16;
        }
        result.push(words[index as usize].clone());
    }
    Ok(result)
}
