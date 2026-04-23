# Digital SCIF Wallet — Client-Side WASM

Post-quantum wallet client compiled to WebAssembly. All sensitive operations run in your browser — the server never sees your mnemonic, vault key, or signing keys.

## What runs client-side

- **Mnemonic generation** — 24 words from OS CSPRNG, SHA3-256 checksum
- **Vault key derivation** — SHAKE256(mnemonic + passphrase) → AES-256 key
- **Dilithium signing** — ML-DSA-65 (pure Rust, no C code)
- **Signature verification** — verify any Dilithium signature
- **Wallet ID computation** — SHA3-256 of three-family public keys
- **Zeroize** — clear all secrets from WASM memory

## What the server NEVER sees

- Your mnemonic (generated and displayed client-side only)
- Your vault encryption key (derived client-side only)
- Your biometric in plaintext (FHE-encrypted before leaving device)
- Your signing keys (generated on device, encrypted in vault)

## Usage

```javascript
import init, { WalletClient } from "./h33_wasm_wallet.js";

await init();
const wallet = new WalletClient();

// Generate 24-word mnemonic (display ONCE, never send to server)
const mnemonic = JSON.parse(wallet.generate_mnemonic());

// Derive vault encryption key
const vaultKeyHex = wallet.derive_vault_key("your-passphrase");

// Generate Dilithium keypair
const keys = JSON.parse(wallet.generate_dilithium_keypair());

// Sign a message
const sigHex = wallet.sign_dilithium(message, keys.secret_key);

// Verify
const valid = wallet.verify_dilithium(message, sigHex, keys.public_key);

// Clear all secrets from memory
wallet.zeroize();
```

## Build from source

```sh
cargo build --target wasm32-unknown-unknown --release
wasm-bindgen target/wasm32-unknown-unknown/release/h33_wasm_wallet.wasm --out-dir pkg --target web
```

## Custody Model

**This is NOT a seed-based wallet.** The mnemonic derives the vault encryption key ONLY — it does NOT derive or regenerate keys. Keys are generated with full-strength OS randomness (CSPRNG). Recovery requires encrypted vault + guardian Shamir shares.

## Security

Full security transparency: [h33.ai/digital-scif/security/](https://h33.ai/digital-scif/security/)

## License

MIT

---

H33.ai, Inc. — 144 patent claims pending
