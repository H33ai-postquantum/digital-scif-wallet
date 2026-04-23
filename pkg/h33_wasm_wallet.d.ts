/* tslint:disable */
/* eslint-disable */

export class WalletClient {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Compute wallet ID from three-family public keys.
     */
    compute_wallet_id(dilithium_pk: Uint8Array, falcon_pk: Uint8Array, sphincs_pk: Uint8Array): string;
    /**
     * Derive the vault encryption key from mnemonic + passphrase.
     *
     * Uses SHAKE256 (PQ-safe). Returns hex-encoded 32-byte AES key.
     * This key encrypts the vault. The server never sees it.
     */
    derive_vault_key(passphrase: string): string;
    /**
     * Generate a Dilithium keypair (for testing/demo).
     * Returns JSON: {"public_key": "hex...", "secret_key": "hex..."}
     */
    generate_dilithium_keypair(): string;
    /**
     * Generate a new 24-word mnemonic from OS CSPRNG.
     *
     * Returns JSON array of 24 words. Display ONCE. Never send to server.
     */
    generate_mnemonic(): string;
    /**
     * Create a new wallet client.
     */
    constructor();
    /**
     * Recover mnemonic from phrase. Validates SHA3-256 checksum.
     */
    recover_from_phrase(phrase: string): string;
    /**
     * SHA3-256 hash (utility).
     */
    sha3_256(data: Uint8Array): Uint8Array;
    /**
     * Sign a message with Dilithium (ML-DSA-65).
     * Returns hex-encoded signature.
     */
    sign_dilithium(message: Uint8Array, secret_key_hex: string): string;
    /**
     * Verify a Dilithium signature.
     */
    verify_dilithium(message: Uint8Array, signature_hex: string, public_key_hex: string): boolean;
    /**
     * Clear all sensitive data from memory.
     */
    zeroize(): void;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_walletclient_free: (a: number, b: number) => void;
    readonly walletclient_compute_wallet_id: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number];
    readonly walletclient_derive_vault_key: (a: number, b: number, c: number) => [number, number, number, number];
    readonly walletclient_generate_dilithium_keypair: (a: number) => [number, number, number, number];
    readonly walletclient_generate_mnemonic: (a: number) => [number, number, number, number];
    readonly walletclient_new: () => number;
    readonly walletclient_recover_from_phrase: (a: number, b: number, c: number) => [number, number, number, number];
    readonly walletclient_sha3_256: (a: number, b: number, c: number) => [number, number];
    readonly walletclient_sign_dilithium: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly walletclient_verify_dilithium: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number];
    readonly walletclient_zeroize: (a: number) => void;
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
