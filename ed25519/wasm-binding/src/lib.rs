use ed25519_core::ffi;
use wasm_bindgen::prelude::wasm_bindgen;

/// Verify Ed25519 signatures one by one under strict ZIP-215 rules.
#[wasm_bindgen]
pub fn verify_ed25519(data: &[u8]) -> Vec<u8> {
    ffi::verify_ed25519(data)
}

/// Verify all Ed25519 signatures in a batch under strict ZIP-215 rules.
#[wasm_bindgen]
pub fn verify_ed25519_batch(data: &[u8]) -> bool {
    ffi::verify_ed25519_batch(data)
}
