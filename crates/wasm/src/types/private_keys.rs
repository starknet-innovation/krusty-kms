//! Explicit JS accessors for writable private keys. Read directly from the
//! owned buffer. On assignment, validate the new text first, then wipe the
//! replaced allocation. Keep these bindings visible to the export scanner.

use super::{WasmKeypair, WasmNostrKeypair, WasmStarkXOnlyKeypair};
use crate::account::WasmBitcoinP2wpkhKeypair;
use js_sys::JsString;
use wasm_bindgen::prelude::*;

fn replace(key: &mut String, value: JsString) -> Result<(), JsValue> {
    let mut next = crate::secret_input::text(value)?;
    core::mem::swap(key, &mut next);
    Ok(())
}

#[wasm_bindgen]
impl WasmKeypair {
    /// Private key as hex. The caller owns the resulting JS string.
    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> JsString {
        JsString::from(self.private_key.as_str())
    }

    #[wasm_bindgen(setter)]
    pub fn set_private_key(&mut self, value: JsString) -> Result<(), JsValue> {
        replace(&mut self.private_key, value)
    }
}

#[wasm_bindgen]
impl WasmStarkXOnlyKeypair {
    /// Private key as hex. The caller owns the resulting JS string.
    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> JsString {
        JsString::from(self.private_key.as_str())
    }

    #[wasm_bindgen(setter)]
    pub fn set_private_key(&mut self, value: JsString) -> Result<(), JsValue> {
        replace(&mut self.private_key, value)
    }
}

#[wasm_bindgen]
impl WasmNostrKeypair {
    /// Private key as hex. The caller owns the resulting JS string.
    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> JsString {
        JsString::from(self.private_key.as_str())
    }

    #[wasm_bindgen(setter)]
    pub fn set_private_key(&mut self, value: JsString) -> Result<(), JsValue> {
        replace(&mut self.private_key, value)
    }
}

#[wasm_bindgen]
impl WasmBitcoinP2wpkhKeypair {
    /// Private key as hex. The caller owns the resulting JS string.
    #[wasm_bindgen(getter)]
    pub fn private_key(&self) -> JsString {
        JsString::from(self.private_key.as_str())
    }

    #[wasm_bindgen(setter)]
    pub fn set_private_key(&mut self, value: JsString) -> Result<(), JsValue> {
        replace(&mut self.private_key, value)
    }
}
