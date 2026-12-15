use iced_crypto::{
    generate_secure_pin, sanitize_relative_path, validate_credential, ClientConfirm, ClientHello,
    CredentialKind, FileManifest, FrameType, HandshakeContext, HostHandshake, ReceiverHandshake,
    ServerHello, TransferSession,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn wasm_validate_credential(value: &str, is_pin: bool) -> Result<String, JsValue> {
    let kind = if is_pin {
        CredentialKind::Pin
    } else {
        CredentialKind::Password
    };
    validate_credential(value, kind)
        .map(|strength| format!("{strength:?}").to_ascii_lowercase())
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn wasm_generate_secure_pin(digits: usize) -> String {
    generate_secure_pin(digits)
}

#[wasm_bindgen]
pub fn wasm_sanitize_path(path: &str) -> Result<String, JsValue> {
    sanitize_relative_path(path).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub fn wasm_validate_manifest_json(json: &str) -> Result<(), JsValue> {
    let manifest: FileManifest = serde_json::from_str(json)
        .map_err(|e| JsValue::from_str(&format!("Invalid manifest JSON: {e}")))?;
    manifest
        .validate()
        .map_err(|e| JsValue::from_str(&e.to_string()))
}

#[wasm_bindgen]
pub struct WasmTransferSession {
    inner: TransferSession,
}

#[wasm_bindgen]
impl WasmTransferSession {
    pub fn session_id_hex(&self) -> String {
        self.inner.session_id_hex()
    }

    pub fn sas_code(&self) -> String {
        self.inner.sas_code().to_string()
    }

    pub fn rekey_epoch(&self) -> u32 {
        self.inner.rekey_epoch()
    }

    pub fn tx_data_seq(&self) -> u64 {
        self.inner.tx_data_seq()
    }

    pub fn tx_control_seq(&self) -> u64 {
        self.inner.tx_control_seq()
    }

    pub fn seal_rekey_and_ratchet(&mut self) -> Result<Vec<u8>, JsValue> {
        let (wire, _epoch) = self
            .inner
            .seal_rekey_and_ratchet()
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(wire)
    }

    pub fn derive_lane(
        &mut self,
        lane_id: u16,
        incarnation: u32,
    ) -> Result<WasmTransferSession, JsValue> {
        let lane = self
            .inner
            .derive_lane(lane_id, incarnation)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmTransferSession { inner: lane })
    }

    pub fn seal_frame(
        &mut self,
        frame_type_u8: u8,
        file_id: u32,
        chunk_index: u64,
        flags: u16,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, JsValue> {
        let ft =
            FrameType::try_from(frame_type_u8).map_err(|e| JsValue::from_str(&e.to_string()))?;
        self.inner
            .seal_frame(ft, file_id, chunk_index, flags, plaintext)
            .map_err(|e| JsValue::from_str(&e.to_string()))
    }

    /// Zero-JSON fixed 23-byte binary header + plaintext:
    /// `[frame_type:u8][file_id:u32_be][seq:u64_be][chunk_index:u64_be][flags:u16_be][plaintext]`
    pub fn open_frame_binary(&mut self, wire: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (hdr, mut out) = self
            .inner
            .open_frame_with_prefix(wire, &[0; 23])
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        out[0] = hdr.frame_type as u8;
        out[1..5].copy_from_slice(&hdr.file_id.to_be_bytes());
        out[5..13].copy_from_slice(&hdr.seq.to_be_bytes());
        out[13..21].copy_from_slice(&hdr.chunk_index.to_be_bytes());
        out[21..23].copy_from_slice(&hdr.flags.to_be_bytes());
        Ok(out)
    }

    /// Returns a JSON header object + decrypted payload packed as:
    /// `[4-byte u32_be header_json_len][header_json][plaintext]`
    pub fn open_frame(&mut self, wire: &[u8]) -> Result<Vec<u8>, JsValue> {
        let (hdr, plaintext) = self
            .inner
            .open_frame(wire)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let hdr_json = serde_json::json!({
            "frame_type": hdr.frame_type as u8,
            "file_id": hdr.file_id,
            "seq": hdr.seq,
            "chunk_index": hdr.chunk_index,
            "flags": hdr.flags,
        })
        .to_string();
        let hdr_bytes = hdr_json.as_bytes();
        let mut out = Vec::with_capacity(4 + hdr_bytes.len() + plaintext.len());
        out.extend_from_slice(&(hdr_bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(hdr_bytes);
        out.extend_from_slice(&plaintext);
        Ok(out)
    }
}

#[wasm_bindgen]
pub struct WasmReceiverHandshake {
    inner: Option<ReceiverHandshake>,
    client_hello_json: String,
}

#[wasm_bindgen]
impl WasmReceiverHandshake {
    #[wasm_bindgen(constructor)]
    pub fn new(
        room_id: String,
        host_peer_id: String,
        receiver_peer_id: String,
        pin_or_password: &str,
    ) -> Result<WasmReceiverHandshake, JsValue> {
        let ctx = HandshakeContext {
            room_id,
            host_peer_id,
            receiver_peer_id,
        };
        let (hs, hello) = ReceiverHandshake::start(ctx, pin_or_password);
        let client_hello_json =
            serde_json::to_string(&hello).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self {
            inner: Some(hs),
            client_hello_json,
        })
    }

    pub fn client_hello_json(&self) -> String {
        self.client_hello_json.clone()
    }

    pub fn finish(&mut self, server_hello_json: &str) -> Result<WasmReceiverFinishResult, JsValue> {
        let hs = self
            .inner
            .take()
            .ok_or_else(|| JsValue::from_str("handshake already completed"))?;
        let sh: ServerHello = serde_json::from_str(server_hello_json)
            .map_err(|e| JsValue::from_str(&format!("invalid ServerHello: {e}")))?;
        let (confirm, session) = hs
            .finish(&sh)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let client_confirm_json =
            serde_json::to_string(&confirm).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmReceiverFinishResult {
            client_confirm_json,
            session: Some(WasmTransferSession { inner: session }),
        })
    }
}

#[wasm_bindgen]
pub struct WasmReceiverFinishResult {
    client_confirm_json: String,
    session: Option<WasmTransferSession>,
}

#[wasm_bindgen]
impl WasmReceiverFinishResult {
    pub fn client_confirm_json(&self) -> String {
        self.client_confirm_json.clone()
    }

    pub fn take_session(&mut self) -> Option<WasmTransferSession> {
        self.session.take()
    }
}

#[wasm_bindgen]
pub struct WasmHostHandshake {
    inner: Option<HostHandshake>,
    server_hello_json: String,
}

#[wasm_bindgen]
impl WasmHostHandshake {
    pub fn respond(
        room_id: String,
        host_peer_id: String,
        receiver_peer_id: String,
        pin_or_password: &str,
        client_hello_json: &str,
    ) -> Result<WasmHostHandshake, JsValue> {
        let ctx = HandshakeContext {
            room_id,
            host_peer_id,
            receiver_peer_id,
        };
        let ch: ClientHello = serde_json::from_str(client_hello_json)
            .map_err(|e| JsValue::from_str(&format!("invalid ClientHello: {e}")))?;
        let (hs, sh) = HostHandshake::respond(ctx, pin_or_password, &ch)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        let server_hello_json =
            serde_json::to_string(&sh).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self {
            inner: Some(hs),
            server_hello_json,
        })
    }

    pub fn server_hello_json(&self) -> String {
        self.server_hello_json.clone()
    }

    pub fn finish(&mut self, client_confirm_json: &str) -> Result<WasmTransferSession, JsValue> {
        let hs = self
            .inner
            .take()
            .ok_or_else(|| JsValue::from_str("handshake already completed"))?;
        let cc: ClientConfirm = serde_json::from_str(client_confirm_json)
            .map_err(|e| JsValue::from_str(&format!("invalid ClientConfirm: {e}")))?;
        let session = hs
            .finish(&cc)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(WasmTransferSession { inner: session })
    }
}

/// Incremental streaming SHA-256 hasher backed by the audited `sha2` crate for O(1)-RAM
/// partial-file prefix verification during secure PQ-rekeyed transfer resume.
#[wasm_bindgen]
pub struct WasmSha256 {
    hasher: Sha256,
}

#[wasm_bindgen]
impl WasmSha256 {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.hasher.update(data);
    }

    /// Non-destructive snapshot of the current digest (clones 108-byte state so streaming can continue).
    pub fn snapshot_hex(&self) -> String {
        hex::encode(self.hasher.clone().finalize())
    }

    pub fn reset(&mut self) {
        self.hasher = Sha256::new();
    }
}

impl Default for WasmSha256 {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes a session-bound, domain-separated SHA-256 proof binding a single-use
/// encrypted-channel resume ticket to the fresh post-quantum `session_id_hex`.
#[wasm_bindgen]
pub fn wasm_compute_resume_proof(ticket: &str, session_id_hex: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"iced.cloud/p2p-resume-proof/v1:");
    h.update(ticket.as_bytes());
    h.update(b":");
    h.update(session_id_hex.as_bytes());
    hex::encode(h.finalize())
}

/// Constant-time verification of a peer's session-bound resume proof.
#[wasm_bindgen]
pub fn wasm_verify_resume_proof(ticket: &str, session_id_hex: &str, candidate_hex: &str) -> bool {
    let expected = wasm_compute_resume_proof(ticket, session_id_hex);
    if expected.len() != candidate_hex.len() {
        return false;
    }
    expected.as_bytes().ct_eq(candidate_hex.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frame_layout_and_rekey_are_preserved() {
        let ctx = HandshakeContext {
            room_id: "test-room".into(),
            host_peer_id: "host".into(),
            receiver_peer_id: "receiver".into(),
        };
        let (receiver, hello) = ReceiverHandshake::start(ctx.clone(), "847291");
        let (host, response) = HostHandshake::respond(ctx, "847291", &hello).unwrap();
        let (confirm, inner) = receiver.finish(&response).unwrap();
        let mut host = host.finish(&confirm).unwrap();
        let mut receiver = WasmTransferSession { inner };

        let (rekey, epoch) = host.seal_rekey_and_ratchet().unwrap();
        let opened = receiver.open_frame_binary(&rekey).unwrap();
        assert_eq!(opened[0], FrameType::Rekey as u8);
        assert_eq!(opened[23..], epoch.to_be_bytes());

        let payload = b"post-rekey";
        let file_id = 0x1234_5678;
        let index = 0x0123_4567_89ab_cdef;
        let wire = host
            .seal_frame(FrameType::FileChunk, file_id, index, 1, payload)
            .unwrap();
        let opened = receiver.open_frame_binary(&wire).unwrap();
        assert_eq!(opened[0], FrameType::FileChunk as u8);
        assert_eq!(opened[1..5], file_id.to_be_bytes());
        assert_eq!(opened[5..13], 1_u64.to_be_bytes());
        assert_eq!(opened[13..21], index.to_be_bytes());
        assert_eq!(opened[21..23], 1_u16.to_be_bytes());
        assert_eq!(&opened[23..], payload);
    }
}
