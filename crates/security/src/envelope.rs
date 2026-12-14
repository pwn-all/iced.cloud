use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("encryption failed")]
    EncryptFailed,
    #[error("decryption failed")]
    DecryptFailed,
    #[error("invalid ciphertext layout")]
    InvalidLayout,
}

#[derive(Debug, Clone)]
pub struct EncryptedUrlEnvelope {
    pub destination_ciphertext: Vec<u8>,
    pub destination_nonce: Vec<u8>,
    pub wrapped_dek: Vec<u8>,
    pub wrapped_dek_nonce: Vec<u8>,
    pub kek_version: i16,
}

/// Envelope encryption for destination URLs at rest.
///
/// NOTE: Shortened URLs are encrypted at rest with an external KEK (separate from PostgreSQL),
/// NOT end-to-end encrypted, because the server must decrypt them upon policy-approved resolution.
pub struct EnvelopeCipher {
    master_kek: [u8; 32],
    kek_version: i16,
}

impl Drop for EnvelopeCipher {
    fn drop(&mut self) {
        self.master_kek.zeroize();
    }
}

impl EnvelopeCipher {
    pub fn new(master_kek: [u8; 32], kek_version: i16) -> Self {
        Self {
            master_kek,
            kek_version,
        }
    }

    pub fn encrypt_url(
        &self,
        link_id: &str,
        url: &str,
    ) -> Result<EncryptedUrlEnvelope, EnvelopeError> {
        let mut dek = [0u8; 32];
        let mut data_nonce_bytes = [0u8; 24];
        let mut wrap_nonce_bytes = [0u8; 24];
        getrandom::fill(&mut dek).map_err(|_| EnvelopeError::EncryptFailed)?;
        getrandom::fill(&mut data_nonce_bytes).map_err(|_| EnvelopeError::EncryptFailed)?;
        getrandom::fill(&mut wrap_nonce_bytes).map_err(|_| EnvelopeError::EncryptFailed)?;

        let data_aad = format!("iced.cloud/url-data/v1|{link_id}");
        let data_cipher = XChaCha20Poly1305::new((&dek).into());
        let destination_ciphertext = data_cipher
            .encrypt(
                &XNonce::from(data_nonce_bytes),
                Payload {
                    msg: url.as_bytes(),
                    aad: data_aad.as_bytes(),
                },
            )
            .map_err(|_| EnvelopeError::EncryptFailed)?;

        let wrap_aad = format!("iced.cloud/url-dek/v1|{link_id}|{}", self.kek_version);
        let kek_cipher = XChaCha20Poly1305::new((&self.master_kek).into());
        let wrapped_dek = kek_cipher
            .encrypt(
                &XNonce::from(wrap_nonce_bytes),
                Payload {
                    msg: &dek,
                    aad: wrap_aad.as_bytes(),
                },
            )
            .map_err(|_| EnvelopeError::EncryptFailed)?;

        dek.zeroize();

        Ok(EncryptedUrlEnvelope {
            destination_ciphertext,
            destination_nonce: data_nonce_bytes.to_vec(),
            wrapped_dek,
            wrapped_dek_nonce: wrap_nonce_bytes.to_vec(),
            kek_version: self.kek_version,
        })
    }

    pub fn decrypt_url(
        &self,
        link_id: &str,
        env: &EncryptedUrlEnvelope,
    ) -> Result<String, EnvelopeError> {
        let dest_nonce: [u8; 24] = env
            .destination_nonce
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::InvalidLayout)?;
        let wrap_nonce: [u8; 24] = env
            .wrapped_dek_nonce
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::InvalidLayout)?;

        let wrap_aad = format!("iced.cloud/url-dek/v1|{link_id}|{}", env.kek_version);
        let kek_cipher = XChaCha20Poly1305::new((&self.master_kek).into());
        let mut dek_vec = kek_cipher
            .decrypt(
                &XNonce::from(wrap_nonce),
                Payload {
                    msg: &env.wrapped_dek,
                    aad: wrap_aad.as_bytes(),
                },
            )
            .map_err(|_| EnvelopeError::DecryptFailed)?;

        if dek_vec.len() != 32 {
            dek_vec.zeroize();
            return Err(EnvelopeError::InvalidLayout);
        }

        let mut dek = [0u8; 32];
        dek.copy_from_slice(&dek_vec);
        dek_vec.zeroize();

        let data_aad = format!("iced.cloud/url-data/v1|{link_id}");
        let data_cipher = XChaCha20Poly1305::new((&dek).into());
        let plaintext = data_cipher
            .decrypt(
                &XNonce::from(dest_nonce),
                Payload {
                    msg: &env.destination_ciphertext,
                    aad: data_aad.as_bytes(),
                },
            )
            .map_err(|_| EnvelopeError::DecryptFailed)?;

        dek.zeroize();

        String::from_utf8(plaintext).map_err(|_| EnvelopeError::DecryptFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let cipher = EnvelopeCipher::new([0x42; 32], 1);
        let env = cipher
            .encrypt_url("ahJ2bG3", "https://example.com/secret?x=1")
            .unwrap();
        assert_ne!(
            env.destination_ciphertext,
            b"https://example.com/secret?x=1"
        );

        let decrypted = cipher.decrypt_url("ahJ2bG3", &env).unwrap();
        assert_eq!(decrypted, "https://example.com/secret?x=1");

        // Wrong link_id must fail AAD check
        assert!(cipher.decrypt_url("p4Xn8Ws", &env).is_err());

        // Wrong KEK must fail
        let wrong = EnvelopeCipher::new([0x99; 32], 1);
        assert!(wrong.decrypt_url("ahJ2bG3", &env).is_err());
    }
}
