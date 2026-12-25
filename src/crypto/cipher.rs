use crate::error::AegisError;
use chacha20poly1305::{aead::Aead, ChaCha20Poly1305, KeyInit, Nonce};
use rand::RngCore;

pub struct SecureChannel {
    cipher: ChaCha20Poly1305,
}

impl SecureChannel {
    pub fn new(key: &[u8; 32]) -> Self {
        Self { cipher: ChaCha20Poly1305::new(key.into()) }
    }

    pub fn encrypt(&self, pt: &[u8]) -> Result<Vec<u8>, AegisError> {
        let mut nb = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nb);
        let ct = self.cipher.encrypt(Nonce::from_slice(&nb), pt).map_err(|_| AegisError::CryptoFailure("AEAD fail".into()))?;
        let mut out = nb.to_vec();
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(&self, pkt: &[u8]) -> Result<Vec<u8>, AegisError> {
        if pkt.len() < 12 { return Err(AegisError::InvalidFrameSize); }
        self.cipher.decrypt(Nonce::from_slice(&pkt[..12]), &pkt[12..]).map_err(|_| AegisError::CryptoFailure("AEAD fail".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_aead_and_tamper() {
        let ch = SecureChannel::new(&[0x42u8; 32]);
        let mut enc = ch.encrypt(b"Top Secret").unwrap();
        assert_eq!(ch.decrypt(&enc).unwrap(), b"Top Secret");
        enc[15] ^= 0xFF;
        assert!(ch.decrypt(&enc).is_err());
    }
}
