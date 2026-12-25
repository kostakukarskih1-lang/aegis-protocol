use blake3::Hasher;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionKey {
    pub encryption_key: [u8; 32],
    pub auth_key: [u8; 32],
}

impl SessionKey {
    pub fn derive_hybrid(local_secret: &StaticSecret, remote_public: &X25519Public, pq_shared_secret: &[u8; 32]) -> Self {
        let classical_shared = local_secret.diffie_hellman(*remote_public);
        let mut hasher = Hasher::new();
        hasher.update(b"AEGIS-2035-HYBRID-KDF-V1");
        hasher.update(classical_shared.as_bytes());
        hasher.update(pq_shared_secret);
        let mut out = [0u8; 64];
        let mut xof = hasher.finalize_xof(); xof.fill(&mut out);
        let mut encryption_key = [0u8; 32];
        let mut auth_key = [0u8; 32];
        encryption_key.copy_from_slice(&out[..32]);
        auth_key.copy_from_slice(&out[32..]);
        out.zeroize();
        Self { encryption_key, auth_key }
    }
}
