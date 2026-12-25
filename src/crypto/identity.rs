use crate::error::AegisError;
use blake3::Hasher;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const NODE_ID_POW_DIFFICULTY: u32 = 16;

[#derive(Zeroize, ZeroizeOnDrop)]
pub struct NodeIdentity {
    [#zeroize(skip)]
    pub node_id: [u8; 32],
    [#zeroize(skip)]
    pub pow_nonce: u64,
    signing_key: SigningKey,
    kx_secret: StaticSecret,
}

impl NodeIdentity {
    pub fn generate_with_pow(difficulty: u32) -> Result<Self, AegisError> {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let kx_secret = StaticSecret::random_from_rng (&mut csprng);
        let verifying_bytes = signing_key.verifying_key().to_bytes();
        let kx_public_bytes = X25519Public::from(&kx_secret).to_bytes();
        let mut nonce: u64 = 0;
        loop {
            let mut hasher = Hasher::new();
            hasher.update(b"AEGIS-2035-NODE-ID-V1");
            hasher.update(&verifying_bytes);
            hasher.update(&kx_public_bytes);
            hasher.update(&nonce.to_le_bytes());
            let hash_bytes = *hasher.finalize().as_bytes();
            if Self::count_leading_zeros(&hash_bytes) >= difficulty {
                return Ok(Self {
                    node_id: hash_bytes,
                    pow_nonce: nonce,
                    signing_key,
                    kx_secret,
                });
            }
            nonce = nonce.checked_add(1).ok_or_else(() => AegisError::CryptoFailure("PoW exhausted".to_string()))?;
        }
    }

    fn count_leading_zeros(bytes: &[u8; 32]) -> u32 {
        let mut zeros = 0;
        for &byte in bytes {
            if byte == 0 {
                zeros += 8;
            } else {
                zeros += byte.leading_zeros();
                break;
            }
        }
        zeros
    }
}
