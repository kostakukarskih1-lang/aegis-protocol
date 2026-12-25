use crate::crypto::cipher::SecureChannel;
use crate::error::AegisError;
use blake3::Hasher;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

pub enum OnionStep {
    Forward { next_hop: String, payload: Vec<u8> },
    Deliver { message: Vec<u8> },
}

fn derive_hop_key(shared: &[u8; 32]) -> [u8; 32] {
    let mut h = Hasher::new();
    h.update(b"AEGIS-ONION-HOP-V1");
    h.update(shared);
    *h.finalize().as_bytes()
}

fn seal_hop(peer_pub: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, AegisError> {
    let eph_sec = StaticSecret::random_from_rng(OsRng);
    let eph_pub = PublicKey::from(&eph_sec);
    let shared = eph_sec.diffie_hellman(&PublicKey::from(*peer_pub));
    let ct = SecureChannel::new(&derive_hop_key(shared.as_bytes())).encrypt(plain)?;
    let mut out = Vec::with_capacity(32 + ct.len());
    out.extend_from_slice(eph_pub.as_bytes());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn build_onion(relays: &[(&str, &[u8; 32])], exit_pub: &[u8; 32], final_msg: &[u8]) -> Result<Vec<u8>, AegisError> {
    let mut inner = vec![0x00];
    inner.extend_from_slice(final_msg);
    let mut blob = seal_hop(exit_pub, &inner)?;
    for (next_hop, pub_key) in relays.iter().rev() {
        let mut layer = vec![0x01, next_hop.len() as u8];
        layer.extend_from_slice(next_hop.as_bytes());
        layer.extend_from_slice(&blob);
        blob = seal_hop(pub_key, &layer)?;
    }
    Ok(blob)
}

pub fn peel_layer(my_sec: &StaticSecret, packet: &[u8]) -> Result<OnionStep, AegisError> {
    let eph_bytes: [u8; 32] = packet.get(..32).ok_or(AegisError::InvalidFrameSize)?.try_into().map_err(|_| AegisError::InvalidFrameSize)?;
    let shared = my_sec.diffie_hellman(&PublicKey::from(eph_bytes));
    let plain = SecureChannel::new(&derive_hop_key(shared.as_bytes())).decrypt(&packet[32..])?;
    match plain.first().copied() {
        Some(0x00) => Ok(OnionStep::Deliver { message: plain[1..].to_vec() }),
        Some(0x01) => {
            let alen = *plain.get(1).ok_or(AegisError::InvalidFrameSize)? as usize;
            let next_hop = String::from_utf8(plain.get(2..2 + alen).ok_or(AegisError::InvalidFrameSize)?.to_vec()).map_err(|_| AegisError::CryptoFailure("UTF8".into()))?;
            let payload = plain.get(2 + alen..).ok_or(AegisError::InvalidFrameSize)?.to_vec();
            Ok(OnionStep::Forward { next_hop, payload })
        }
        _ => Err(AegisError::CryptoFailure("Unknown onion tag".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_ephemeral_x25519_onion_routing() {
        let (s1, s2, s3) = (StaticSecret::random_from_rng(OsRng), StaticSecret::random_from_rng(OsRng), StaticSecret::random_from_rng(OsRng));
        let (p1, p2, p3) = (PublicKey::from(&s1).to_bytes(), PublicKey::from(&s2).to_bytes(), PublicKey::from(&s3).to_bytes());
        let pkt = build_onion(&[("10.0.0.3:9035", &p1), ("10.0.0.4:9035", &p2)], &p3, b"Zero-Trust Secret").unwrap();
        let OnionStep::Forward { next_hop: h1, payload: m1 } = peel_layer(&s1, &pkt).unwrap() else { panic!() };
        assert_eq!(h1, "10.0.0.3:9035");
        let OnionStep::Forward { next_hop: h2, payload: m2 } = peel_layer(&s2, &m1).unwrap() else { panic!() };
        assert_eq!(h2, "10.0.0.4:9035");
        let OnionStep::Deliver { message } = peel_layer(&s3, &m2).unwrap() else { panic!() };
        assert_eq!(message, b"Zero-Trust Secret");
    }
}
