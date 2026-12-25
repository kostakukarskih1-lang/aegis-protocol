use crate::crypto::cipher::SecureChannel;
use crate::error::AegisError;

pub enum OnionStep {
    Forward { next_hop: String, payload: Vec<u8> },
    Deliver { message: Vec<u8> },
}

pub fn build_onion(hops: &[(&str, &[u8; 32])], final_msg: &[u8]) -> Result<Vec<u8>, AegisError> {
    let mut blob = Vec::with_capacity(1 + final_msg.len());
    blob.push(0x00);
    blob.extend_from_slice(final_msg);
    for (addr, key) in hops.iter().rev() {
        let ch = SecureChannel::new(key);
        let mut layer = Vec::with_capacity(2 + addr.len() + blob.len());
        layer.push(0x01);
        layer.push(addr.len() as u8);
        layer.extend_from_slice(addr.as_bytes());
        layer.extend_from_slice(&blob);
        blob = ch.encrypt(&layer)?;
    }
    Ok(blob)
}

pub fn peel_layer(key: &[u8; 32], packet: &[u8]) -> Result<OnionStep, AegisError> {
    let plain = SecureChannel::new(key).decrypt(packet)?;
    match plain.first().copied() {
        Some(0x00) => Ok(OnionStep::Deliver { message: plain[1..].to_vec() }),
        Some(0x01) => {
            let alen = *plain.get(1).ok_or(AegisError::InvalidFrameSize)? as usize;
            let addr_bytes = plain.get(2..2 + alen).ok_or(AegisError::InvalidFrameSize)?;
            let next_hop = String::from_utf8(addr_bytes.to_vec()).map_err(|_| AegisError::CryptoFailure("UTF8".into()))?;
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
    fn test_three_hop_onion_routing() {
        let (k1, k2, k3) = ([0x11u8; 32], [0x22u8; 32], [0x33u8; 32]);
        let route = [("10.0.0.2:9035", &k1), ("10.0.0.3:9035", &k2), ("10.0.0.4:9035", &k3)];
        let pkt = build_onion(&route, b"Ghost Payload").unwrap();
        let OnionStep::Forward { next_hop: h1, payload: p1 } = peel_layer(&k1, &pkt).unwrap() else { panic!() };
        assert_eq!(h1, "10.0.0.2:9035");
        let OnionStep::Forward { next_hop: h2, payload: p2 } = peel_layer(&k2, &p1).unwrap() else { panic!() };
        assert_eq!(h2, "10.0.0.3:9035");
        let OnionStep::Deliver { message } = peel_layer(&k3, &p2).unwrap() else { panic!() };
        assert_eq!(message, b"Ghost Payload");
    }
}
