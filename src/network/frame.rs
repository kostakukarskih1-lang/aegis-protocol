use crate::error::AegisError;
use rand::RngCore;

pub const FIXED_FRAME_SIZE: usize = 1024;
const HEADER_SIZE: usize = 4;
pub const MAX_PAYLOAD_SIZE: usize = FIXED_FRAME_SIZE - HEADER_SIZE;

pub struct PaddedFrame {
    pub raw: [u8; FIXED_FRAME_SIZE],
}

impl PaddedFrame {
    pub fn seal(payload: &[u8]) -> Result<Self, AegisError> {
        if payload.len() > MAX_PAYLOAD_SIZE {
            return Err(AegisError::InvalidFrameSize);
        }
        let mut raw = [0u8; FIXED_FRAME_SIZE];
        let len_bytes = (payload.len() as u32).to_be_bytes();
        raw[..HEADER_SIZE].copy_from_slice(&len_bytes);
        raw[HEADER_SIZE..HEADER_SIZE + payload.len()].copy_from_slice(payload);
        rand::thread_rng().fill_bytes(&mut raw[HEADER_SIZE + payload.len()..]);
        Ok(Self { raw })
    }

    pub fn open(&self) -> Result<Vec<u8>, AegisError> {
        let len = u32::from_be_bytes([self.raw[0], self.raw[1], self.raw[2], self.raw[3]]) as usize;
        if len > MAX_PAYLOAD_SIZE {
            return Err(AegisError::InvalidFrameSize);
        }
        Ok(self.raw[HEADER_SIZE..HEADER_SIZE + len].to_vec())
    }
}
