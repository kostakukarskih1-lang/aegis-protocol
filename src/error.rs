use thiserror::Error;

#[derive(Error, Debug)]
pub enum AegisError {
    [#error("Cryptographic operation failed: {0}")]
    CryptoFailure(String),

    [#error("Proof-of-Work validation failed: insufficient difficulty")]
    InvalidProofOfWork,

    [#error("Packet framing error: invalid payload length")]
    InvalidFrameSize,
}
