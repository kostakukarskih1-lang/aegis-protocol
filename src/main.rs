mod crypto;
mod error;
mod network;

use crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use network::frame::PaddedFrame;

[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[AEGIS-2035] Initializing amnesic node identity...");
    let identity = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY)?;
    println!("[AEGIS-2035] NodeID: {}", hex::encode(identity.node_id));
    println!("[AEGIS-2035] PoW Nonce: {}", identity.pow_nonce);
    let frame = PaddedFrame::seal(b"Mesh node online. Ready for P2P handshake.")?;
    println!("[AEGIS-2035] Wire frame sealed: {} bytes", frame.raw.len());
    Ok(())
}
