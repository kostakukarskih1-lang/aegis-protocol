#![allow(dead_code)]
mod crypto;
mod defense;
mod error;
mod network;

use crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use defense::tarpit::engage_tarpit;
use network::frame::{FIXED_FRAME_SIZE, PaddedFrame};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[AEGIS-2035] Generating post-quantum amnesic identity...");
    let identity = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY)?;
    println!("[AEGIS-2035] NodeID: {}", hex::encode(identity.node_id));
    let listener = TcpListener::bind("127.0.0.1:9035").await?;
    println!("[AEGIS-2035] Listening on 127.0.0.1:9035");
    loop {
        let (mut stream, peer_addr) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; FIXED_FRAME_SIZE];
            match stream.read_exact(&mut buf).await {
                Ok(_) => {
                    let frame = PaddedFrame { raw: buf };
                    if let Ok(payload) = frame.open() {
                        println!("[MESH] Valid frame from {} ({} B)", peer_addr, payload.len());
                    } else {
                        engage_tarpit(stream, 64).await;
                    }
                }
                Err(_) => engage_tarpit(stream, 32).await,
            }
        });
    }
}
