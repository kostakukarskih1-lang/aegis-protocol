#![allow(dead_code)]
mod crypto;
mod defense;
mod error;
mod network;
mod ui;

use crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use defense::tarpit::engage_tarpit;
use network::frame::{PaddedFrame, FIXED_FRAME_SIZE};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY)?;
    let node_hex = hex::encode(identity.node_id);
    let hits = Arc::new(AtomicUsize::new(0));
    tokio::spawn(ui::web::start_dashboard(node_hex.clone(), identity.pow_nonce, hits.clone()));
    let listener = TcpListener::bind("127.0.0.1:9035").await?;
    println!("[AEGIS-2035] Node: {} | UI: http://127.0.0.1:8080", node_hex);
    loop {
        let (mut stream, _) = listener.accept().await?;
        let h = hits.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; FIXED_FRAME_SIZE];
            if stream.read_exact(&mut buf).await.is_ok() && (PaddedFrame { raw: buf }).open().is_ok() {
                println!("[MESH] Valid 1024B frame received");
            } else {
                h.fetch_add(1, Ordering::Relaxed);
                engage_tarpit(stream, 64).await;
            }
        });
    }
}
