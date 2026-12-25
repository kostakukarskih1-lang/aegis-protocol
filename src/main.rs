#![allow(dead_code)]
mod crypto;
mod defense;
mod error;
mod network;
mod state;
mod ui;

use crypto::cipher::SecureChannel;
use crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use defense::tarpit::engage_tarpit;
use network::cover::run_cover_traffic;
use network::discovery::run_peer_discovery;
use network::frame::{PaddedFrame, FIXED_FRAME_SIZE};
use state::NodeState;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let identity = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY)?;
    let node_hex = hex::encode(identity.node_id);
    let st = NodeState::new(node_hex.clone(), identity.pow_nonce);
    tokio::spawn(ui::web::start_dashboard(st.clone()));
    tokio::spawn(run_cover_traffic(st.clone()));
    tokio::spawn(run_peer_discovery(st.clone()));
    let listener = TcpListener::bind("127.0.0.1:9035").await?;
    println!("[AEGIS-2035] Command Center: http://127.0.0.1:8080 | Mesh: 127.0.0.1:9035");
    loop {
        let (mut stream, addr) = listener.accept().await?;
        let s = st.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; FIXED_FRAME_SIZE];
            let ch = SecureChannel::new(&[0x35u8; 32]);
            if stream.read_exact(&mut buf).await.is_ok() {
                if let Ok(ct) = (PaddedFrame { raw: buf }).open() {
                    if let Ok(pt) = ch.decrypt(&ct) {
                        let txt = String::from_utf8_lossy(&pt);
                        s.push_log(format!("[RX-AEAD {}] {}", addr, txt));
                        return;
                    }
                }
            }
            let n = s.hit_tarpit();
            s.push_log(format!("[DEFENSE] Auth fail from {} -> Tarpit (#{})", addr, n));
            engage_tarpit(stream, 64).await;
        });
    }
}
