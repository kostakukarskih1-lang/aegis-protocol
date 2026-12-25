use crate::state::NodeState;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::sleep;

pub async fn run_peer_discovery(state: Arc<NodeState>) {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:9036").await else { return; };
    let _ = sock.set_broadcast(true);
    let s_rx = state.clone();
    let sock_rx = Arc::new(sock);
    let sock_tx = sock_rx.clone();

    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, src)) = sock_rx.recv_from(&mut buf).await {
            let msg = String::from_utf8_lossy(&buf[..n]);
            if let Some(rest) = msg.strip_prefix("AEGIS-BEACON:") {
                let mut p = rest.splitn(2, ':');
                let (nid, pk_hex) = (p.next().unwrap_or(""), p.next().unwrap_or(""));
                let my_id = s_rx.node_id.lock().map(|g| g.clone()).unwrap_or_default();
                if nid != my_id && nid.len() >= 16 {
                    if let Ok(bytes) = hex::decode(pk_hex) {
                        if let Ok(pk) = <[u8; 32]>::try_from(bytes) {
                            s_rx.register_peer(format!("{}:9035", src.ip()), nid.to_string(), pk);
                        }
                    }
                }
            }
        }
    });

    loop {
        let nid = state.node_id.lock().map(|g| g.clone()).unwrap_or_default();
        let pk_hex = state.kx_public.lock().map(|g| hex::encode(g.as_bytes())).unwrap_or_default();
        let beacon = format!("AEGIS-BEACON:{}:{}", nid, pk_hex);
        let _ = sock_tx.send_to(beacon.as_bytes(), "255.255.255.255:9036").await;
        sleep(Duration::from_secs(5)).await;
    }
}
