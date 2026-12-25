use crate::crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use crate::network::frame::PaddedFrame;
use crate::network::onion::build_onion;
use crate::state::NodeState;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const HTML: &str = include_str!("index.html");

pub async fn start_dashboard(state: Arc<NodeState>) {
    if let Ok(listener) = TcpListener::bind("127.0.0.1:8080").await {
        while let Ok((mut s, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let (ctype, body) = handle_req(&req, &st).await;
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", ctype, body.len(), body);
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    }
}

async fn handle_req(req: &str, st: &Arc<NodeState>) -> (&'static str, String) {
    if req.starts_with("GET /api/status") {
        let nid = st.node_id.lock().map(|g| g.clone()).unwrap_or_default();
        let nonce = st.pow_nonce.lock().map(|g| *g).unwrap_or(0);
        let hits = st.tarpit_hits.load(Ordering::Relaxed);
        let sent = st.packets_sent.load(Ordering::Relaxed);
        let logs: Vec<String> = st.logs.lock().map(|g| g.iter().cloned().collect()).unwrap_or_default();
        let peers: Vec<String> = st.peers.lock().map(|g| g.iter().map(|(k, (id, _))| format!("{} ({}..)", k, &id[..12.min(id.len())])).collect()).unwrap_or_default();
        let json = format!("{{\"nid\":\"{}\",\"nonce\":{},\"hits\":{},\"sent\":{},\"logs\":{:?},\"peers\":{:?}}}", nid, nonce, hits, sent, logs, peers);
        return ("application/json", json);
    }
    if req.starts_with("POST /api/rotate") {
        if let Ok(id) = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY) {
            let hex_id = hex::encode(id.node_id);
            st.rotate_keys(hex_id.clone(), id.pow_nonce);
            st.push_log(format!("[ROTATE] New X25519 + NodeID: {}..", &hex_id[..16]));
        }
        return ("application/json", "{\"ok\":true}".into());
    }
    if req.starts_with("POST /api/send") {
        if let Some(body) = req.split("\r\n\r\n").nth(1) {
            let parts: Vec<&str> = body.splitn(3, '|').collect();
            if parts.len() == 3 {
                let (relay, target, msg) = (parts[0].trim(), parts[1].trim(), parts[2].trim());
                let my_pk = st.kx_public.lock().map(|g| g.to_bytes()).unwrap_or([0u8; 32]);
                let lookup = |addr: &str| st.peers.lock().ok().and_then(|p| p.get(addr).map(|(_, pk)| *pk)).unwrap_or(my_pk);
                let (t_pk, r_pk) = (lookup(target), lookup(relay));
                let hops: Vec<(&str, &[u8; 32])> = if relay.is_empty() { vec![] } else { vec![(target, &r_pk)] };
                let entry = if relay.is_empty() { target } else { relay };
                if let Ok(ct) = build_onion(&hops, &t_pk, msg.as_bytes()) {
                    if let Ok(frame) = PaddedFrame::seal(&ct) {
                        if let Ok(mut peer) = TcpStream::connect(entry).await {
                            if peer.write_all(&frame.raw).await.is_ok() {
                                st.packets_sent.fetch_add(1, Ordering::Relaxed);
                                st.push_log(format!("[ONION-X25519] 1024B -> {} -> {}", entry, target));
                            }
                        } else { st.push_log(format!("[ERR] Entry hop unreachable: {}", entry)); }
                    }
                }
            }
        }
        return ("application/json", "{\"ok\":true}".into());
    }
    ("text/html; charset=utf-8", HTML.to_string())
}
