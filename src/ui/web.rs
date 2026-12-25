use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

pub async fn start_dashboard(node_id: String, pow_nonce: u64, tarpit_hits: Arc<AtomicUsize>) {
    if let Ok(listener) = TcpListener::bind("127.0.0.1:8080").await {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits = tarpit_hits.load(Ordering::Relaxed);
            let nid = node_id.clone();
            tokio::spawn(async move {
                let body = format!(
                    "<!DOCTYPE html><html><head><meta charset=utf-8><meta http-equiv=refresh content=3><title>AEGIS-2035</title><style>body{{background:#0a0e14;color:#00ffcc;font-family:monospace;padding:20px}}.box{{border:1px solid #00ffcc;padding:15px;margin:10px 0;border-radius:6px;background:#111722}}</style></head><body><h2>[AEGIS-2035] LOCAL NODE CONTROL</h2><div class=box><b>NodeID:</b> {}<br><b>PoW Nonce:</b> {}</div><div class=box><b>Crypto:</b> X25519 + ChaCha20-Poly1305 + BLAKE3<br><b>Memory:</b> Amnesic ZeroizeOnDrop [ACTIVE]<br><b>Frame Padding:</b> Fixed 1024B [ACTIVE]<br><b>Tarpit Hits:</b> {}</div></body></html>",
                    nid, pow_nonce, hits
                );
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    }
}
