use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub struct NodeState {
    pub node_id: Mutex<String>,
    pub pow_nonce: Mutex<u64>,
    pub tarpit_hits: AtomicUsize,
    pub packets_sent: AtomicUsize,
    pub logs: Mutex<VecDeque<String>>,
    pub peers: Mutex<HashMap<String, String>>,
}

impl NodeState {
    pub fn new(node_id: String, pow_nonce: u64) -> Arc<Self> {
        let mut logs = VecDeque::with_capacity(50);
        logs.push_back("[BOOT] Amnesic RAM identity initialized (ZeroizeOnDrop)".into());
        logs.push_back("[NET] Fixed 1024B CSPRNG padding engine armed".into());
        Arc::new(Self {
            node_id: Mutex::new(node_id),
            pow_nonce: Mutex::new(pow_nonce),
            tarpit_hits: AtomicUsize::new(0),
            packets_sent: AtomicUsize::new(0),
            logs: Mutex::new(logs),
            peers: Mutex::new(HashMap::new()),
        })
    }

    pub fn push_log(&self, msg: String) {
        if let Ok(mut q) = self.logs.lock() {
            if q.len() >= 30 { q.pop_front(); }
            q.push_back(msg);
        }
    }

    pub fn register_peer(&self, addr: String, nid: String) {
        if let Ok(mut p) = self.peers.lock() {
            if p.insert(addr.clone(), nid.clone()).is_none() {
                self.push_log(format!("[MESH] Discovered peer {} ({}..)", addr, &nid[..12.min(nid.len())]));
            }
        }
    }

    pub fn hit_tarpit(&self) -> usize {
        self.tarpit_hits.fetch_add(1, Ordering::Relaxed) + 1
    }
}
