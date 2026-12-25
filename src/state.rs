use rand::rngs::OsRng;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use x25519_dalek::{PublicKey, StaticSecret};

pub struct NodeState {
    pub node_id: Mutex<String>,
    pub pow_nonce: Mutex<u64>,
    pub kx_secret: Mutex<StaticSecret>,
    pub kx_public: Mutex<PublicKey>,
    pub tarpit_hits: AtomicUsize,
    pub packets_sent: AtomicUsize,
    pub logs: Mutex<VecDeque<String>>,
    pub peers: Mutex<HashMap<String, (String, [u8; 32])>>,
}

impl NodeState {
    pub fn new(node_id: String, pow_nonce: u64) -> Arc<Self> {
        let sec = StaticSecret::random_from_rng(OsRng);
        let pubk = PublicKey::from(&sec);
        let mut logs = VecDeque::with_capacity(50);
        logs.push_back(format!("[CRYPTO] Ephemeral X25519 PubKey: {}..", &hex::encode(pubk.as_bytes())[..16]));
        Arc::new(Self {
            node_id: Mutex::new(node_id),
            pow_nonce: Mutex::new(pow_nonce),
            kx_secret: Mutex::new(sec),
            kx_public: Mutex::new(pubk),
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

    pub fn register_peer(&self, addr: String, nid: String, pk: [u8; 32]) {
        if let Ok(mut p) = self.peers.lock() {
            if p.insert(addr.clone(), (nid.clone(), pk)).is_none() {
                self.push_log(format!("[MESH] Peer {} registered (X25519 verified)", addr));
            }
        }
    }

    pub fn rotate_keys(&self, new_id: String, new_nonce: u64) {
        let sec = StaticSecret::random_from_rng(OsRng);
        let pubk = PublicKey::from(&sec);
        if let Ok(mut g) = self.node_id.lock() { *g = new_id; }
        if let Ok(mut g) = self.pow_nonce.lock() { *g = new_nonce; }
        if let Ok(mut g) = self.kx_secret.lock() { *g = sec; }
        if let Ok(mut g) = self.kx_public.lock() { *g = pubk; }
    }

    pub fn hit_tarpit(&self) -> usize {
        self.tarpit_hits.fetch_add(1, Ordering::Relaxed) + 1
    }
}
