use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

type NonceCache = (HashSet<[u8; 12]>, VecDeque<[u8; 12]>);
pub struct ReplayGuard {
    inner: Mutex<NonceCache>,
}

impl Default for ReplayGuard { fn default() -> Self { Self::new() } }
impl ReplayGuard {
    pub fn new() -> Self {
        Self { inner: Mutex::new((HashSet::with_capacity(1024), VecDeque::with_capacity(1024))) }
    }

    pub fn check_and_record(&self, nonce: &[u8; 12]) -> bool {
        let Ok(mut guard) = self.inner.lock() else { return false; };
        if guard.0.contains(nonce) { return false; }
        if guard.1.len() >= 1024 {
            if let Some(old) = guard.1.pop_front() { guard.0.remove(&old); }
        }
        guard.0.insert(*nonce);
        guard.1.push_back(*nonce);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn test_replay_detection() {
        let rg = ReplayGuard::new();
        let n = [7u8; 12];
        assert!(rg.check_and_record(&n));
        assert!(!rg.check_and_record(&n));
    }
}
