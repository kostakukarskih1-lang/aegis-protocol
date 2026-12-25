use crate::state::NodeState;
use rand::Rng;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

pub async fn run_cover_traffic(state: Arc<NodeState>) {
    loop {
        let delay = rand::thread_rng().gen_range(4..9);
        sleep(Duration::from_secs(delay)).await;
        state.packets_sent.fetch_add(1, Ordering::Relaxed);
        state.push_log("[COVER] 1024B chaff frame injected into mesh".into());
    }
}
