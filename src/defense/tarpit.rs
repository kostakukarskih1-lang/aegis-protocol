use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::time::sleep;

pub async fn engage_tarpit(mut stream: TcpStream, max_bytes: usize) {
    for i in 0..max_bytes {
        sleep(Duration::from_secs(10)).await;
        let decoy_byte = ((i * 73 + 19) & 0xFF) as u8;
        if stream.write_all(&[decoy_byte]).await.is_err () {
            break;
        }
    }
}
