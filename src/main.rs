mod crypto;
mod defense;
mod error;
mod network;

use crypto::identity::{NodeIdentity, NODE_ID_POW_DIFFICULTY};
use defense::tarpit::engage_tarpit;
use network::frame::{FIXED_FRAME_SIZE, PaddedFrame};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

[Tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[AEGIS-2035] Generating post-quantum amnesic identity...");
    let identity = NodeIdentity::generate_with_pow(NODE_ID_POW_DIFFICULTY)?;
    println!("[AEGIS-2035] NodeID: {}", hex::encode(identity.node_id));

    let listener = TcpListener::bind("127.0.0.1:9035").await?;
    println!("[AEGIS-2035] Mesh node listening on 127.0.0.1:9035 (Tarpit active)");

    loop {
        let (mut stream, peer_addr) = listener.accept().await?;
        tokio::spawn(async move {
            let mut buf = [0u8; FIXED_FRAME_SIZE];
            match stream.read_exact(&mut buf).await {¤(€€€€€€€€€€€€€€€=¬΅|¤€τψμ(€€€€€€€€€€€€€€€€€€€±•Π™Ι…µ”€τA…‘‘•‘Ι…µ”μΙ…άθ‰Υτμ(€€€€€€€€€€€€€€€€€€€¥±•Π=¬΅Α…ε±½…¤€τ™Ι…µ”Ή½Α•Έ ¤μ(€€€€€€€€€€€€€€€€€€€€€€€ΑΙ¥ΉΡ±Έ„ ‰m%Lµ5M!tY…±¥€ΔΐΘΡ™Ι…µ”™Ι½΄ντ€΅ντ‰εΡ•Μ¤°Α••Ι}…‘‘Θ°Α…ε±½…Ή±•Έ ¤¤μ(€€€€€€€€€€€€€€€€€€€τ•±Ν”μ(€€€€€€€€€€€€€€€€€€€€€€€ΑΙ¥ΉΡ±Έ„ ‰m9MtΉ½µ…±δ‘•Ρ•Ρ•™Ι½΄ντ€΄ψΉ…¥ΉQ…ΙΑ¥Π„°Α••Ι}…‘‘Θ¤μ(€€€€€€€€€€€€€€€€€€€€€€€•Ή…•}Ρ…ΙΑ¥Π΅ΝΡΙ•…΄°€ΨΠ¤Ή…έ…¥Πμ(€€€€€€€€€€€€€€€€€€€τ(€€€€€€€€€€€€€€€τ(€€€€€€€€€€€€€€€ΙΘ΅|¤€τψ•Ή…•}Ρ…ΙΑ¥Π΅ΝΡΙ•…΄°€ΜΘ¤Ή…έ…¥Π°(€€€€€€€€€€€τ(€€€€€€€τ¤μ(€€€τ)τ