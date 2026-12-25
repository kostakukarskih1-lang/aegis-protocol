# Aegis Protocol (v1.0.0)

[![Security & Build CI](https://github.com)](https://github.com)
[![License: MIT](https://shields.io)](LICENSE)

Zero-infrastructure, censorship-resistant P2P onion mesh transport protocol and cryptographic engine written in Rust.

## Architecture

```mermaid
graph TD
    UI[Cyber-SOC Web Dashboard 127.0.0.1:8080] --> NODE[Tokio Async Mesh Node :9035]
    NODE --> ID[Amnesic PoW Identity + ZeroizeOnDrop]
    NODE --> DISC[Zero-Server UDP Peer Discovery :9036]
    NODE --> ONION[Multi-Hop Ephemeral X25519 + ChaCha20 Onion Router]
    ONION --> REPLAY[Anti-Replay Nonce Guard]
    REPLAY --> FRAME[Fixed 1024B Frame + CSPRNG Cover Traffic]
    NODE -->|Auth/Replay Fail| TARPIT[Active Defense Tarpit Trap]
```

## Core Security Features
- **Per-Node Ephemeral X25519 + ChaCha20-Poly1305:** Multi-hop layered onion routing with zero hardcoded keys.
- **Sybil-Resistant Amnesic Identity:** BLAKE3 Proof-of-Work `NodeID` generation with `ZeroizeOnDrop` memory wiping.
- **Anti-Replay Protection:** Sliding 1024-nonce cache rejecting captured duplicate frames.
- **Traffic Analysis Resistance:** Constant `1024-byte` wire frames mixed with randomized background cover traffic.
- **Zero-Server Peer Discovery:** Decentralized UDP beacon broadcasting public X25519 keys.
- **Active Deception (`Tarpit`):** Stalls port scanners and malformed probes at 1 byte per 10 seconds.
- **Local Cyber-SOC Command Center:** Built-in zero-dependency web dashboard on `http://127.0.0.1:8080` with Mesh Radar and Panic Key Rotation.

## Quick Start
```bash
git clone https://github.com aegis-protocol
cargo run --release
```
Open `http://127.0.0.1:8080` in your browser.
