# AMNY

**AMNY is an open protocol by which a file on one device becomes inevitable on another — without the file itself, its metadata, its sender, or its recipient ever being exposed in any readable form during transit.**

## The Problem
Every encrypted messaging app (Signal, WhatsApp, Telegram) encrypts the *content* of your messages. But they do not hide the *metadata*. The servers still know who is talking to whom, when they are talking, and how much data is being sent. ISPs and governments can block or trace the connection. 

## The Solution
AMNY is a Layer 0 data transfer protocol. It is not an app; it is the transport layer that apps can be built on.

When you send a file through AMNY:
1. The file is cut into 4MB chunks.
2. Each chunk is split using **Shamir's Secret Sharing** into 5 fragments (any 3 can rebuild the chunk, but 2 reveal mathematically zero information).
3. Each fragment is encrypted using **AES-256-GCM**.
4. The fragments are scattered across a peer-to-peer network. The nodes holding the fragments cannot read them, and they do not know which file they belong to or who sent them.
5. The receiver uses a shared secret to locate and collect the fragments, decrypts them, and reconstructs the file locally.

The file never travels. Only its mathematical shadow does.

## What Does AMNY Do Better?
Compared to existing tools:
* **vs. Signal / WhatsApp:** Hides more than the content. The nodes storing your file cannot tell whose it is or who it is for.
* **vs. Tor / I2P:** Designed specifically for large file transfers and storage, not just web browsing. It uses Shamir's math rather than onion routing.
* **vs. IPFS:** IPFS is public by default. Anyone with the hash can download the file. AMNY is private by default; only the shared secret can locate the fragments.

## Status: Proof of Concept
AMNY is currently in active development. The core cryptographic protocol is fully implemented and passes 131 automated tests, including adversarial security reviews. 

**What works:**
* X25519 key exchange (via libsodium)
* Shamir's Secret Sharing (3-of-5 threshold)
* AES-256-GCM fragment encryption
* Peer-to-peer Kademlia-style fragment routing
* Smart disk limits and junk-file cleanup
* Dial-back verification and hostname support
* Authenticated, encrypted connections between nodes (Noise XX)
* Connections through home routers (libp2p hole punching, with a relay as backup)
* Join passwords to keep strangers out of your network
* Hidden IP addresses (other nodes pass your pieces along, so the ones storing them cannot see where they come from)
* Flood protection (made-up nodes and connections cannot crowd out real ones)
* Recovery from dropped connections and interrupted sends

**What is in progress:**
* Network reachability (public relays and entry points)
* Testing between real homes (only simulated home networks so far)
* Protection against one person running many real nodes in an open network
* Performance optimization (parallelizing the Shamir math)
* The ATS token economy (Layer 1)

# Disclaimer
* This is still a prototype. It has not yet undergone a professional third-party cryptographic audit. Do not use it for life-critical security yet. We are looking for Rust developers and cryptographers to help review and harden the codebase.

## How to Build
AMNY is written in Rust.
```bash
cargo build --release
cargo run --release --bin node
```
Rust 1.88 or newer is needed.

## Keeping Strangers Out
By default, anyone who can reach your node can join. With a join password, only people you choose can:
1. On one node, type `password new`. It creates a password and shows it.
2. Send it to the others in a safe way, like an encrypted chat.
3. Everyone types `password <the join password>` once. New nodes are asked for it when they join.

* Nodes with and without the password cannot reach each other. Set it when no files are on their way.
* Anyone who knows the password can join and pass it on. To shut someone out, create a new one and give it to everyone else.
* Use a created password. One you make up yourself is easier to guess.

## Hiding Your IP Address
The nodes storing your file do not see which IP address is behind it. Your node reaches them through another node, and that is the only one they see. This happens by itself if at least 2 other nodes are online. With fewer, your node asks you first, when you send and when you collect. Unless you type yes, it doesn't connect to them.

* The node in between sees your IP address and which nodes you use, but not what you send or collect.
* With at least 5 other nodes online, it does not store any of your file either. With fewer it might, and your node tells you.
* Nodes that work together, or compare exact times, could still find out who a file belongs to. The more nodes in your network, the harder that gets.
* It has a price: about twice the traffic, and collecting files takes longer. The node in between may carry up to 15 times the size of a file.

## Connecting Through Home Routers
Nodes on the same network, or with an open port, need nothing extra. For nodes behind home routers, one person runs a relay on a machine with a public IP address and TCP port 4001 open:
```bash
cargo run --release --bin relay -- <public ip>
```
It prints an address. On every node, type `relay <address>` once. Each node then shows an address that others can join through from anywhere.

Nodes connect directly if their routers allow it. If not, the relay carries the traffic.

* The relay cannot read what it carries. It does see the IP addresses of its nodes, who connects to whom, when, and how much they send.
* The relay has no password. Anyone who has its address can use it, and its bandwidth.
* libp2p's stream support (`libp2p-stream`) is still an alpha release.
