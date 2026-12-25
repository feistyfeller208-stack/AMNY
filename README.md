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
* **vs. Signal / WhatsApp:** Hides the connection entirely, not just the content. Nodes cannot see who is talking.
* **vs. Tor / I2P:** Designed specifically for large file transfers and storage, not just web browsing. It uses Shamir's math rather than onion routing.
* **vs. IPFS:** IPFS is public by default. Anyone with the hash can download the file. AMNY is private by default; only the shared secret can locate the fragments.

## Status: Proof of Concept
AMNY is currently in active development. The core cryptographic protocol is fully implemented and passes 81 automated tests, including adversarial security reviews. 

**What works:**
* X25519 key exchange (via libsodium)
* Shamir's Secret Sharing (3-of-5 threshold)
* AES-256-GCM fragment encryption
* Peer-to-peer Kademlia-style fragment routing
* Smart disk limits and junk-file cleanup
* Authenticated, encrypted connections between nodes (Noise XX): a node must prove it owns its key
* Protection against flooding: a node only counts once it has been reached at its address, and one network cannot keep others off the list
* Join passwords: only nodes that know it can connect to the nodes of your network
* Hostname support
* Connections through home routers with libp2p: hole punching, or a relay where that fails. Plain TCP is the fallback

**What is in progress:**
* Network reachability: NAT traversal has only been tested on simulated home networks so far, and there are no public relays or entry points yet
* Protection against one person running many real nodes in an open network: they would be asked to store most fragments and could throw them away. A join password keeps strangers out
* Performance optimization (parallelizing the Shamir math)
* The ATS token economy (Layer 1)

# Disclaimer
* This is still a prototype. It has not yet undergone a professional third-party cryptographic audit. Do not use it for       life-       critical security yet. We are looking for Rust developers and cryptographers to help review and harden the      codebase.

## How to Build
AMNY is written in Rust.
```bash
cargo build --release
cargo run --release --bin node
```
Rust 1.88 or newer is needed.

## Keeping Strangers Out
Without a join password, anyone who can reach one of your nodes can join. To allow only people you choose:
1. On one node, type `password new`. It shows a new join password.
2. Send that to the others in a safe way, such as an encrypted chat.
3. Everyone types `password <the join password>` once. New nodes are asked for it when they join.

* Until everyone has entered it, nodes with and without the password cannot reach each other, including any files still waiting there. So set it when no files are on their way.
* Everyone who knows the password can join and pass it on. To shut someone out, create a new one and give it to everyone else.
* You can choose your own password, but a created one is safer. If your node is tricked into connecting to an attacker, they can test guesses on their own computer.
* The relay does not need the password. It still sees which nodes connect to each other, and strangers who know its address can use it.

## Connecting Through Home Routers
Nodes on the same network, or with an open port, need nothing extra. For nodes behind home routers, one person runs a relay on a machine with a public IP address and TCP port 4001 open:
```bash
cargo run --release --bin relay -- <public ip>
```
It prints an address. On every node, type `relay <address>` once. Each node then shows an address that others can join through from anywhere.

Two nodes that meet through the relay try to connect directly to each other. If their routers do not allow that, the relay carries their traffic.

* The relay cannot read what it carries, but it sees the IP addresses of its nodes, which of them connect to each other, when, and how much they send.
* Anyone who has the relay's address can use it, and its bandwidth.
* libp2p's stream support (`libp2p-stream`) is still an alpha release.

