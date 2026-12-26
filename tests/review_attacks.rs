use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use amny::crypto::keys::{KeyPair, SharedSecret};
use amny::henzi::fragment::{derive_position, now_secs, derive_delete_token, FRAGMENT_VERSION};
use amny::henzi::trace::HenziTrace;
use amny::network::channel::Channel;
use amny::network::nodes::{Distance, NodeEntry};
use amny::network::protocol::{read_frame, write_frame, Message, PeerWire};
use amny::node::runtime::{dial, FragmentStore, Node};
use amny::node::transfer::{receive_next, send_file, Received};

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

fn spawn(name: &str) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_review_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    T { node, keys, dir }
}

fn noop(_: &str) {}

fn frag_path(t: &T, pos: &str) -> PathBuf {
    t.dir.join("fragments").join(format!("{}.frag", pos))
}

fn count_files(t: &T) -> usize {
    fs::read_dir(t.dir.join("fragments")).unwrap().count()
}

fn connect_as(keys: &KeyPair, port: u16) -> Channel {
    Channel::connect(dial("127.0.0.1", port, 3).unwrap(), &keys.secret, None, None).unwrap()
}

fn ask(port: u16, msg: Message, body: &[u8]) -> Message {
    let mut s = connect_as(&KeyPair::generate(), port);
    write_frame(&mut s, &msg, body).unwrap();
    read_frame(&mut s).map(|r| r.0).unwrap_or(Message::Error { message: "no reply".into() })
}

fn setup(name: &str) -> (T, T, Vec<String>, SharedSecret) {
    let a = spawn(&format!("{}a", name));
    let b = spawn(&format!("{}b", name));
    b.node.join(&format!("127.0.0.1:{}", a.node.port)).unwrap();
    a.node.gossip_once();
    let src = a.dir.join("f.bin");
    fs::write(&src, vec![42u8; 60_000]).unwrap();
    send_file(&a.node, &a.keys.secret, &b.keys.public_key_hex(), &src, 1, &mut noop).unwrap();
    let shared = SharedSecret::derive(&b.keys.secret, &a.keys.public);
    let fid = HenziTrace::derive_file_id(shared.as_bytes(), &a.keys.public_key_hex(), 1);
    let pos = (0..5u8).map(|i| derive_position(shared.as_bytes(), &fid, 0, i)).collect();
    (a, b, pos, shared)
}

#[test]
fn wrong_token_leaves_the_fragment() {
    let (_a, b, pos, _shared) = setup("w");
    ask(b.node.port, Message::Delete { position: pos[0].clone(), token: [0u8; 32] }, &[]);
    assert!(frag_path(&b, &pos[0]).exists());
}

#[test]
fn an_occupied_position_cannot_be_overwritten() {
    let (_a, b, pos, _shared) = setup("o");
    let before = fs::read(frag_path(&b, &pos[0])).unwrap();
    let reply = ask(
        b.node.port,
        Message::Put { position: pos[0].clone(), version: FRAGMENT_VERSION, expires_at: now_secs() + 1000, token_hash: [9u8; 32] },
        &[1u8; 100],
    );
    assert!(
        matches!(&reply, Message::Error { message } if message.contains("already occupied")),
        "overwrite must be refused because the position is taken, got {:?}", reply
    );
    assert_eq!(fs::read(frag_path(&b, &pos[0])).unwrap(), before, "stored fragment must be unchanged");
}

#[test]
fn the_owner_can_still_delete_after_someone_tried_to_overwrite() {
    let (_a, b, pos, shared) = setup("d");
    let owner_token = derive_delete_token(shared.as_bytes(), &pos[0]);
    
    let reply = ask(
        b.node.port,
        Message::Put { position: pos[0].clone(), version: FRAGMENT_VERSION, expires_at: now_secs() + 1000, token_hash: [9u8; 32] },
        &[1u8; 100],
    );
    assert!(
        matches!(&reply, Message::Error { message } if message.contains("already occupied")),
        "the overwrite must reach the occupied check, got {:?}", reply
    );
    let reply = ask(b.node.port, Message::Delete { position: pos[0].clone(), token: owner_token }, &[]);
    assert!(matches!(reply, Message::Ack), "got {:?}", reply);
    assert!(!frag_path(&b, &pos[0]).exists(), "the real owner's token must still work");
}

#[test]
fn a_retried_identical_put_is_accepted() {
    let (_a, b, pos, _shared) = setup("r");
    let file = fs::read(frag_path(&b, &pos[0])).unwrap();
    let reply = ask(
        b.node.port,
        Message::Put { position: pos[0].clone(), version: file[0], expires_at: now_secs() + 1000, token_hash: file[9..41].try_into().unwrap() },
        &file[41..],
    );
    assert!(matches!(reply, Message::Ack), "a sender retrying after a dropped connection must not be refused");
}

#[test]
fn junk_replacing_a_fragment_is_cleaned_up_by_receive() {
    for len in [200usize, 30] {
        let (a, b, pos, _shared) = setup(&format!("j{}", len));
        for t in [&a, &b] {
            fs::write(frag_path(t, &pos[0]), vec![7u8; len]).unwrap();
        }
        let out = b.dir.join("received");
        let r = receive_next(&b.node, &b.keys.secret, &a.keys.public_key_hex(), 1, &out, None, &mut noop);
        assert!(matches!(r, Ok(Received::File(_))), "the file still arrives from the other four fragments");
        assert_eq!(count_files(&a) + count_files(&b), 0, "{}-byte junk was left behind", len);
    }
}

#[test]
fn junk_files_are_removed_when_a_node_starts() {
    let dir = std::env::temp_dir().join(format!("amny_review_junk_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (i, len) in [200usize, 30].iter().enumerate() {
        let name = format!("{}.frag", hex::encode([i as u8 + 1; 32]));
        fs::write(dir.join(name), vec![0xFFu8; *len]).unwrap();
    }
    let mut s = FragmentStore::open(dir.clone(), 1 << 30).unwrap();
    s.purge_expired();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "files that are not valid fragments must not live forever");
}

#[test]
fn what_a_node_stores_is_not_enough_to_delete_other_nodes_copies() {
    let (a, b, pos, _shared) = setup("s");
    // B tries every 32-byte window of the header it stores as a delete token, against A.
    for p in &pos {
        let head = fs::read(frag_path(&b, p)).unwrap();
        for start in 0..=(head.len().min(64) - 32) {
            let token: [u8; 32] = head[start..start + 32].try_into().unwrap();
            ask(a.node.port, Message::Delete { position: p.clone(), token }, &[]);
        }
    }
    let left = pos.iter().filter(|p| frag_path(&a, p).exists()).count();
    assert_eq!(left, 5, "a holder must not be able to wipe another node's copies from what it stores");
}

#[test]
fn a_refused_delete_is_reported_as_an_error() {
    let (_a, b, pos, _shared) = setup("e");
    let reply = ask(b.node.port, Message::Delete { position: pos[0].clone(), token: [0u8; 32] }, &[]);
    assert!(matches!(reply, Message::Error { .. }), "got {:?}", reply);
}

fn port_of(on: &T, key: &str) -> Option<u16> {
    on.node.known_nodes().into_iter().find(|e| e.public_key == key).map(|e| e.port)
}

/// A pair of nodes that know each other.
fn pair(name: &str) -> (T, T) {
    let a = spawn(&format!("{}a", name));
    let b = spawn(&format!("{}b", name));
    b.node.join(&format!("127.0.0.1:{}", a.node.port)).unwrap();
    (a, b)
}

/// Accepts connections with its own key, says yes to everything, and records every
/// message together with the key its sender proved.
struct Spy {
    port: u16,
    key: String,
    log: Arc<Mutex<Vec<(String, Message)>>>,
}

fn spy() -> Spy {
    let keys = Arc::new(KeyPair::generate());
    let key = keys.public_key_hex();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (keys, seen) = (Arc::clone(&keys), Arc::clone(&seen));
            thread::spawn(move || {
                let Ok(mut c) = Channel::accept(stream, &keys.secret, None) else { return };
                while let Ok((msg, _)) = read_frame(&mut c) {
                    let reply = match msg {
                        Message::Announce { .. } => Message::Welcome { peers: vec![], advertised_addr: None, p2p: vec![], version: 1 },
                        _ => Message::Ack,
                    };
                    seen.lock().unwrap().push((c.remote_key().to_string(), msg));
                    if write_frame(&mut c, &reply, &[]).is_err() { return; }
                }
            });
        }
    });
    Spy { port, key, log }
}

/// Passes bytes on to `target` without touching them.
fn relay(target: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let server = TcpStream::connect(("127.0.0.1", target)).unwrap();
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server, client),
            ] {
                thread::spawn(move || {
                    let _ = std::io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    port
}

#[test]
fn a_stranger_cannot_announce_another_nodes_key() {
    let (a, victim) = pair("fa");
    let stranger = KeyPair::generate();
    let victim_key = victim.keys.public_key_hex();

    // Written by hand, because the protocol no longer has a field for claiming a key.
    let header = format!(r#"{{"type":"Announce","public_key":"{}","port":1,"advertised_addr":"6.6.6.6"}}"#, victim_key);
    let mut c = connect_as(&stranger, a.node.port);
    c.write_all(&(header.len() as u32).to_be_bytes()).unwrap();
    c.write_all(header.as_bytes()).unwrap();
    c.write_all(&0u32.to_be_bytes()).unwrap();
    c.flush().unwrap();
    assert!(matches!(read_frame(&mut c), Ok((Message::Welcome { .. }, _))));

    assert_eq!(port_of(&a, &victim_key), Some(victim.node.port), "the victim must stay where it was");
    assert_eq!(port_of(&a, &stranger.public_key_hex()), Some(1), "the stranger is listed as itself");
}

#[test]
fn an_impostor_is_refused_and_receives_no_fragments() {
    let a = spawn("im");
    let victim = KeyPair::generate().public_key_hex();
    let impostor = spy();

    // Somebody tells a that the victim lives at the impostor's address.
    let lie = PeerWire { public_key: victim.clone(), ip: "127.0.0.1".into(), port: impostor.port, p2p: vec![] };
    a.node.table.lock().unwrap().merge_wire_peers(vec![lie], "127.0.0.1", Distance::ThisMachine);
    assert_eq!(port_of(&a, &victim), Some(impostor.port));

    let src = a.dir.join("f.bin");
    fs::write(&src, vec![42u8; 60_000]).unwrap();
    let report = send_file(&a.node, &a.keys.secret, &KeyPair::generate().public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 0, "the impostor must not count as a copy");

    // A few gossip rounds later the lie is gone.
    for _ in 0..3 { a.node.gossip_once(); }
    assert_eq!(port_of(&a, &victim), None);
    assert!(impostor.log.lock().unwrap().is_empty(), "the impostor must not be sent anything at all");
}

#[test]
fn an_impostor_in_the_place_of_a_node_we_use_receives_nothing() {
    let a = spawn("ip");
    let victim = KeyPair::generate().public_key_hex();
    let impostor = spy();
    a.node.table.lock().unwrap().upsert_direct(NodeEntry::new(victim, "127.0.0.1".into(), impostor.port));
    assert_eq!(a.node.node_count(), 1);

    let src = a.dir.join("f.bin");
    fs::write(&src, vec![42u8; 60_000]).unwrap();
    let report = send_file(&a.node, &a.keys.secret, &KeyPair::generate().public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 0);
    for _ in 0..3 { a.node.gossip_once(); }
    assert_eq!(a.node.node_count(), 0);
    assert!(impostor.log.lock().unwrap().is_empty(), "the impostor must not be sent anything at all");
}

#[test]
fn a_relayed_connection_does_not_move_a_node_that_still_answers() {
    let (a, b) = pair("re");
    let a_key = a.keys.public_key_hex();

    // The relay passes the handshake, since a itself completes it.
    b.node.announce_to("127.0.0.1", relay(a.node.port), Some(&a_key)).unwrap();
    assert_eq!(port_of(&b, &a_key), Some(a.node.port), "a still answers at its own address");
}

#[test]
fn a_node_that_moved_is_found_at_its_new_address() {
    let (a, b) = pair("mv");
    let a_key = a.keys.public_key_hex();
    let old_port = a.node.port;
    a.node.shutdown();
    thread::sleep(std::time::Duration::from_millis(300));

    let moved = Node::start(&a.keys, 0, a.dir.join("moved")).unwrap();
    assert_ne!(moved.port, old_port);
    moved.join(&format!("127.0.0.1:{}", b.node.port)).unwrap();
    assert_eq!(port_of(&b, &a_key), Some(moved.port));
}

#[test]
fn storage_requests_do_not_reveal_whose_they_are() {
    let a = spawn("an");
    let holder = spy();
    let contact = KeyPair::generate();
    a.node.join(&format!("127.0.0.1:{}", holder.port)).unwrap();
    assert_eq!(port_of(&a, &holder.key), Some(holder.port));

    let src = a.dir.join("f.bin");
    fs::write(&src, vec![42u8; 60_000]).unwrap();
    let report = send_file(&a.node, &a.keys.secret, &contact.public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 1);
    receive_next(&a.node, &a.keys.secret, &contact.public_key_hex(), 1, &a.dir.join("received"), None, &mut noop).unwrap();

    let log = holder.log.lock().unwrap();
    let mut stored = 0;
    for (key, msg) in log.iter() {
        match msg {
            Message::Announce { .. } => assert_eq!(*key, a.keys.public_key_hex()),
            _ => {
                assert_ne!(*key, a.keys.public_key_hex(), "sender's key shown with {:?}", msg);
                stored += matches!(msg, Message::Put { .. }) as usize;
            }
        }
    }
    assert_eq!(stored, 5);
}

#[test]
fn a_connection_without_a_handshake_is_dropped() {
    let a = spawn("nh");
    let mut s = dial("127.0.0.1", a.node.port, 3).unwrap();
    write_frame(&mut s, &Message::Announce { port: 1, advertised_addr: None, p2p: vec![], version: 1 }, &[]).unwrap();
    assert!(read_frame(&mut s).is_err());
    assert!(a.node.known_nodes().is_empty());
}
