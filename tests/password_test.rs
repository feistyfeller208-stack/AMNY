//! Networks with a join password, and people who try to get in without it.

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use amny::crypto::keys::KeyPair;
use amny::henzi::fragment::{now_secs, FRAGMENT_VERSION};
use amny::network::channel::{Channel, HAS_NO_PASSWORD, NEEDS_PASSWORD, WRONG_PASSWORD};
use amny::network::nodes::NodeEntry;
use amny::network::p2p::start_relay;
use amny::network::password::JoinPassword;
use amny::network::protocol::{read_frame, write_frame, Message};
use amny::node::runtime::{dial, Node};
use amny::node::transfer::{receive_next, send_file};
use libp2p::identity::Keypair;

const OURS: &str = "correct horse battery";
const THEIRS: &str = "correct horse batterY";

struct T {
    node: Arc<Node>,
    keys: KeyPair,
    dir: PathBuf,
}

fn spawn(name: &str, password: Option<&str>) -> T {
    let keys = KeyPair::generate();
    let dir = std::env::temp_dir().join(format!("amny_password_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let node = Node::start(&keys, 0, dir.clone()).unwrap();
    node.ask_before_being_seen(|| true);
    node.set_join_password(password).unwrap();
    T { node, keys, dir }
}

fn address(t: &T) -> String {
    format!("127.0.0.1:{}", t.node.port)
}

fn noop(_: &str) {}

/// Sends a file from `a` to `b`, with `a` gone before `b` collects it.
fn transfer(a: &T, b: &T) {
    let src = a.dir.join("f.bin");
    fs::write(&src, (0..5_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect::<Vec<u8>>()).unwrap();
    let report = send_file(&a.node, &a.keys.secret, &b.keys.public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 1);
    a.node.shutdown();
    let got = receive_next(&b.node, &b.keys.secret, &a.keys.public_key_hex(), 1, &b.dir.join("received"), None, &mut noop)
        .unwrap().file().expect("file should be waiting");
    assert_eq!(fs::read(got.saved_to).unwrap(), fs::read(src).unwrap());
}

fn connect(to: &T, password: Option<&str>) -> Result<Channel, String> {
    let password = password.map(|p| JoinPassword::new(p).unwrap());
    Channel::connect(dial("127.0.0.1", to.node.port, 3).unwrap(), &KeyPair::generate().secret, None, password.as_ref())
}

fn why(result: Result<Channel, String>) -> String {
    result.err().expect("should not get in")
}

#[test]
fn files_arrive_between_nodes_with_the_same_password() {
    let a = spawn("ta", Some(OURS));
    let b = spawn("tb", Some(OURS));
    a.node.join(&address(&b)).unwrap();
    assert_eq!((a.node.node_count(), b.node.node_count()), (1, 1));
    transfer(&a, &b);
}

#[test]
fn it_works_the_same_through_a_relay() {
    let relay = start_relay(Keypair::generate_ed25519(), "127.0.0.1".parse().unwrap(), 0, 1 << 30).unwrap();
    let [a, b, open, other] = [("ra", Some(OURS)), ("rb", Some(OURS)), ("rc", None), ("rd", Some(THEIRS))].map(|(name, password)| {
        let t = spawn(name, password);
        t.node.set_relay(Some(relay.clone())).unwrap();
        t.node.enable_p2p().unwrap();
        assert!(t.node.p2p().unwrap().home.wait_for_relay(Duration::from_secs(10)));
        t
    });
    let through = |t: &T| t.node.p2p().unwrap().home.relayed_address().unwrap();

    assert_eq!(open.node.join(&through(&b)).unwrap_err(), NEEDS_PASSWORD);
    assert_eq!(other.node.join(&through(&b)).unwrap_err(), WRONG_PASSWORD);
    assert_eq!(b.node.join(&through(&open)).unwrap_err(), HAS_NO_PASSWORD);
    assert!(b.node.known_nodes().is_empty() && open.node.known_nodes().is_empty() && other.node.known_nodes().is_empty());

    a.node.join(&through(&b)).unwrap();
    transfer(&a, &b);
}

#[test]
fn strangers_get_in_nowhere_and_are_told_why() {
    let a = spawn("sa", Some(OURS));
    assert_eq!(why(connect(&a, None)), NEEDS_PASSWORD);
    assert_eq!(why(connect(&a, Some(THEIRS))), WRONG_PASSWORD);

    let open = spawn("sb", None);
    assert_eq!(open.node.join(&address(&a)).unwrap_err(), NEEDS_PASSWORD);
    assert_eq!(a.node.join(&address(&open)).unwrap_err(), HAS_NO_PASSWORD);
    assert!(a.node.known_nodes().is_empty() && open.node.known_nodes().is_empty());

    // Somebody who does know it does get in, so that was not for another reason.
    let mut c = connect(&a, Some(OURS)).unwrap();
    write_frame(&mut c, &Message::Get { position: "00".repeat(32) }, &[]).unwrap();
    assert!(matches!(read_frame(&mut c), Ok((Message::NotFound, _))));
}

#[test]
fn whoever_does_not_know_it_cannot_pretend_to() {
    let a = spawn("pa", Some(OURS));
    // Goes through the whole handshake with a wrong password, as if nothing were wrong.
    let keys = Arc::new(KeyPair::generate());
    let own = Arc::clone(&keys);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let wrong = JoinPassword::new(THEIRS).unwrap();
        for stream in listener.incoming().flatten() {
            let _ = Channel::accept(stream, &own.secret, Some(&wrong));
        }
    });
    assert_eq!(a.node.announce_to("127.0.0.1", port, None).unwrap_err(), WRONG_PASSWORD);

    // Not even if it is already in the list of nodes we use.
    a.node.table.lock().unwrap().upsert_direct(NodeEntry::new(keys.public_key_hex(), "127.0.0.1".into(), port));
    let src = a.dir.join("f.bin");
    fs::write(&src, vec![1u8; 60_000]).unwrap();
    let report = send_file(&a.node, &a.keys.secret, &KeyPair::generate().public_key_hex(), &src, 1, &mut noop).unwrap();
    assert_eq!(report.min_remote_replicas, 0);
}

#[test]
fn connecting_to_a_node_gives_nothing_to_test_guesses_against() {
    let a = spawn("ga", Some(OURS));
    // The answer reads the same whatever password we use, so it does not depend on it.
    for guess in [[1u8; 32], [2u8; 32]] {
        let secret = KeyPair::generate().secret;
        let mut hs = snow::Builder::new("Noise_XXpsk3_25519_ChaChaPoly_SHA256".parse().unwrap())
            .prologue(b"amny-node-v2").unwrap()
            .local_private_key(&secret.0).unwrap()
            .psk(3, &guess).unwrap()
            .build_initiator().unwrap();
        let (mut buf, mut out) = ([0u8; 1024], [0u8; 1024]);
        let mut s = dial("127.0.0.1", a.node.port, 3).unwrap();
        let n = hs.write_message(&[], &mut buf).unwrap();
        use std::io::{Read, Write};
        s.write_all(&(n as u16).to_be_bytes()).unwrap();
        s.write_all(&buf[..n]).unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).unwrap();
        let answer = &mut buf[..u16::from_be_bytes(len) as usize];
        s.read_exact(answer).unwrap();
        hs.read_message(answer, &mut out).expect("should not depend on the password");
    }
}

#[test]
fn setting_a_password_shuts_out_nodes_that_are_already_connected() {
    let a = spawn("ca", None);
    let friend = spawn("cb", None);
    let stranger = spawn("cc", None);
    for t in [&friend, &stranger] { t.node.join(&address(&a)).unwrap(); }
    assert_eq!(a.node.node_count(), 2);
    let put = |i: u8| Message::Put {
        position: hex::encode([i; 32]), version: FRAGMENT_VERSION, expires_at: now_secs() + 600, token_hash: [0; 32],
    };
    let mut c = connect(&a, None).unwrap();
    write_frame(&mut c, &put(1), b"x").unwrap();
    assert!(matches!(read_frame(&mut c), Ok((Message::Ack, _))));

    a.node.set_join_password(Some(OURS)).unwrap();
    assert_eq!(a.node.node_count(), 0, "nobody is used until they have shown that they know it");
    let _ = write_frame(&mut c, &put(2), b"x");
    assert!(read_frame(&mut c).is_err());
    assert_eq!(a.node.store.lock().unwrap().count(), 1);

    a.node.gossip_once();
    assert_eq!(a.node.password_problem().unwrap().1, HAS_NO_PASSWORD);
    for _ in 0..6 {
        friend.node.gossip_once();
        stranger.node.gossip_once();
    }
    // By now a is no longer listed, and another node is reached. The reason must stay.
    let a_key = a.keys.public_key_hex();
    assert_eq!(friend.node.known_nodes().len(), 1);
    assert!(friend.node.known_nodes()[0].public_key != a_key);
    assert_eq!(friend.node.password_problem(), Some((a_key, NEEDS_PASSWORD.to_string())));

    friend.node.set_join_password(Some(OURS)).unwrap();
    friend.node.join(&address(&a)).unwrap();
    for _ in 0..3 { a.node.gossip_once(); }
    let known = a.node.known_nodes();
    assert_eq!(known.len(), 1);
    assert!(known[0].checked && known[0].public_key == friend.keys.public_key_hex());
    assert!(a.node.password_problem().is_none_or(|(key, _)| key != friend.keys.public_key_hex()));

    a.node.set_join_password(None).unwrap();
    assert_eq!(a.node.password_problem(), None);
    stranger.node.join(&address(&a)).unwrap();
}

#[test]
fn it_is_remembered_but_not_readable_on_disk() {
    let a = spawn("da", Some(OURS));
    a.node.shutdown();
    for file in fs::read_dir(&a.dir).unwrap().flatten().filter(|f| f.path().is_file()) {
        let data = fs::read(file.path()).unwrap();
        assert!(!data.windows(OURS.len()).any(|w| w == OURS.as_bytes()), "in {:?}", file.path());
    }
    let again = Node::start(&a.keys, 0, a.dir.clone()).unwrap();
    assert_eq!(again.join_password().as_deref(), Some(OURS));
    again.shutdown();

    // Unreadable must not mean open.
    let err = Node::start(&KeyPair::generate(), 0, a.dir.clone()).err().expect("another key cannot read it");
    assert!(err.contains("join.password"), "got: {}", err);
    let path = a.dir.join("join.password");
    fs::write(&path, b"short").unwrap();
    assert!(Node::start(&a.keys, 0, a.dir.clone()).is_err());

    let b = spawn("db", Some(OURS));
    b.node.set_join_password(None).unwrap();
    b.node.shutdown();
    assert_eq!(Node::start(&b.keys, 0, b.dir.clone()).unwrap().join_password(), None);
}

#[test]
fn passwords_are_checked_and_made_up() {
    let a = spawn("va", Some(OURS));
    for bad in ["", "too short", "elevenchars", "with a tab\there", "caf\u{e9} caf\u{e9} caf\u{e9}", &"x".repeat(129)] {
        assert!(a.node.set_join_password(Some(bad)).is_err(), "should refuse '{}'", bad);
    }
    assert_eq!(a.node.join_password().as_deref(), Some(OURS), "a refused one changes nothing");
    a.node.set_join_password(Some(&format!("  {} ", OURS))).unwrap();
    assert_eq!(a.node.join_password().as_deref(), Some(OURS));

    let made: std::collections::HashSet<String> = (0..1000).map(|_| JoinPassword::generate()).collect();
    assert_eq!(made.len(), 1000);
    assert!(made.iter().all(|p| p.len() == 24 && p.split('-').all(|g| g.len() == 4)));
    let groups: std::collections::HashSet<&str> = made.iter().flat_map(|p| p.split('-')).collect();
    assert!(groups.len() > 4900, "every part should be random, but only {} of 5000 differ", groups.len());
    a.node.set_join_password(made.iter().next().map(|p| p.as_str())).unwrap();
}
