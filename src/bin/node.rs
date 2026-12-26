use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use amny::crypto::contacts::ContactBook;
use amny::network::channel::{HAS_NO_PASSWORD, NEEDS_PASSWORD, WRONG_PASSWORD};
use amny::network::p2p::local_ip;
use amny::network::password::JoinPassword;
use amny::node::disk::free_space;
use amny::node::explain::{address_note, key_note, nothing_found, offline_note, skipped_note};
use amny::node::runtime::{Node, DEFAULT_PORT};
use amny::node::transfer::{receive_next, send_next, Received, Sequences};

// Hides the input (used for passwords)
fn prompt_raw(label: &str) -> Result<String, String> {
    rpassword::prompt_password(label).map_err(|e| format!("Failed to read password: {}", e))
}

// Everything else: visible input, strips quotes and invisible characters
fn prompt(label: &str) -> Result<String, String> {
    print!("{}", label);
    std::io::stdout().flush().ok();

    let mut s = String::new();
    std::io::stdin()
        .read_line(&mut s)
        .map_err(|_| "Failed to read input".to_string())?;
        
    let raw = s.trim_end_matches(&['\r', '\n'][..]).to_string();
    let cleaned: String = raw
        .chars()
        .filter(|c| {
            !matches!(*c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{feff}' | '"')
        })
        .collect();
    Ok(cleaned.trim().to_string())
}

fn may_be_seen() -> bool {
    println!("No other node can pass the pieces along right now. The nodes that keep them would see your IP address.");
    prompt("Type yes to go on anyway: ").is_ok_and(|answer| answer.eq_ignore_ascii_case("yes"))
}

fn short(key: &str) -> &str {
    key.get(..12).unwrap_or(key)
}

fn show_relay(node: &Node) {
    let Some(p2p) = node.p2p() else {
        println!("libp2p is not running.");
        return;
    };
    if node.relay().is_none() {
        println!("No relay is set. Nodes on other networks may not be able to reach this one.");
    } else if p2p.home.wait_for_relay(Duration::from_secs(8)) {
        println!("Reachable through the relay. Other nodes can join through:");
        println!("{}", p2p.home.relayed_address().unwrap_or_default());
    } else {
        println!("The relay is not answering. This node keeps trying.");
    }
}

const TELL_THE_OTHERS: &str = "Everyone in your network has to type once: password <the join password>";

/// Joins a network, and asks for its join password if we do not have the right one.
fn join(node: &Node, bootstrap: &str) -> Result<(), String> {
    let before = node.join_password();
    let mut result = node.join(bootstrap);
    while matches!(&result, Err(e) if e == NEEDS_PASSWORD || e == WRONG_PASSWORD) {
        println!("{}.", result.unwrap_err());
        let password = prompt("Join password (Enter to skip): ")?;
        if password.is_empty() {
            // Go back to what we had rather than keep one that does not work.
            if node.join_password() != before { node.set_join_password(before.as_deref())?; }
            println!("Not joined. To try again, type: password <the join password>");
            return Ok(());
        }
        result = match node.set_join_password(Some(&password)) {
            Ok(()) => node.join(bootstrap),
            Err(e) => {
                println!("{}.", e);
                Err(WRONG_PASSWORD.to_string())
            }
        };
    }
    match result {
        Ok(n) => println!("Joined through {}. Known nodes: {}", bootstrap, n),
        Err(e) => {
            println!("Could not join through {}: {}", bootstrap, e);
            if e == HAS_NO_PASSWORD { println!("{}", TELL_THE_OTHERS); }
        }
    }
    Ok(())
}

fn show_password_problem(node: &Node) {
    if let Some((key, problem)) = node.password_problem() {
        println!("Note: node {}... could not be reached. {}.", short(&key), problem);
        if problem == HAS_NO_PASSWORD { println!("{}", TELL_THE_OTHERS); }
    }
}

/// `wanted` is what was typed after `password`.
fn password_command(node: &Node, wanted: &str) -> Result<(), String> {
    let current = node.join_password();
    let password = match wanted {
        "" => {
            match &current {
                Some(p) => println!("The join password of your network is: {}\nGive it only to people you want in it.", p),
                None => println!("Your node has no join password, so anyone who can reach it can join."),
            }
            println!("Create one:    password new\nEnter one:     password <the join password>\nStop using it: password off");
            return Ok(());
        }
        "off" => None,
        "new" => {
            if current.is_some() && prompt("This shuts out everyone until they enter the new one. Type yes to go on: ")? != "yes" {
                println!("Nothing changed.");
                return Ok(());
            }
            Some(JoinPassword::generate())
        }
        typed => Some(typed.to_string()),
    };
    node.set_join_password(password.as_deref())?;
    match node.join_password() {
        Some(p) => println!("The join password is now: {}\nNodes without it can no longer connect to this one.\n{}", p, TELL_THE_OTHERS),
        None => println!("The join password is off. Anyone who can reach this node can join."),
    }
    match node.saved_bootstrap() {
        Some(bootstrap) => join(node, &bootstrap),
        None => {
            node.gossip_once();
            Ok(())
        }
    }
}

fn run() -> Result<(), String> {
    println!("----------------------------------------");
    println!("AMNY/1 node");
    println!("----------------------------------------\n");

    let args: Vec<String> = env::args().collect();

    let port: u16 = match args.get(1) {
        Some(p) => p.parse().map_err(|_| "Port must be a number".to_string())?,
        None => {
            let s = prompt(&format!("Port [{}]: ", DEFAULT_PORT))?;
            if s.is_empty() {
                DEFAULT_PORT
            } else {
                s.parse().map_err(|_| "Port must be a number".to_string())?
            }
        }
    };

    // Each port gets its own folder, so several nodes can run on one machine.
    let dir = PathBuf::from("amny_data").join(port.to_string());
    fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {}", dir.display(), e))?;
    let key_path = dir.join("node.key");
    let contacts_path = dir.join("contacts.json");
    let sequences_path = dir.join("sequences.json");
    let out_dir = dir.join("received");

    let is_new = !key_path.exists();
    let password_prompt = if is_new {
        "Enter new keystore password: "
    } else {
        "Keystore password: "
    };
    
    let password = prompt_raw(password_prompt)?;
    
    // N5 Fix: Confirm password on creation
    if is_new {
        let confirm = prompt_raw("Confirm password: ")?;
        if password != confirm {
            return Err("Passwords do not match. Aborting.".to_string());
        }
    }

    let keys = amny::crypto::keystore::load_or_generate(
        key_path.to_str().ok_or("Bad path")?,
        &password,
    )?;
    let my_hex = keys.public_key_hex();
    println!("\nYour public key:\n{}\n", my_hex);

    let node = Node::start(&keys, port, dir.clone())?;
    // One answer counts for everything a command does.
    let answer: Arc<Mutex<Option<bool>>> = Arc::default();
    let remembered = Arc::clone(&answer);
    node.ask_before_being_seen(move || *remembered.lock().unwrap().get_or_insert_with(may_be_seen));

    // libp2p is tried first for every connection. Without it, plain TCP still works.
    if let Err(e) = node.enable_p2p() {
        println!("libp2p is off: {}", e);
    } else if node.relay().is_some() {
        println!("Connecting to the relay...");
        show_relay(&node);
    }

    // Joining: one address of any running node is enough.
    let saved = node.saved_bootstrap();
    let bootstrap = match args.get(2) {
        Some(b) => b.clone(),
        None => {
            let label = match &saved {
                Some(s) => format!("Join through (host:port or libp2p address) [{}] (Enter to keep, - for none): ", s),
                None => "Join through (host:port or libp2p address), or Enter if this is the first node: ".to_string(),
            };
            let s = prompt(&label)?;
            if s.is_empty() {
                saved.clone().unwrap_or_default()
            } else if s == "-" {
                node.set_bootstrap(None);
                String::new()
            } else {
                s
            }
        }
    };

    if bootstrap.is_empty() {
        let n = Arc::clone(&node);
        thread::spawn(move || n.gossip_once()); // reconnect to nodes remembered from last time
    } else {
        join(&node, &bootstrap)?;
    }
    if let Some(ip) = local_ip() {
        println!("Other nodes can join through: {}:{}", ip, node.port);
    }
    if let Some(address) = node.p2p().and_then(|p| p.home.relayed_address()) {
        println!("From anywhere, they can join through:\n{}", address);
    }

    let mut contacts = ContactBook::load(contacts_path.to_str().ok_or("Bad path")?);
    let mut sequences = Sequences::load(&sequences_path, &my_hex);

    println!("\nCommands:");
    println!("  me                          show your public key");
    println!("  add <name> <public_key>     save a contact");
    println!("  contacts                    list contacts");
    println!("  send <contact> <file>       send a file");
    println!("  receive <contact> [name]    collect files a contact sent you");
    println!("  limit [MB]                  show or set how much this node stores");
    println!("  relay [address]             show or set the relay that makes this node reachable");
    println!("  password [new|off|<text>]   show or set the password others need to join");
    println!("  nodes | status | exit\n");

    loop {
        let input = prompt("> ")?;
        *answer.lock().unwrap() = None;
        if input.is_empty() {
            continue;
        }
        let parts: Vec<&str> = input.splitn(3, ' ').collect();

        match parts[0] {
            "me" => println!("{}", my_hex),

            "add" => {
                if parts.len() < 3 {
                    println!("Usage: add <name> <public_key>");
                    continue;
                }
                let key = parts[2].trim().to_lowercase();
                if key.len() != 64 || !key.chars().all(|c| c.is_ascii_hexdigit()) {
                    println!("A public key is 64 hex characters. Check what you pasted.");
                    continue;
                }
                if key == my_hex {
                    println!("That is your own key.");
                    continue;
                }
                                if let Some(existing) = contacts.get(parts[1]) {
                    if existing.public_key_hex != key {
                        println!(
                            "WARNING: The key for '{}' is changing. If you did not reset their node, this could be a man-in-the-middle attack.",
                            parts[1]
                        );
                    }
                }

                contacts.add(parts[1].to_string(), key);
                match contacts.save(contacts_path.to_str().ok_or("Bad path")?) {
                    Ok(_) => println!("Saved contact {}", parts[1]),
                    Err(e) => println!("Error: {}", e),
                }
            }

            "contacts" => {
                if contacts.is_empty() {
                    println!("No contacts yet. Use: add <name> <public_key>");
                }
                for c in contacts.list() {
                    println!("  {}  {}...", c.name, short(&c.public_key_hex));
                }
            }

            "send" => {
                if parts.len() < 3 {
                    println!("Usage: send <contact> <file>");
                    continue;
                }
                let contact = match contacts.get(parts[1]) {
                    Some(c) => c.clone(),
                    None => {
                        println!("No contact named '{}'", parts[1]);
                        continue;
                    }
                };
                if let Some(note) = key_note(&contact.name, &contact.public_key_hex, &node.known_nodes()) {
                    println!("Note: {}\n", note);
                }
                println!("Henzifying...");
                let mut progress = |m: &str| println!("{}", m);
                match send_next(
                    &node,
                    &keys.secret,
                    &contact.public_key_hex,
                    Path::new(parts[2]),
                    &mut sequences,
                    &sequences_path,
                    &mut progress,
                ) {
                    Ok(r) => {
                        println!(
                            "Sent {} bytes as {} fragments. Every fragment has at least {} copies.",
                            r.bytes, r.fragments, r.min_replicas
                        );
                        if r.min_remote_replicas == 0 {
                            println!("Warning: some fragments exist only on this machine.");
                            println!("Keep this node running until {} collects the file.", contact.name);
                        } else {
                            println!("{} can collect it even if this node goes offline.", contact.name);
                        }
                        if let Some(note) = address_note(r.seen_by, r.middle_holds) { println!("{}", note); }
                    }
                    Err(e) => println!("Error: {}", e),
                }
            }

            "receive" => {
                if parts.len() < 2 {
                    println!("Usage: receive <contact> [save_as]");
                    continue;
                }
                let contact = match contacts.get(parts[1]) {
                    Some(c) => c.clone(),
                    None => {
                        println!("No contact named '{}'", parts[1]);
                        continue;
                    }
                };
                let mut name_override = parts.get(2).map(|s| s.to_string());
                let mut count = 0;
                loop {
                    let start = sequences.get(&contact.public_key_hex).received + 1;
                    let mut progress = |m: &str| println!("{}", m);
                    match receive_next(
                        &node,
                        &keys.secret,
                        &contact.public_key_hex,
                        start,
                        &out_dir,
                        name_override.as_deref(),
                        &mut progress,
                    ) {
                        Ok(Received::File(r)) => {
                            sequences.set_received(&contact.public_key_hex, r.sequence);
                            if let Err(e) = sequences.save(&sequences_path) {
                                println!("Warning: {}", e);
                            }
                            println!("Saved {} ({} bytes) to {}", r.filename, r.bytes, r.saved_to.display());
                            if let Some(note) = address_note(r.seen_by, r.middle_holds) { println!("{}", note); }
                            name_override = None;
                            count += 1;
                        }
                        Ok(Received::Nothing { unreachable, skipped }) => {
                            let known = node.known_nodes();
                            if count == 0 {
                                println!("{}", nothing_found(&contact.name, &contact.public_key_hex, &my_hex, &known, &unreachable, skipped));
                                show_password_problem(&node);
                            } else {
                                for note in [offline_note(&unreachable, node.node_count()), skipped_note(skipped)].into_iter().flatten() {
                                    println!("{}\nThere may be more files waiting there.", note);
                                }
                            }
                            break;
                        }
                        Err(e) => {
                            println!("Error: {}", e);
                            break;
                        }
                    }
                }
            }

            "nodes" => {
                let nodes = node.known_nodes();
                if nodes.is_empty() {
                    println!("No other nodes known. Fragments you send stay on this machine.");
                }
                for e in nodes {
                    let direct = if e.has_direct_address() { format!("{}:{}", e.ip, e.port) } else { "no TCP address".to_string() };
                    let libp2p = match node.p2p().and_then(|p| p.home.is_direct(&e.p2p)) {
                        Some(true) => "  libp2p: direct",
                        Some(false) => "  libp2p: through relay",
                        None => "",
                    };
                    println!(
                        "  {}...  {}{}{}",
                        short(&e.public_key),
                        direct,
                        libp2p,
                        match (e.checked, e.failures) {
                            (false, _) => "  (not reached, so not used)",
                            (true, 0) => "",
                            (true, _) => "  (not responding)",
                        }
                    );
                }
                show_password_problem(&node);
            }

            "password" => {
                if let Err(e) = password_command(&node, input["password".len()..].trim()) {
                    println!("Error: {}", e);
                }
            }

            "status" => {
                let (frags, bytes, nodes, up) = node.status_line();
                println!("Node      {}...", short(&my_hex));
                println!("Port      {}", node.port);
                println!(
                    "Holding   {} fragments, {} MB of {} MB limit",
                    frags,
                    bytes / (1024 * 1024),
                    node.store_limit_bytes() / (1024 * 1024)
                );
                println!("Known     {} other nodes", nodes);
                println!("Network   {}", if node.join_password().is_some() { "needs a join password" } else { "open to anyone" });
                println!("Uptime    {}h {}m", up / 3600, (up % 3600) / 60);
            }

            "limit" => match parts.get(1).map(|v| v.trim().parse::<u64>()) {
                None => println!(
                    "This node keeps up to {} MB of fragments. Change it with: limit <MB>",
                    node.store_limit_bytes() / (1024 * 1024)
                ),
                Some(Ok(mb)) if mb >= 64 => {
                    let requested_bytes = mb * 1024 * 1024;
                    if let Some(free_bytes) = free_space(&node.dir) {
                        // N3 Fix: Compare the NEW data against free space, not the total limit.
                        let additional_needed = requested_bytes.saturating_sub(node.store_limit_bytes());
                        let safe_max = (free_bytes as f64 * 0.9) as u64;
                        
                        if additional_needed > safe_max {
                            println!(
                                "Error: You requested {} MB, but this drive only has {} MB free.",
                                mb,
                                free_bytes / (1024 * 1024)
                            );
                            println!("To protect your system, AMNY limits storage to 90% of your free space.");
                            continue;
                        }
                    } else {
                        println!("Warning: Could not read disk space. Setting limit anyway.");
                    }

                    node.set_store_limit(requested_bytes);
                    println!("Limit set to {} MB. It is remembered for next time.", mb);
                }
                _ => println!("Give a whole number of MB, at least 64. Example: limit 6000"),
            },

            "exit" => {
                node.save_table();
                println!("Shutting down.");
                node.shutdown();
                break;
            }

            "relay" => match parts.get(1) {
                None => {
                    show_relay(&node);
                    println!("Change it with: relay <address>  (or 'relay -' to stop using one)");
                }
                Some(&address) => match node.set_relay(Some(address.to_string()).filter(|a| a != "-")) {
                    Ok(()) => show_relay(&node),
                    Err(e) => println!("Error: {}", e),
                },
            },

            "advertise" => match parts.get(1) {
                None => {
                    if let Some(addr) = node.advertised_addr() {
                        println!("This node is advertising itself as: {}", addr);
                    } else {
                        println!("This node is not advertising an address.");
                    }
                    println!("Change it with: advertise <host:port>  (or 'advertise -' to clear)");
                }
                Some(&"-") => match node.set_advertised_addr(None) {
                    Ok(()) => println!("Advertised address cleared."),
                    Err(e) => println!("Error: {}", e),
                },
                Some(&addr) => match node.set_advertised_addr(Some(addr.to_string())) {
                    Ok(()) => println!("Advertised address set to: {}", addr),
                    Err(e) => println!("Error: {}", e),
                },
            },

            _ => println!("Unknown command."),
        }
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("\nError: {}", e);
        eprintln!("\nPress Enter to exit.");
        let mut p = String::new();
        std::io::stdin().read_line(&mut p).ok();
        std::process::exit(1);
    }
}