//! Says what may be wrong when a file does not turn up, so nobody has to guess.

use crate::network::nodes::NodeEntry;

fn short(key: &str) -> &str {
    key.get(..12).unwrap_or(key)
}

/// A file is tied to both people's keys. With an outdated key on either side it is never
/// found, and neither side can see why. An unknown key is the only hint there is.
pub fn key_note(name: &str, key: &str, known: &[NodeEntry]) -> Option<String> {
    if known.iter().any(|e| e.public_key.eq_ignore_ascii_case(key)) {
        return None;
    }
    Some(format!(
        "No node you know has the key you saved for {name} ({}...).\n\
         That is normal while {name}'s node is offline. But if {name} set up AMNY again, their key changed.\n\
         Ask them to type 'me', and if the key is different, save it with: add {name} <key>",
        short(key)
    ))
}

/// `unreachable` are the keys of nodes that did not answer, out of `known` nodes.
pub fn offline_note(unreachable: &[String], known: usize) -> Option<String> {
    if unreachable.is_empty() {
        return None;
    }
    let keys: Vec<String> = unreachable.iter().map(|k| format!("{}...", short(k))).collect();
    Some(format!(
        "{} of {} other nodes did not answer: {}",
        unreachable.len(),
        known.max(unreachable.len()),
        keys.join(", ")
    ))
}

/// `skipped` is how many nodes we left out, because they would have seen our IP address.
pub fn skipped_note(skipped: usize) -> Option<String> {
    (skipped > 0).then(|| format!(
        "{skipped} other node{} not asked, because {} would have seen your IP address.\n\
         Try again when at least 2 other nodes are online.",
        if skipped == 1 { " was" } else { "s were" },
        if skipped == 1 { "it" } else { "they" },
    ))
}

/// `seen_by` is how many nodes we had to connect to ourselves for a transfer, and
/// `middle_holds` whether a node in between may keep pieces too.
pub fn address_note(seen_by: usize, middle_holds: bool) -> Option<String> {
    let mut notes = Vec::new();
    if seen_by > 0 {
        notes.push(format!(
            "Note: {seen_by} of the nodes that keep the pieces saw your IP address, because no other node\n\
             could pass them along. That takes at least 2 other nodes that are online and up to date."
        ));
    }
    if middle_holds {
        notes.push(
            "Note: the node that passed the pieces along saw your IP address, and it may keep some of them too.\n\
             That does not happen with at least 5 other nodes online."
                .to_string(),
        );
    }
    (!notes.is_empty()).then(|| notes.join("\n"))
}

pub fn nothing_found(name: &str, key: &str, my_key: &str, known: &[NodeEntry], unreachable: &[String], skipped: usize) -> String {
    let used = known.iter().filter(|e| e.checked).count();
    let mut lines = vec![format!("Nothing from {name} yet.")];
    if used == 0 && unreachable.is_empty() {
        lines.push(
            "This node knows no other nodes it can reach, so it only looked on this computer.\n\
             Restart AMNY and join through a node that is running."
                .to_string(),
        );
    }
    if let Some(note) = offline_note(unreachable, used) {
        lines.push(format!("{note}\nA file may be waiting there. Try again when they are online."));
    }
    lines.extend(skipped_note(skipped));
    lines.extend(key_note(name, key, known));
    lines.push(format!("{name} must also have your current key saved. It is:\n{my_key}"));
    lines.join("\n\n")
}
