//! Deterministic Nostr events shared by the benches, the allocation report, and the golden test.

#![allow(dead_code)]

pub struct Fixture {
    pub name: &'static str,
    pub json: String,
}

/// Deterministic 64-character lowercase hex value.
fn hex64(seed: u64) -> String {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = String::with_capacity(64);
    for _ in 0..64 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.push(char::from_digit((state & 0xf) as u32, 16).unwrap());
    }
    out
}

fn sig(seed: u64) -> String {
    hex64(seed) + &hex64(seed + 1)
}

fn event(seed: u64, kind: u32, tags: &[Vec<String>], content: &str) -> String {
    let tags = tags
        .iter()
        .map(|tag| {
            let elems = tag
                .iter()
                .map(|e| format!("{e:?}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("[{elems}]")
        })
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"id":"{}","pubkey":"{}","created_at":{},"kind":{kind},"tags":[{tags}],"content":{content:?},"sig":"{}"}}"#,
        hex64(seed),
        hex64(seed + 100),
        1_700_000_000 + seed,
        sig(seed + 200),
    )
}

fn tag(elems: &[&str]) -> Vec<String> {
    elems.iter().map(|e| (*e).to_owned()).collect()
}

/// kind 1 text note replying to a thread: `e` with relay hint and marker, two `p`.
pub fn kind1() -> Fixture {
    let tags = [
        tag(&["e", &hex64(1), "wss://relay.damus.io", "root"]),
        tag(&["p", &hex64(2)]),
        tag(&["p", &hex64(3)]),
    ];
    let content = "おはようございます。今日は ndb_note のベンチマークを取っています。\
                   Rust の no_std 対応も試してみるつもりです。nostr:npub1example よろしく!";
    Fixture {
        name: "kind1",
        json: event(10, 1, &tags, content),
    }
}

/// kind 3 contact list with 200 `p` tags.
pub fn kind3() -> Fixture {
    let tags = (0..200)
        .map(|i| tag(&["p", &hex64(1000 + i)]))
        .collect::<Vec<_>>();
    Fixture {
        name: "kind3",
        json: event(20, 3, &tags, ""),
    }
}

/// kind 7 reaction with one `e` tag.
pub fn kind7() -> Fixture {
    Fixture {
        name: "kind7",
        json: event(30, 7, &[tag(&["e", &hex64(4)])], "+"),
    }
}

/// kind 0 metadata: about 600 bytes of JSON content, no tags.
pub fn kind0() -> Fixture {
    let content = r#"{"name":"bench","display_name":"Benchmark User","about":"This profile exists to measure how ndb_note packs metadata. It carries a long about field with several sentences so that the content lands in the strings table and dominates the note size, much like real kind 0 events do on public relays.","picture":"https://example.com/avatar/bench-user-profile-picture.png","banner":"https://example.com/banner/bench-user-banner-image.jpg","website":"https://example.com/","nip05":"bench@example.com","lud16":"bench@example.com","bot":false}"#;
    Fixture {
        name: "kind0",
        json: event(40, 0, &[], content),
    }
}

/// kind 1 with many short text tag values that go to the strings table.
pub fn text_tags() -> Fixture {
    let tags = [
        tag(&["e", &hex64(5), "wss://relay.damus.io", "root"]),
        tag(&["e", &hex64(6), "wss://nos.lol", "reply"]),
        tag(&["p", &hex64(7), "wss://relay.nostr.band"]),
        tag(&["t", "nostr"]),
        tag(&["t", "rust"]),
        tag(&["t", "benchmark"]),
        tag(&["r", "https://github.com/damus-io/nostrdb"]),
        tag(&["client", "ndb-note-rs-bench"]),
        tag(&["subject", "measuring the builder"]),
        tag(&["alt", "A short text note used as a benchmark fixture"]),
    ];
    Fixture {
        name: "text_tags",
        json: event(50, 1, &tags, "hello with many text tags"),
    }
}

pub fn all() -> Vec<Fixture> {
    vec![kind1(), kind3(), kind7(), kind0(), text_tags()]
}
