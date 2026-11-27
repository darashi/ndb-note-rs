//! Count heap allocations per operation for each benchmark fixture.
//!
//! Run with `cargo run --release --example alloc_report`. The counts are deterministic, so two
//! commits can be compared with `diff`.

use ndb_note_rs::{NdbNote, NdbNoteBuf, TagElement};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, AtomicUsize, Ordering::Relaxed};

#[path = "../benches/fixtures.rs"]
mod fixtures;

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);
static LIVE: AtomicIsize = AtomicIsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Relaxed);
        LIVE.fetch_add(layout.size() as isize, Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size() as isize, Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Relaxed);
        LIVE.fetch_add(new_size as isize - layout.size() as isize, Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

/// Run `f` and return its result with (allocation calls, bytes requested, bytes still live).
fn measure<T>(f: impl FnOnce() -> T) -> (T, usize, usize, isize) {
    let (a0, b0, l0) = (
        ALLOCS.load(Relaxed),
        ALLOC_BYTES.load(Relaxed),
        LIVE.load(Relaxed),
    );
    let out = f();
    let (a1, b1, l1) = (
        ALLOCS.load(Relaxed),
        ALLOC_BYTES.load(Relaxed),
        LIVE.load(Relaxed),
    );
    (out, a1 - a0, b1 - b0, l1 - l0)
}

fn table_strings(note: NdbNote<'_>) -> usize {
    let content = usize::from(note.content().unwrap().len() > 2);
    let tags: usize = note
        .tags()
        .map(|tag| {
            tag.unwrap()
                .elements()
                .filter(|e| matches!(e, Ok(TagElement::Text(s)) if s.len() > 2))
                .count()
        })
        .sum();
    content + tags
}

fn main() {
    println!(
        "{:<10} {:>5} {:>6} {:>7} | {:>16} | {:>16} | {:>16} | {:>16}",
        "fixture",
        "table",
        "len",
        "retain",
        "from_json n/B",
        "from_event n/B",
        "to_json n/B",
        "to_event n/B"
    );
    for fx in fixtures::all() {
        let (buf, fj_n, fj_b, retained) = measure(|| NdbNoteBuf::from_json(&fx.json).unwrap());
        let note = buf.as_ndb_note();
        let event = note.to_event().unwrap();
        let (_, fe_n, fe_b, _) = measure(|| NdbNoteBuf::from_event(&event).unwrap());
        let (json, tj_n, tj_b, _) = measure(|| note.to_json_string().unwrap());
        let (_, te_n, te_b, _) = measure(|| note.to_event().unwrap());
        assert_eq!(json, fx.json, "round trip");
        println!(
            "{:<10} {:>5} {:>6} {:>7} | {:>7} {:>8} | {:>7} {:>8} | {:>7} {:>8} | {:>7} {:>8}",
            fx.name,
            table_strings(note),
            buf.as_bytes().len(),
            retained,
            fj_n,
            fj_b,
            fe_n,
            fe_b,
            tj_n,
            tj_b,
            te_n,
            te_b
        );
    }
}
