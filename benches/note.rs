use criterion::{Criterion, criterion_group, criterion_main};
use ndb_note_rs::{Event, NdbNote, NdbNoteBuf, TagElement};
use std::hint::black_box;

mod fixtures;

struct Prepared {
    name: &'static str,
    json: String,
    event: Event,
    buf: NdbNoteBuf,
}

fn prepared() -> Vec<Prepared> {
    fixtures::all()
        .into_iter()
        .map(|fx| {
            let buf = NdbNoteBuf::from_json(&fx.json).unwrap();
            let event = buf.as_ndb_note().to_event().unwrap();
            Prepared {
                name: fx.name,
                json: fx.json,
                event,
                buf,
            }
        })
        .collect()
}

/// The 32-byte value of the last `p` tag, so a filter scans every tag before it matches.
fn last_p(note: NdbNote<'_>) -> [u8; 32] {
    let mut found = None;
    for tag in note.tags() {
        let elems = tag
            .unwrap()
            .elements()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        if let [TagElement::Text("p"), TagElement::Id(id), ..] = elems[..] {
            found = Some(*id);
        }
    }
    found.expect("fixture has a p tag")
}

fn build(c: &mut Criterion) {
    let all = prepared();
    let mut group = c.benchmark_group("build");
    for p in &all {
        group.bench_function(format!("from_json/{}", p.name), |b| {
            b.iter(|| NdbNoteBuf::from_json(black_box(&p.json)).unwrap())
        });
        group.bench_function(format!("from_event/{}", p.name), |b| {
            b.iter(|| NdbNoteBuf::from_event(black_box(&p.event)).unwrap())
        });
        // A caller that holds event data in its own type: copy it into an `Event`, or borrow it.
        group.bench_function(format!("clone_from_event/{}", p.name), |b| {
            b.iter(|| NdbNoteBuf::from_event(&black_box(&p.event).clone()).unwrap())
        });
        group.bench_function(format!("from_event_ref/{}", p.name), |b| {
            b.iter(|| NdbNoteBuf::from_event_ref(&black_box(&p.event).as_event_ref()).unwrap())
        });
    }
    group.finish();
}

fn read(c: &mut Criterion) {
    let all = prepared();
    let mut group = c.benchmark_group("read");
    for p in &all {
        let bytes = p.buf.as_bytes();
        group.bench_function(format!("validate/{}", p.name), |b| {
            b.iter(|| NdbNote::from_bytes(black_box(bytes)).unwrap())
        });
        group.bench_function(format!("to_event/{}", p.name), |b| {
            b.iter(|| p.buf.as_ndb_note().to_event().unwrap())
        });
        group.bench_function(format!("to_json_string/{}", p.name), |b| {
            b.iter(|| p.buf.as_ndb_note().to_json_string().unwrap())
        });
        let mut out = String::new();
        group.bench_function(format!("write_json_reuse/{}", p.name), |b| {
            b.iter(|| {
                out.clear();
                p.buf.as_ndb_note().write_json(&mut out).unwrap();
                black_box(out.len())
            })
        });
        group.bench_function(format!("collect_trusted/{}", p.name), |b| {
            b.iter(|| {
                let note = black_box(p.buf.as_trusted_ndb_note());
                note.tags()
                    .map(|tag| tag.elements().collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            })
        });
    }
    group.finish();
}

/// Match a `#p` filter: is the target pubkey in any `p` tag?
fn filter(c: &mut Criterion) {
    let all = prepared();
    let mut group = c.benchmark_group("filter_p");
    for p in all.iter().filter(|p| matches!(p.name, "kind1" | "kind3")) {
        let target = last_p(p.buf.as_ndb_note());
        group.bench_function(format!("elements/{}", p.name), |b| {
            b.iter(|| {
                let note = black_box(p.buf.as_ndb_note());
                let hit = note.tags().any(|tag| {
                    let mut elems = tag.unwrap().elements();
                    elems.next().unwrap().unwrap() == TagElement::Text("p")
                        && elems.next().unwrap().unwrap() == TagElement::Id(&target)
                });
                assert!(hit);
            })
        });
        group.bench_function(format!("trusted_elements/{}", p.name), |b| {
            b.iter(|| {
                let note = black_box(p.buf.as_trusted_ndb_note());
                let hit = note.tags().any(|tag| {
                    let mut elems = tag.elements();
                    elems.next() == Some(TagElement::Text("p"))
                        && elems.next() == Some(TagElement::Id(&target))
                });
                assert!(hit);
            })
        });
        group.bench_function(format!("letter_get/{}", p.name), |b| {
            b.iter(|| {
                let note = black_box(p.buf.as_ndb_note());
                let hit = note.tags().any(|tag| {
                    let tag = tag.unwrap();
                    tag.letter() == Some(b'p') && tag.get(1) == Some(Ok(TagElement::Id(&target)))
                });
                assert!(hit);
            })
        });
        group.bench_function(format!("trusted_letter_get/{}", p.name), |b| {
            b.iter(|| {
                let note = black_box(p.buf.as_trusted_ndb_note());
                let hit = note.tags().any(|tag| {
                    tag.letter() == Some(b'p') && tag.get(1) == Some(TagElement::Id(&target))
                });
                assert!(hit);
            })
        });
    }
    group.finish();
}

criterion_group!(benches, build, read, filter);
criterion_main!(benches);
