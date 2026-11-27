//! The builder output for each fixture must stay byte-identical.
//!
//! Regenerate with `UPDATE_GOLDEN=1 cargo test --test golden` only for a deliberate format change.
//! Any other value, including `0` or an empty string, compares without writing.

use ndb_note_rs::NdbNoteBuf;
use std::path::PathBuf;

#[path = "../benches/fixtures.rs"]
mod fixtures;

#[test]
fn builder_output_matches_golden_bytes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden");
    for fx in fixtures::all() {
        let from_json = NdbNoteBuf::from_json(&fx.json).unwrap();
        let event = from_json.as_ndb_note().to_event().unwrap();
        let from_event = NdbNoteBuf::from_event(&event).unwrap();
        assert_eq!(from_json, from_event, "{}", fx.name);

        let path = dir.join(format!("{}.bin", fx.name));
        if std::env::var_os("UPDATE_GOLDEN").is_some_and(|value| value == "1") {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(&path, from_json.as_bytes()).unwrap();
        }
        let golden = std::fs::read(&path).unwrap();
        assert_eq!(from_json.as_bytes(), golden, "{}", fx.name);
        assert_eq!(from_json.as_ndb_note().to_json_string().unwrap(), fx.json);
    }
}
