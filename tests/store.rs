use std::fs;
use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
use wrtscope::series::Rules;
use wrtscope::store::{RunRecord, SnapshotRef, Store, StoreError};
use wrtscope::types::Site;

fn site() -> Site {
    Site::parse("home").unwrap()
}

fn snapshot(taken_ms: u64, collector: &str) -> Snapshot {
    Snapshot {
        schema: SCHEMA,
        collector: collector.to_owned(),
        site: "home".to_owned(),
        taken_ms,
        devices: Vec::new(),
    }
}

fn run(n: u64) -> RunRecord {
    RunRecord {
        started_ms: Some(n),
        collector: "c".to_owned(),
        ok: true,
        failed_devices: Vec::new(),
        error: None,
    }
}

fn setup() -> (tempfile::TempDir, Store) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::create(dir.path(), &site()).unwrap();
    (dir, store)
}

fn names(dir: &Path) -> Vec<String> {
    let mut all: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    all.sort();
    all
}

#[test]
fn round_trip_and_repeat() {
    let (dir, store) = setup();
    let snap = snapshot(1_709_210_096_007, "c");
    let a = store.append(&snap).unwrap();
    let b = store.append(&snap).unwrap();
    assert_eq!(a, b);
    let name = a.path.file_name().unwrap().to_str().unwrap();
    let hash: String = Sha256::digest(serde_json::to_vec(&snap).unwrap())[..8]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    assert_eq!(name, format!("20240229T123456.007Z-{hash}.json.zst"));
    assert_eq!(store.load(&a).unwrap(), snap);
    assert_eq!(names(&dir.path().join("sites/home/snapshots")), [name]);

    let reopened = Store::open(dir.path(), &site()).unwrap().unwrap();
    assert_eq!(reopened.list().unwrap(), [a]);
}

#[test]
fn list_sorts_and_ignores_other_files() {
    let (dir, store) = setup();
    let late = store.append(&snapshot(2000, "a")).unwrap();
    let early = store.append(&snapshot(1000, "b")).unwrap();
    let tie = store.append(&snapshot(1000, "c")).unwrap();
    let snapshots = dir.path().join("sites/home/snapshots");
    for foreign in [
        ".lock",
        ".1234.tmp",
        "notes.txt",
        "19700101T000000.000Z-xyz.json.zst",
    ] {
        fs::write(snapshots.join(foreign), "x").unwrap();
    }
    fs::create_dir(snapshots.join("19700101T000000.000Z-0000000000000000.json.zst")).unwrap();
    let mut first = [early, tie];
    first.sort_by(|a, b| a.path.cmp(&b.path));
    let [x, y] = first;
    assert_eq!(store.list().unwrap(), [x, y, late]);
}

#[test]
fn damage_is_detected_and_not_overwritten() {
    let (_dir, store) = setup();
    let snap = snapshot(5, "collector");
    let r = store.append(&snap).unwrap();
    let good = fs::read(&r.path).unwrap();
    let is_damaged = |r: &SnapshotRef| matches!(store.load(r), Err(StoreError::Damaged { .. }));

    let mut json = serde_json::to_vec(&snap).unwrap();
    let at = json.len() - 30;
    json[at] ^= 1;
    let tampered = zstd::encode_all(json.as_slice(), 0).unwrap();
    fs::write(&r.path, &tampered).unwrap();
    assert!(is_damaged(&r));
    assert!(matches!(
        store.append(&snap),
        Err(StoreError::Damaged { .. })
    ));
    assert_eq!(fs::read(&r.path).unwrap(), tampered);

    for len in [0, 3, good.len() / 2, good.len() - 1] {
        fs::write(&r.path, &good[..len]).unwrap();
        assert!(is_damaged(&r), "{len}");
    }
    let mut flipped = good.clone();
    flipped[0] ^= 1;
    fs::write(&r.path, flipped).unwrap();
    assert!(is_damaged(&r));
}

#[test]
fn renamed_to_another_time_is_damaged() {
    let (_dir, store) = setup();
    let r = store.append(&snapshot(5, "c")).unwrap();
    let name = r.path.file_name().unwrap().to_str().unwrap();
    let moved = r.path.with_file_name(name.replace("00.005Z", "00.006Z"));
    fs::rename(&r.path, &moved).unwrap();
    let listed = store.list().unwrap();
    assert!(matches!(
        store.load(&listed[0]),
        Err(StoreError::Damaged { .. })
    ));
}

#[test]
fn newer_schema_wins_over_parse_error() {
    let (dir, store) = setup();
    // A future layout: `devices` has another type.
    let json = format!(r#"{{"schema":{},"devices":"new"}}"#, SCHEMA + 1);
    let hash: String = Sha256::digest(json.as_bytes())[..8]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect();
    let path = dir.path().join(format!(
        "sites/home/snapshots/19700101T000000.000Z-{hash}.json.zst"
    ));
    fs::write(&path, zstd::encode_all(json.as_bytes(), 0).unwrap()).unwrap();
    let r = store.list().unwrap().remove(0);
    assert!(matches!(
        store.load(&r),
        Err(StoreError::NewerSchema { found, supported, .. }) if found == SCHEMA + 1 && supported == SCHEMA
    ));
}

#[test]
fn concurrent_appends() {
    let (dir, store) = setup();
    std::thread::scope(|s| {
        for t in 0..8u64 {
            let root = dir.path();
            s.spawn(move || {
                let store = Store::create(root, &site()).unwrap();
                for i in 0..5 {
                    store.append(&snapshot(i, "same")).unwrap();
                    store.append_run(&run(t * 10 + i)).unwrap();
                }
            });
        }
    });
    assert_eq!(store.list().unwrap().len(), 5);
    let (runs, bad) = store.runs().unwrap();
    assert_eq!((runs.len(), bad), (40, 0));
    assert_eq!(names(&dir.path().join("sites/home/snapshots")).len(), 5);
}

#[test]
fn held_lock_gives_locked() {
    let (dir, store) = setup();
    let lock = fs::File::create(dir.path().join("sites/home/.lock")).unwrap();
    lock.lock().unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(
        store.append(&snapshot(1, "c")),
        Err(StoreError::Locked(_))
    ));
    assert!(started.elapsed().as_secs() >= 4);
    assert!(store.list().unwrap().is_empty());
}

#[test]
fn torn_last_line() {
    let (dir, store) = setup();
    assert_eq!(store.runs().unwrap(), (Vec::new(), 0));
    store.append_run(&run(1)).unwrap();
    let path = dir.path().join("sites/home/collector_runs.jsonl");
    let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(b"{\"started_ms\":2,\"coll").unwrap();
    assert_eq!(store.runs().unwrap(), (vec![run(1)], 1));
    store.append_run(&run(3)).unwrap();
    assert_eq!(store.runs().unwrap(), (vec![run(1), run(3)], 1));
}

#[test]
fn open_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    assert!(Store::open(dir.path(), &site()).unwrap().is_none());
    assert!(names(dir.path()).is_empty());

    fs::create_dir_all(dir.path().join("sites/home")).unwrap();
    let store = Store::open(dir.path(), &site()).unwrap().unwrap();
    assert!(store.list().unwrap().is_empty());
    assert_eq!(store.runs().unwrap(), (Vec::new(), 0));
    assert!(names(&dir.path().join("sites/home")).is_empty());
}

#[cfg(unix)]
#[test]
fn permissions() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, store) = setup();
    let r = store.append(&snapshot(1, "c")).unwrap();
    store.append_run(&run(1)).unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    for d in ["sites", "sites/home", "sites/home/snapshots"] {
        assert_eq!(mode(&dir.path().join(d)), 0o700, "{d}");
    }
    for f in ["sites/home/.lock", "sites/home/collector_runs.jsonl"] {
        assert_eq!(mode(&dir.path().join(f)), 0o600, "{f}");
    }
    assert_eq!(mode(&r.path), 0o600);
}

#[cfg(unix)]
#[test]
fn symlinked_site_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("sites")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("sites/home")).unwrap();
    assert!(Store::create(dir.path(), &site()).is_err());
    assert!(Store::open(dir.path(), &site()).is_err());
    assert!(names(elsewhere.path()).is_empty());
}

/// A snapshot with one device that has these replies, and one record of each kind.
fn with_replies(replies: &[(&str, Value)]) -> Snapshot {
    let record = |source: &str, outcome| FetchRecord {
        source: source.to_string(),
        outcome,
        sent_ms: Some(7),
        elapsed_ms: 1,
    };
    let failed = FetchOutcome::Failed {
        reason: "a \"quoted\" reason".to_string(),
    };
    let mut records = vec![
        record("uci.a", FetchOutcome::Absent),
        record("poe.info", FetchOutcome::Denied),
        record("mwan3.status", failed),
    ];
    records.extend(replies.iter().map(|(s, _)| record(s, FetchOutcome::Ok)));
    let responses = replies.iter().map(|(s, v)| (s.to_string(), v.clone()));
    Snapshot {
        devices: vec![DeviceSnapshot {
            name: "a \u{e9}\n\"b\"".to_string(),
            id: None,
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: Some(-3),
            planned: vec!["system.info".to_string()],
            records,
            responses: responses.collect(),
        }],
        ..snapshot(1000, "c")
    }
}

fn replies() -> Vec<(&'static str, Value)> {
    vec![
        (
            "system.info",
            json!({"a": [1, -2, 1.5, true, null, "x\ny"]}),
        ),
        ("odd \"name\"\n", json!({"b": {}})),
        (
            "iwinfo.assoclist:w0",
            json!({"results": [{"mac": "m", "thr": 1, "rx": {"rate": 6, "bytes": 9}}, {}]}),
        ),
        (
            "network.device.status",
            json!({"lan1": {"mtu": 1500, "carrier": true, "statistics":
                {"rx_errors": 1, "rx_bytes": 2}}, "lan2": 7}),
        ),
        ("uci.wireless", json!({"values": {}})),
    ]
}

#[test]
fn all_kinds_of_data_round_trip() {
    let (_dir, store) = setup();
    let all = with_replies(&replies());
    let reference = store.append(&all).unwrap();
    assert_eq!(store.load(&reference).unwrap(), all);
    let text = store.load_text(&reference, |_| true).unwrap();
    let mut parsed = text.parse().unwrap();
    assert!(parsed.devices[0].planned.is_empty());
    parsed.devices[0].planned = all.devices[0].planned.clone();
    assert_eq!(parsed, all);
}

#[test]
fn a_part_has_what_was_asked_for() {
    let (_dir, store) = setup();
    let all = with_replies(&replies());
    let reference = store.append(&all).unwrap();
    let sources = |s: &Snapshot| -> Vec<String> {
        let device = &s.devices[0];
        assert!(device.planned.is_empty());
        let mut names: Vec<_> = device.records.iter().map(|r| r.source.clone()).collect();
        names.push("|".to_string());
        names.extend(device.responses.keys().cloned());
        names
    };
    let wanted = |s: &str| s.starts_with("uci.") || s.starts_with("iwinfo.");
    let part = store.load_only(&reference, wanted).unwrap();
    let assoc = "iwinfo.assoclist:w0";
    assert_eq!(
        sources(&part),
        ["uci.a", assoc, "uci.wireless", "|", assoc, "uci.wireless"]
    );
    // Without the fields that no series uses.
    assert_eq!(
        part.devices[0].responses[assoc],
        json!({"results": [{"mac": "m", "rx": {"rate": 6}}, {}]})
    );
    // The rules count the failed calls of all sources.
    let older = store.load_part(&reference, &Rules::Older).unwrap();
    assert_eq!(older.devices[0].records, all.devices[0].records);
    let bodies = &older.devices[0].responses;
    assert!(!bodies.contains_key("uci.wireless"));
    assert_eq!(bodies["system.info"], replies()[0].1);
    assert_eq!(
        bodies["network.device.status"],
        json!({"lan1": {"carrier": true, "statistics": {"rx_errors": 1}}, "lan2": 7})
    );
}

#[test]
fn only_a_real_difference_makes_another_content() {
    let (_dir, store) = setup();
    let base = with_replies(&replies());
    let text = |snapshot: &Snapshot| {
        let reference = store.append(snapshot).unwrap();
        store.load_text(&reference, |s| s != "poe.info").unwrap()
    };
    let old = text(&base);
    type Edit = fn(&mut Snapshot);
    let edits: [(bool, Edit); 9] = [
        (true, |s| s.taken_ms += 1),
        (true, |s| s.devices[0].records[0].sent_ms = None),
        (true, |s| s.devices[0].records[0].elapsed_ms = 99),
        // Not asked for.
        (true, |s| {
            s.devices[0].records[1].outcome = FetchOutcome::Absent
        }),
        (false, |s| {
            s.devices[0].records[0].outcome = FetchOutcome::Denied
        }),
        (false, |s| s.devices[0].name = "b".to_string()),
        (false, |s| {
            s.devices[0].connect_error = Some("no".to_string())
        }),
        (false, |s| {
            s.devices[0].responses["uci.wireless"] = json!({"values": {"a": 1}})
        }),
        (false, |s| s.devices.clear()),
    ];
    for (n, (same, edit)) in edits.into_iter().enumerate() {
        let mut new = base.clone();
        edit(&mut new);
        assert_eq!(old.same_content(&text(&new)), same, "{n}");
    }
}
