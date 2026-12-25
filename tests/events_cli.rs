//! The labels of `diff` and `history`, `events`, and the log lines of `doctor`, with the real
//! binary.

#[cfg(test)]
mod t {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::events::{Batch, EVENT_SCHEMA, Entry, Gap, NO_LOGIN_LIMITS};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::store::{SnapshotRef, Store};
    use wrtscope::types::{Mac, Site};

    /// 2026-01-01T00:00:00Z.
    const T0: u64 = 1_767_225_600_000;
    const MIN: u64 = 60_000;
    const HOUR: u64 = 60 * MIN;
    const DAY: u64 = 24 * HOUR;
    const ONE: &str = "02:00:00:00:00:01";
    const TWO: &str = "02:00:00:00:00:02";
    const PHONE: &str = "02:00:00:00:00:09";
    const LOGIN: &str = "dropbear[12]: Pubkey auth succeeded for 'root' with ssh-ed25519 key \
                         SHA256:abc from 192.0.2.7:50000";
    const UNPROVEN: &str = "    ? coverage unproven";
    const UNSEEN: &str = "    ⚠ NO LOGIN SEEN";
    const SEEN: &str = "    · login in window: SSH root from 192.0.2.7";

    struct Home(tempfile::TempDir);

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    impl Home {
        fn new() -> Self {
            let home = Home(tempfile::tempdir().expect("temp dir"));
            let text = format!(
                "site = \"home\"\ndata_dir = \"{}\"\n[[device]]\nname = \"ap-one\"\n\
                 url = \"https://192.0.2.2\"\nrole = \"ap\"\n",
                home.data().display()
            );
            std::fs::write(home.config(), text).expect("write config");
            std::fs::set_permissions(home.config(), std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            home
        }

        fn config(&self) -> PathBuf {
            self.0.path().join("config.toml")
        }

        fn data(&self) -> PathBuf {
            self.0.path().join("data")
        }

        fn store(&self) -> Store {
            Store::create(&self.data(), &Site::parse("home").expect("site")).expect("store")
        }

        fn snapshot(&self, taken_ms: u64, devices: Vec<DeviceSnapshot>) -> SnapshotRef {
            self.store()
                .append(&Snapshot {
                    schema: SCHEMA,
                    collector: "t".to_string(),
                    site: "home".to_string(),
                    taken_ms,
                    devices,
                })
                .expect("append")
        }

        fn log(&self, id: &str, batches: &[Batch]) {
            let id = Mac::parse(id).expect("mac");
            for batch in batches {
                self.store()
                    .append_events(&id, |_| Some(batch.clone()))
                    .expect("append");
            }
        }

        fn run(&self, args: &[&str]) -> Run {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.config())
                .args(args)
                .output()
                .expect("run");
            Run {
                code: output.status.code().expect("exit code"),
                out: String::from_utf8_lossy(&output.stdout).into_owned(),
                err: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }

        fn expect(&self, code: i32, args: &[&str]) -> Run {
            let run = self.run(args);
            assert_eq!(run.code, code, "{args:?}: {}{}", run.out, run.err);
            run
        }

        fn json(&self, code: i32, args: &[&str]) -> Value {
            let mut args = args.to_vec();
            args.push("--json");
            serde_json::from_str(&self.expect(code, &args).out).expect("JSON")
        }
    }

    fn entry(at: u64, msg: &str) -> Entry {
        Entry {
            id: 1,
            time_ms: at,
            at_ms: Some(at),
            priority: 30,
            msg: msg.to_string(),
        }
    }

    fn batch(from: u64, to: u64, entries: Vec<Entry>) -> Batch {
        Batch {
            schema: EVENT_SCHEMA,
            collector: "t".to_string(),
            device: "ap".to_string(),
            read_ms: to,
            covers_from_ms: from,
            gap: None,
            buffer_ms: Some(10 * MIN),
            last: None,
            skipped: 0,
            unreadable: 0,
            entries,
        }
    }

    fn put(d: &mut DeviceSnapshot, source: &str, sent_ms: Option<u64>, body: Value) {
        d.records.retain(|r| r.source != source);
        d.records.push(FetchRecord {
            source: source.to_string(),
            outcome: FetchOutcome::Ok,
            sent_ms,
            elapsed_ms: 0,
        });
        d.responses.insert(source.to_string(), body);
    }

    fn device(name: &str, id: &str) -> DeviceSnapshot {
        DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse(id).expect("mac")),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: Vec::new(),
            responses: Map::new(),
        }
    }

    fn down(name: &str) -> DeviceSnapshot {
        let mut d = device(name, ONE);
        d.id = None;
        d.connect_error = Some("refused".to_string());
        d
    }

    fn set(d: &mut DeviceSnapshot, package: &str, sent_ms: Option<u64>, value: &str) {
        put(
            d,
            &format!("uci.{package}"),
            sent_ms,
            json!({"values": {"s": {".type": "t", ".anonymous": false, ".index": 0,
                "v": value}}}),
        );
    }

    fn wireless(name: &str, value: &str) -> DeviceSnapshot {
        let mut d = device(name, ONE);
        set(&mut d, "wireless", None, value);
        d
    }

    /// Two snapshots, one hour apart, with one change.
    fn changed() -> Home {
        let home = Home::new();
        home.snapshot(T0, vec![wireless("ap-one", "1")]);
        home.snapshot(T0 + HOUR, vec![wireless("ap-one", "6")]);
        home
    }

    fn lines(text: &str) -> Vec<&str> {
        text.lines().collect()
    }

    #[test]
    fn each_label_in_diff_and_history() {
        let covered = |entries| vec![batch(T0 - HOUR, T0 + 2 * HOUR, entries)];
        let mut gapped = batch(T0 + 30 * MIN, T0 + 2 * HOUR, Vec::new());
        gapped.gap = Some(Gap::Lost { entries: 3 });
        let cases: [(Vec<Batch>, &str, &str); 5] = [
            (Vec::new(), UNPROVEN, "coverage_unproven"),
            (covered(Vec::new()), UNSEEN, "no_login_seen"),
            (
                covered(vec![entry(T0 + 5 * MIN, LOGIN)]),
                SEEN,
                "login_in_window",
            ),
            // A login before the older read is not in the window.
            (
                covered(vec![entry(T0 - 5 * MIN, LOGIN)]),
                UNSEEN,
                "no_login_seen",
            ),
            // A gap between the two snapshots.
            (
                vec![batch(T0 - HOUR, T0 + 10 * MIN, Vec::new()), gapped],
                UNPROVEN,
                "coverage_unproven",
            ),
        ];
        for (batches, label, name) in cases {
            let home = changed();
            home.log(ONE, &batches);
            for command in ["diff", "history"] {
                let run = home.expect(1, &[command]);
                let all = lines(&run.out);
                let change = all
                    .iter()
                    .position(|l| *l == r#"  ~ wireless.s.v: "1" -> "6""#)
                    .expect("change");
                assert_eq!(all.get(change + 1), Some(&label), "{}", run.out);
                let note = format!("note: {NO_LOGIN_LIMITS}");
                let notes = all.iter().filter(|l| **l == note).count();
                assert_eq!(notes, usize::from(label == UNSEEN), "{}", run.out);
                if label == UNSEEN {
                    assert_eq!(all.last(), Some(&note.as_str()));
                }
                let value = home.json(1, &[command]);
                let changes = if command == "diff" {
                    &value["changes"]
                } else {
                    &value["windows"][0]["changes"]
                };
                assert_eq!(changes[0]["origin"]["label"], name, "{value}");
                assert_eq!(changes[0]["to"], "6");
            }
        }
    }

    #[test]
    fn writes_of_the_audit_helper() {
        let line = |file: &str| format!("inotifywait[9]: wrtscope-audit MODIFY {file}");
        let write = |at, file: &str| entry(at, &line(file));
        let shown = |entries: Vec<Entry>| {
            let home = changed();
            home.log(ONE, &[batch(T0 - HOUR, T0 + 2 * HOUR, entries)]);
            let texts = ["diff", "history"].map(|command| {
                let run = home.expect(1, &[command]);
                lines(&run.out)
                    .iter()
                    .filter(|l| l.contains("/etc/config/"))
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
            });
            assert_eq!(texts[0], texts[1]);
            let value = home.json(1, &["diff"]);
            (texts[0].clone(), value["changes"][0]["written"].clone())
        };
        let at = T0 + 30 * MIN;
        // Another file, and a write outside of the window of the change.
        assert_eq!(
            shown(vec![
                write(T0 - 2001, "wireless"),
                write(at, "network"),
                write(T0 + HOUR + 2001, "wireless"),
            ]),
            (Vec::new(), Value::Null)
        );
        // The clocks agree only to two seconds.
        for edge in [T0 - 2000, T0 + HOUR + 2000] {
            assert_eq!(shown(vec![write(edge, "wireless")]).0.len(), 1);
        }
        // Lines less than one second apart are one write.
        assert_eq!(
            shown(vec![write(at, "wireless"), write(at + 999, "wireless")]),
            (
                vec!["    /etc/config/wireless written at 2026-01-01T00:30:00Z".to_string()],
                json!(["2026-01-01T00:30:00Z"])
            )
        );
        assert_eq!(
            shown(vec![
                write(at, "wireless"),
                write(at + 1000, "wireless"),
                write(at + MIN, "wireless"),
            ])
            .0,
            [
                "    /etc/config/wireless written 3 times from 2026-01-01T00:30:00Z to \
              2026-01-01T00:31:00Z"
            ]
        );
        // A line without a known time gives no time.
        let mut unplaced = write(at, "wireless");
        unplaced.at_ms = None;
        assert!(shown(vec![unplaced]).0.is_empty());

        let home = changed();
        let removed = entry(at + 10, "inotifywait[9]: wrtscope-audit DELETE guest");
        let entries = vec![
            write(at, "guest"),
            write(at + 5, "guest"),
            removed,
            write(at + 2000, "guest"),
        ];
        home.log(ONE, &[batch(T0 - HOUR, T0 + 2 * HOUR, entries)]);
        let run = home.expect(0, &["events"]);
        assert_eq!(
            lines(&run.out)[..3],
            [
                "2026-01-01T00:30:00Z  ap-one  write    /etc/config/guest written",
                "2026-01-01T00:30:00Z  ap-one  write    /etc/config/guest removed",
                "2026-01-01T00:30:02Z  ap-one  write    /etc/config/guest written",
            ],
            "{}",
            run.out
        );
        assert_eq!(
            home.json(0, &["events"])["events"][1],
            json!({"at": "2026-01-01T00:30:00Z", "before": null, "device": "ap-one",
                "kind": "write", "package": "guest", "removed": true})
        );
    }

    #[test]
    fn labels_use_the_send_time_of_each_package_and_group_changes() {
        let home = Home::new();
        let at = |values: [&str; 3], sent: Option<u64>| {
            let mut d = device("ap-one", ONE);
            set(&mut d, "network", None, values[0]);
            set(&mut d, "system", sent, values[1]);
            set(&mut d, "wireless", None, values[2]);
            vec![d]
        };
        home.snapshot(T0, at(["1", "1", "1"], None));
        home.snapshot(T0 + HOUR, at(["2", "2", "2"], Some(T0 + HOUR + 10 * MIN)));
        // After the time of the snapshot, but before `system` was read.
        let login = entry(T0 + HOUR + 5 * MIN, LOGIN);
        home.log(ONE, &[batch(T0 - HOUR, T0 + 2 * HOUR, vec![login])]);
        for command in ["diff", "history"] {
            let run = home.expect(1, &[command]);
            let all = lines(&run.out);
            let start = all.iter().position(|l| *l == "ap-one:").expect("device");
            assert_eq!(
                all[start + 1..start + 6],
                [
                    r#"  ~ network.s.v: "1" -> "2""#,
                    r#"  ~ wireless.s.v: "1" -> "2""#,
                    UNSEEN,
                    r#"  ~ system.s.v: "1" -> "2""#,
                    SEEN,
                ],
                "{}",
                run.out
            );
            assert!(all[start + 6].starts_with("note: "), "{}", run.out);
        }
    }

    #[test]
    fn history_starts_at_the_older_read_and_follows_a_rename() {
        let home = Home::new();
        home.snapshot(T0, vec![wireless("ap-old", "1")]);
        home.snapshot(T0 + HOUR, vec![down("ap-old")]);
        home.snapshot(T0 + 2 * HOUR, vec![wireless("ap-old", "6")]);
        home.snapshot(T0 + 3 * HOUR, vec![wireless("ap-one", "11")]);
        let login = entry(T0 + 30 * MIN, LOGIN);
        home.log(ONE, &[batch(T0 - HOUR, T0 + 5 * HOUR, vec![login])]);
        let run = home.expect(1, &["history"]);
        let all = lines(&run.out);
        let labels: Vec<&&str> = all.iter().filter(|l| l.starts_with("    ")).collect();
        assert_eq!(labels, [&SEEN, &UNSEEN], "{}", run.out);
        // The note is printed once.
        home.snapshot(T0 + 4 * HOUR, vec![wireless("ap-one", "36")]);
        let run = home.expect(1, &["history"]);
        assert_eq!(run.out.matches(NO_LOGIN_LIMITS).count(), 1, "{}", run.out);
        assert_eq!(run.out.matches(UNSEEN).count(), 2, "{}", run.out);
    }

    /// A log of two devices. The newest read is at `T0` + 10 h.
    fn recorded() -> Home {
        let home = Home::new();
        home.snapshot(T0, vec![device("ap-one", ONE), device("ap-two", TWO)]);
        // Unreachable now: the MAC comes from the snapshot before.
        home.snapshot(T0 + HOUR, vec![down("ap-one"), device("ap-two", TWO)]);
        let connect = format!("hostapd: phy0-ap0: AP-STA-CONNECTED {PHONE}");
        let mut unplaced = entry(0, "netifd: Interface 'wan' has link connectivity loss");
        unplaced.at_ms = None;
        let first = batch(
            T0,
            T0 + 5 * HOUR,
            vec![
                entry(T0 + HOUR, &connect),
                entry(T0 + 2 * HOUR, LOGIN),
                entry(T0 + 2 * HOUR + 30 * MIN, LOGIN),
                entry(T0 + 3 * HOUR, LOGIN),
                entry(T0 + 3 * HOUR + 1, LOGIN),
                entry(
                    T0 + 4 * HOUR,
                    "hostapd: phy0-ap0: DFS-RADAR-DETECTED freq=5500",
                ),
                unplaced,
            ],
        );
        let mut lost = batch(T0 + 6 * HOUR, T0 + 8 * HOUR, Vec::new());
        lost.gap = Some(Gap::Lost { entries: 3 });
        let mut restarted = batch(T0 + 8 * HOUR, T0 + 10 * HOUR, Vec::new());
        restarted.gap = Some(Gap::Restarted);
        home.log(ONE, &[first, lost, restarted]);
        home.log(
            TWO,
            &[batch(
                T0,
                T0 + 9 * HOUR,
                vec![entry(T0 + 90 * MIN, &connect)],
            )],
        );
        home
    }

    #[test]
    fn events_text_and_json() {
        let home = recorded();
        let run = home.expect(0, &["events", "--since", "10h"]);
        assert_eq!(
            lines(&run.out),
            [
                "2026-01-01T01:30:00Z  ap-two  roam     02:00:00:00:00:09 from ap-one",
                "2026-01-01T02:00:00Z  ap-one  login    SSH root from 192.0.2.7 (3 times)",
                "2026-01-01T03:00:00Z  ap-one  login    SSH root from 192.0.2.7",
                "2026-01-01T04:00:00Z  ap-one  radar    phy0-ap0 5500 MHz",
                "before 2026-01-01T05:00:00Z  ap-one  link     wan lost",
                "2026-01-01T05:00:00Z  ap-one  gap      the log is not complete from \
                 2026-01-01T05:00:00Z to 2026-01-01T06:00:00Z: 3 entries were lost",
                "2026-01-01T08:00:00Z  ap-one  gap      the log is not complete from \
                 2026-01-01T08:00:00Z to 2026-01-01T08:00:00Z: the log started again",
                "ap-one: log complete for 90% of the time since 2026-01-01T00:00:00Z, 2 gaps",
                "ap-two: log complete for 90% of the time since 2026-01-01T00:00:00Z, 0 gaps",
            ]
        );
        let value = home.json(0, &["events", "--since", "10h"]);
        assert_eq!(
            value["events"][1],
            json!({"at": "2026-01-01T02:00:00Z", "before": null, "device": "ap-one",
                "kind": "login", "how": "SSH", "user": "root", "address": "192.0.2.7",
                "times": 3})
        );
        assert_eq!(value["events"][4]["at"], Value::Null);
        assert_eq!(value["events"][4]["before"], "2026-01-01T05:00:00Z");
        assert_eq!(
            value["events"][5]["why"],
            json!({"gap": "lost", "entries": 3})
        );
        assert_eq!(
            value["devices"][0],
            json!({"device": "ap-one", "log": true, "since": "2026-01-01T00:00:00Z",
                "complete_percent": 90, "gaps": 2, "unreadable_lines": 0})
        );
        // The default is the 24 hours before the newest read: 9 of 24 hours are proven.
        let run = home.expect(0, &["events"]);
        assert!(
            run.out
                .contains("ap-one: log complete for 37% of the time since 2025-12-31T10:00:00Z"),
            "{}",
            run.out
        );
    }

    #[test]
    fn events_since_and_device() {
        let home = recorded();
        let run = home.expect(0, &["events", "--since", "2026-01-01T02:59:59Z"]);
        assert!(run.out.starts_with("2026-01-01T03:00:00Z"), "{}", run.out);
        assert!(!run.out.contains("roam"), "{}", run.out);
        assert!(run.out.contains("wan lost"), "{}", run.out);
        let run = home.expect(0, &["events", "--since", "1h"]);
        assert!(!run.out.contains("wan lost"), "{}", run.out);
        // A gap that ends before the start is not shown.
        assert!(!run.out.contains("3 entries"), "{}", run.out);
        assert!(run.out.contains("0 gaps"), "{}", run.out);
        // The roam has an end at each device.
        for name in ["ap-one", "ap-two"] {
            let run = home.expect(0, &["events", "--since", "10h", "--device", name]);
            assert!(run.out.contains("roam"), "{name}: {}", run.out);
            let other = if name == "ap-one" { "ap-two" } else { "ap-one" };
            assert!(!run.out.contains(&format!("{other}: log")), "{}", run.out);
        }
        let run = home.expect(0, &["events", "--since", "10h", "--device", "ap-two"]);
        assert!(!run.out.contains("radar"), "{}", run.out);
        home.expect(2, &["events", "--device", "typo"]);
        home.expect(2, &["events", "--since", "soon"]);
        // No time is left to judge.
        let run = home.expect(0, &["events", "--since", "2027-01-01"]);
        assert!(run.out.contains("an unknown part"), "{}", run.out);
    }

    #[test]
    fn events_without_a_log() {
        let home = Home::new();
        let run = home.expect(2, &["events"]);
        assert!(run.err.contains("run collect --events"), "{}", run.err);
        home.log(ONE, &[batch(T0, T0 + HOUR, Vec::new())]);
        let run = home.expect(2, &["events"]);
        assert!(run.err.contains("no snapshot"), "{}", run.err);

        let home = Home::new();
        home.snapshot(T0, vec![device("ap-one", ONE), device("ap-two", TWO)]);
        let run = home.expect(2, &["events"]);
        assert!(run.err.contains("run collect --events"), "{}", run.err);
        // One device with a log, one without.
        home.log(TWO, &[batch(T0, T0 + HOUR, Vec::new())]);
        let run = home.expect(0, &["events"]);
        assert!(
            run.out.contains("ap-one: no log is recorded"),
            "{}",
            run.out
        );
    }

    #[test]
    fn each_device_keeps_its_mac_and_time_is_counted_once() {
        let home = Home::new();
        // `ap-one` answers only in the newer snapshot, `ap-two` only in the older one.
        home.snapshot(T0, vec![down("ap-one"), device("ap-two", TWO)]);
        let mut gone = down("ap-two");
        gone.name = "ap-two".to_string();
        home.snapshot(T0 + HOUR, vec![device("ap-one", ONE), gone]);
        // The second read proves time that the first one proved already.
        let mut again = batch(T0, T0 + 6 * HOUR, Vec::new());
        again.gap = Some(Gap::Restarted);
        home.log(ONE, &[batch(T0, T0 + 5 * HOUR, Vec::new()), again]);
        home.log(TWO, &[batch(T0, T0 + 10 * HOUR, Vec::new())]);
        let run = home.expect(0, &["events", "--since", "10h"]);
        for line in [
            "ap-one: log complete for 60% of the time",
            "ap-two: log complete for 100% of the time",
        ] {
            assert!(run.out.contains(line), "{}", run.out);
        }
    }

    #[test]
    fn events_older_than_a_week_and_damage() {
        let home = Home::new();
        home.snapshot(T0, vec![device("ap-one", ONE)]);
        let damaged = home.snapshot(T0 + 1, vec![device("ap-one", ONE)]);
        std::fs::write(damaged.path, b"not zstd").expect("damage");
        let old = T0 - 20 * DAY;
        home.log(
            ONE,
            &[batch(old - HOUR, old, vec![entry(old - MIN, LOGIN)])],
        );
        // Only old logs.
        let run = home.expect(0, &["events"]);
        assert!(run.out.contains("SSH root"), "{}", run.out);
        assert!(run.err.contains("damaged"), "{}", run.err);
        // New logs, and a wide window.
        home.log(ONE, &[batch(old, T0, Vec::new())]);
        let run = home.expect(0, &["events", "--since", "30d"]);
        assert!(run.out.contains("SSH root"), "{}", run.out);
    }

    #[test]
    fn unreadable_and_hostile_lines() {
        let home = Home::new();
        home.snapshot(T0, vec![device("ap-one", ONE)]);
        let hostile = "dropbear[1]: Password auth succeeded for 'ev\u{1b}[2J\u{202e}il' from \
                       192.0.2.7:1";
        let unreadable = "hostapd: phy0-ap0: AP-STA-CONNECTED nothing";
        home.log(
            ONE,
            &[batch(
                T0 - HOUR,
                T0 + HOUR,
                vec![entry(T0 + 1, hostile), entry(T0 + 2, unreadable)],
            )],
        );
        for args in [&["events"][..], &["events", "--json"]] {
            let run = home.expect(0, args);
            assert!(!run.out.contains(['\u{1b}', '\u{202e}']), "{}", run.out);
            assert!(run.out.contains("202e"), "{}", run.out);
        }
        let run = home.expect(0, &["events"]);
        assert!(run.out.contains("1 lines not understood"), "{}", run.out);

        home.snapshot(T0 + 5, vec![wireless("ap-one", "1")]);
        home.snapshot(T0 + 10, vec![wireless("ap-one", "6")]);
        for command in ["diff", "history"] {
            let run = home.expect(1, &[command]);
            assert!(run.out.contains("login in window"), "{}", run.out);
            assert!(!run.out.contains(['\u{1b}', '\u{202e}']), "{}", run.out);
        }
    }

    #[test]
    fn doctor_judges_the_newest_log_read() {
        let doctor = |home: &Home| home.expect(1, &["doctor"]).out;
        let home = Home::new();
        assert!(doctor(&home).contains("warn ap-one: no log is recorded"));
        home.snapshot(T0, vec![device("ap-one", ONE)]);
        home.snapshot(T0 + HOUR, vec![down("ap-one")]);
        assert!(doctor(&home).contains("warn ap-one: no log is recorded"));
        let read = |at: u64, buffer_ms| {
            let mut read = batch(at - MIN, at, Vec::new());
            read.buffer_ms = buffer_ms;
            home.log(ONE, &[read]);
            doctor(&home)
        };
        let out = read(T0, Some(6 * MIN));
        assert!(
            out.contains("ok ap-one: the log buffer holds 6 minutes"),
            "{out}"
        );
        let out = read(T0 + MIN, Some(6 * MIN - 1));
        assert!(
            out.contains("warn ap-one: the log buffer holds 5 minutes"),
            "{out}"
        );
        assert!(out.contains("log_size or use remote syslog"), "{out}");
        let out = read(T0 + 2 * MIN, None);
        assert!(
            out.contains("warn ap-one: the time that the log buffer holds"),
            "{out}"
        );
    }
}
