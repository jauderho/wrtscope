//! `diff`, `history`, `inspect` and the exit code of `check`, with the real binary.

#[cfg(test)]
mod t {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::collect::collect_device;
    use wrtscope::diff::{carry, diff, read_ms};
    use wrtscope::fingerprint::Fingerprinter;
    use wrtscope::inventory::{Device, Role};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::store::{RunRecord, SnapshotRef, Store};
    use wrtscope::transport::{Fetched, Fetcher, TlsPolicy};
    use wrtscope::types::{Mac, Site, utc};

    /// 2026-01-01T00:00:00Z.
    const T0: u64 = 1_767_225_600_000;
    const HOUR: u64 = 3_600_000;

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

        /// One snapshot each hour from `T0`.
        fn record(&self, all: &[Vec<DeviceSnapshot>]) -> Vec<SnapshotRef> {
            let store = self.store();
            let mut time = T0;
            all.iter()
                .map(|devices| {
                    let snapshot = Snapshot {
                        schema: SCHEMA,
                        collector: "t".to_string(),
                        site: "home".to_string(),
                        taken_ms: time,
                        devices: devices.clone(),
                    };
                    time += HOUR;
                    store.append(&snapshot).expect("append")
                })
                .collect()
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

        /// Runs and checks the exit code. Text output never shows a fingerprint.
        fn expect(&self, code: i32, args: &[&str]) -> Run {
            let run = self.run(args);
            assert_eq!(run.code, code, "{args:?}: {}{}", run.out, run.err);
            if !args.contains(&"--json") {
                assert!(!run.out.contains("hmac:"), "{}", run.out);
            }
            run
        }

        fn json(&self, code: i32, args: &[&str]) -> Value {
            let mut args = args.to_vec();
            args.push("--json");
            serde_json::from_str(&self.expect(code, &args).out).expect("JSON")
        }
    }

    fn device(name: &str) -> DeviceSnapshot {
        DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse("02:00:00:00:00:01").expect("mac")),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: registry::device_plan().iter().map(Source::name).collect(),
            records: registry::device_plan()
                .iter()
                .map(|s| FetchRecord {
                    source: s.name(),
                    outcome: FetchOutcome::Absent,
                    sent_ms: None,
                    elapsed_ms: 0,
                })
                .collect(),
            responses: Map::new(),
        }
    }

    fn put(d: &mut DeviceSnapshot, source: &str, body: Value) {
        match d.records.iter_mut().find(|r| r.source == source) {
            Some(record) => record.outcome = FetchOutcome::Ok,
            None => d.records.push(FetchRecord {
                source: source.to_string(),
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            }),
        }
        d.responses.insert(source.to_string(), body);
    }

    fn wireless(channel: &str, key: &str) -> Vec<DeviceSnapshot> {
        let mut d = device("ap-one");
        put(
            &mut d,
            "uci.wireless",
            json!({"values": {"radio0": {
                ".type": "wifi-device", ".anonymous": false, ".index": 0,
                "channel": channel, "key": key,
                "hostapd_options": [format!("wpa_passphrase={key}")],
            }}}),
        );
        vec![d]
    }

    fn down() -> Vec<DeviceSnapshot> {
        let mut d = device("ap-one");
        d.id = None;
        d.connect_error = Some("refused".to_string());
        d.records.clear();
        vec![d]
    }

    struct Recorded(&'static str);

    impl Fetcher for Recorded {
        fn fetch(&self, source: &Source) -> Fetched {
            let name = source.name();
            let file = match name.split_once(':') {
                Some((call, ifname)) => format!("{call}@{}-{ifname}.json", self.0),
                None => format!("{name}@{}.json", self.0),
            };
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(file.replace('/', "_"));
            let body = std::fs::read_to_string(path)
                .ok()
                .map(|t| serde_json::from_str(&t).expect("fixture"));
            Fetched {
                record: FetchRecord {
                    source: name,
                    outcome: if body.is_some() {
                        FetchOutcome::Ok
                    } else {
                        FetchOutcome::Absent
                    },
                    sent_ms: Some(T0),
                    elapsed_ms: 1,
                },
                body,
            }
        }
    }

    fn fixture(tag: &'static str) -> DeviceSnapshot {
        let device = Device {
            name: format!("ap-{tag}"),
            url: http::Uri::from_static("https://192.0.2.2"),
            role: Role::Ap,
            username: "wrtscope".to_string(),
            tls: TlsPolicy::Verify,
            uplink_port: None,
            apply_username: None,
            ping: None,
        };
        collect_device(
            &device,
            || Ok(Recorded(tag)),
            &Fingerprinter::from_key([1; 32]),
            false,
        )
    }

    #[test]
    fn diff_exit_codes_and_secrets() {
        let home = Home::new();
        home.expect(2, &["diff"]);
        home.record(&[wireless("36", "hmac:aa11")]);
        home.expect(2, &["diff"]);

        let home = Home::new();
        home.record(&[wireless("36", "hmac:aa11"), wireless("36", "hmac:aa11")]);
        let run = home.expect(0, &["diff"]);
        assert!(run.out.contains("no changes"), "{}", run.out);
        assert!(run.out.starts_with("older snapshot: 2026-01-01T00:00:00Z"));

        let home = Home::new();
        home.record(&[
            wireless("1", "hmac:aa11"),
            wireless("36", "hmac:aa11"),
            wireless("40", "hmac:bb22"),
        ]);
        let run = home.expect(1, &["diff"]);
        for line in [
            "~ wireless.radio0.channel: \"36\" -> \"40\"",
            "~ wireless.radio0.key: (secret changed)",
            "~ wireless.radio0.hostapd_options: (secret changed)",
        ] {
            assert!(run.out.contains(line), "{}", run.out);
        }
        let value = home.json(1, &["diff"]);
        assert_eq!(value["changes"].as_array().map(Vec::len), Some(3));
        assert!(value.to_string().contains("hmac:bb22"));

        for since in ["2h", "2026-01-01T00:00:00Z", "2026-01-01", "90m"] {
            let run = home.expect(1, &["diff", "--since", since]);
            assert!(run.out.contains("\"1\" -> \"40\""), "{since}: {}", run.out);
        }
        let run = home.expect(1, &["diff", "--since", "1h"]);
        assert!(run.out.contains("\"36\" -> \"40\""), "{}", run.out);
        let run = home.expect(1, &["diff", "--since", "2000-01-01"]);
        assert!(run.out.contains("the oldest one is used"), "{}", run.out);
        for bad in [
            "",
            "h",
            "1w",
            "+1h",
            "-1h",
            "2026-02-30",
            "2026-01-01T00:00:00",
            "1969-01-01",
            "99999999999999999999h",
        ] {
            home.expect(2, &["diff", &format!("--since={bad}")]);
        }
        home.expect(1, &["diff", "--device", "ap-one"]);
        home.expect(2, &["diff", "--device", "typo"]);
    }

    #[test]
    fn secrets_that_are_set_removed_or_in_a_new_section() {
        let at = |sections: Value| {
            let mut d = device("ap-one");
            put(&mut d, "uci.wireless", json!({ "values": sections }));
            vec![d]
        };
        let section = |options: Value| {
            let mut body = json!({".type": "wifi-iface", ".anonymous": false, ".index": 0});
            body.as_object_mut()
                .expect("object")
                .extend(options.as_object().expect("options").clone());
            body
        };
        let home = Home::new();
        home.record(&[
            at(json!({"a": section(json!({"key": "hmac:aa11"}))})),
            at(json!({
                "a": section(json!({"sae_password": "hmac:bb22"})),
                "b": section(json!({"key": "hmac:cc33", "list": ["psk=hmac:dd44"]})),
            })),
        ]);
        let run = home.expect(1, &["diff"]);
        for line in [
            "~ wireless.a.key: (secret removed)",
            "~ wireless.a.sae_password: (secret set)",
            r#"+ wireless.b {"key":"(secret)","list":["psk=(secret)"],"type":"wifi-iface"}"#,
        ] {
            assert!(run.out.contains(line), "{}", run.out);
        }
    }

    #[test]
    fn history_window_match_and_damage() {
        let home = Home::new();
        home.expect(2, &["history"]);
        home.record(&[wireless("1", "hmac:aa11")]);
        home.expect(2, &["history"]);

        let home = Home::new();
        let refs = home.record(&[
            wireless("1", "hmac:aa11"),
            wireless("1", "hmac:aa11"),
            wireless("6", "hmac:aa11"),
            wireless("11", "hmac:aa11"),
        ]);
        let run = home.expect(1, &["history"]);
        let first = run
            .out
            .find("between 2026-01-01T01:00:00Z and 2026-01-01T02:00:00Z");
        let second = run
            .out
            .find("between 2026-01-01T02:00:00Z and 2026-01-01T03:00:00Z");
        assert!(first.is_some() && first < second, "{}", run.out);
        let run = home.expect(1, &["history", "--since", "30m"]);
        assert!(!run.out.contains("\"1\" -> \"6\""), "{}", run.out);
        home.expect(1, &["history", "--match", "radio0.channel"]);
        home.expect(0, &["history", "--match", "radio0.key"]);
        let run = home.expect(2, &["history", "--match", "chanel"]);
        assert!(run.err.contains("spelling"), "{}", run.err);
        home.expect(2, &["history", "--device", "typo"]);
        let value = home.json(1, &["history", "--device", "ap-one"]);
        assert_eq!(value["windows"].as_array().map(Vec::len), Some(2));

        // The third snapshot is damaged: the change shows across it.
        std::fs::write(&refs[2].path, b"not zstd").expect("damage");
        let run = home.expect(1, &["history"]);
        assert!(run.err.contains("damaged"), "{}", run.err);
        assert!(run.out.contains("is damaged"), "{}", run.out);
        assert!(run.out.contains("\"1\" -> \"11\""), "{}", run.out);
        // `diff` does not skip it.
        home.expect(2, &["diff"]);
        std::fs::write(&refs[3].path, b"not zstd").expect("damage");
        home.expect(2, &["inspect", "devices"]);
    }

    /// `history` does not compare a snapshot that says the same as the one before it. This must
    /// give what a comparison of all of them gives.
    #[test]
    fn history_with_repeats_is_the_same_as_without_the_shortcut() {
        let unread = || {
            let mut all = wireless("1", "hmac:aa11");
            let wireless = "uci.wireless";
            all[0].responses.remove(wireless);
            let record = all[0].records.iter_mut().find(|r| r.source == wireless);
            record.expect("record").outcome = FetchOutcome::Failed {
                reason: "timeout".to_string(),
            };
            all
        };
        let states = [
            wireless("1", "hmac:aa11"),
            wireless("6", "hmac:aa11"),
            down(),
            unread(),
        ];
        for order in [
            "0000100001",
            "0001111000",
            "0022220001",
            "0022221111",
            "0033330001",
            "0333311110",
            "2220001133",
            "3332200011",
            "0011223300",
        ] {
            let all: Vec<_> = order
                .bytes()
                .map(|b| states[usize::from(b - b'0')].clone())
                .collect();
            let home = Home::new();
            let store = home.store();
            let snapshots: Vec<Snapshot> = home
                .record(&all)
                .iter()
                .map(|r| store.load(r).expect("load"))
                .collect();
            for (args, cutoff) in [(&["history"][..], 0), (&["history", "--since", "4h"], 5)] {
                let empty = Snapshot {
                    devices: Vec::new(),
                    ..snapshots[0].clone()
                };
                let mut last = carry(&empty, &snapshots[0]);
                let (mut windows, mut notes) = (Vec::new(), Vec::new());
                for (n, new) in snapshots.iter().enumerate().skip(1) {
                    let found = diff(&last, new);
                    if n > cutoff {
                        if let Some(change) = found.changes.first() {
                            let from = read_ms(&last, new, change).expect("time");
                            windows.push((utc(from), utc(new.taken_ms)));
                        }
                        let window = format!("{} and {}", utc(last.taken_ms), utc(new.taken_ms));
                        for note in found.notes {
                            if !notes.iter().any(|(known, _)| *known == note) {
                                notes.push((note, window.clone()));
                            }
                        }
                    }
                    last = carry(&last, new);
                }
                let value = home.json(i32::from(!windows.is_empty()), args);
                let text = |v: &Value| v.as_str().expect("text").to_string();
                let shown: Vec<_> = value["windows"]
                    .as_array()
                    .expect("windows")
                    .iter()
                    .map(|w| (text(&w["from"]), text(&w["to"])))
                    .collect();
                assert_eq!(shown, windows, "{order} {args:?}");
                let expected: Vec<String> = notes
                    .iter()
                    .map(|(note, window)| format!("{note} (first between {window})"))
                    .collect();
                let shown: Vec<_> = value["notes"]
                    .as_array()
                    .expect("notes")
                    .iter()
                    .map(text)
                    .collect();
                assert_eq!(shown, expected, "{order} {args:?}");
            }
        }
    }

    #[test]
    fn history_keeps_a_change_made_during_an_outage() {
        let home = Home::new();
        home.record(&[
            wireless("1", "hmac:aa11"),
            down(),
            down(),
            wireless("6", "hmac:aa11"),
        ]);
        let run = home.expect(1, &["history", "--device", "ap-one"]);
        assert!(
            run.out
                .contains("between 2026-01-01T00:00:00Z and 2026-01-01T03:00:00Z"),
            "{}",
            run.out
        );
        assert!(run.out.contains("\"1\" -> \"6\""), "{}", run.out);
        assert!(run.out.contains("no connection: refused"), "{}", run.out);
    }

    #[test]
    fn hostile_text_is_escaped() {
        let ssid = "evil\u{1b}[2J\u{202e}x";
        let at = |name: &str| {
            let mut d = device("ap-one");
            put(
                &mut d,
                "uci.wireless",
                json!({"values": {"cfg1": {".type": "wifi-iface", ".anonymous": true, ".index": 0,
                    "device": "radio0", "network": "lan", "ssid": name}}}),
            );
            put(
                &mut d,
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"ssid": name}}]}}),
            );
            vec![d]
        };
        let home = Home::new();
        home.record(&[at("plain"), at(ssid)]);
        for args in [
            &["diff"][..],
            &["history"],
            &["inspect", "wlans"],
            &["inspect", "radios"],
        ] {
            let code = i32::from(args[0] != "inspect");
            let run = home.expect(code, args);
            assert!(!run.out.contains(['\u{1b}', '\u{202e}']), "{}", run.out);
            assert!(run.out.contains("202e"), "{}", run.out);
        }
    }

    #[test]
    fn inspect_tables_of_real_replies() {
        let home = Home::new();
        home.expect(2, &["inspect", "radios"]);
        let mut gone = device("ap-gone");
        gone.id = None;
        gone.connect_error = Some("refused".to_string());
        home.record(&[vec![fixture("ath"), fixture("mt76"), gone]]);
        for table in ["radios", "ports", "clients", "wlans", "devices"] {
            let run = home.expect(0, &["inspect", table]);
            println!("== {table}\n{}", run.out);
            assert!(
                run.out
                    .starts_with("snapshot: 2026-01-01T00:00:00Z\nDEVICE")
            );
            assert!(run.out.contains("ap-gone: no connection: refused"));
            assert!(run.out.lines().all(|l| !l.ends_with(' ')), "{}", run.out);
            let value = home.json(0, &["inspect", table]);
            assert!(!value["rows"].as_array().expect("rows").is_empty());
        }
        // `all` is the other tables, each with the same content.
        let all = home.expect(0, &["inspect", "all"]).out;
        let value = home.json(0, &["inspect", "all"]);
        for table in ["radios", "ports", "clients", "wlans", "devices"] {
            let one = home.expect(0, &["inspect", table]).out;
            let (time, body) = one.split_once('\n').expect("lines");
            assert!(all.starts_with(time), "{all}");
            assert!(all.contains(&format!("\n\n{table}:\n{body}")), "{all}");
            let mut one = home.json(0, &["inspect", table]);
            let time = one.as_object_mut().expect("object").remove("snapshot");
            assert_eq!(time.as_ref(), Some(&value["snapshot"]));
            assert_eq!(one, value[table]);
        }
        assert_eq!(value.as_object().expect("object").len(), 6);
        let ports = home.expect(0, &["inspect", "ports", "--device", "ap-ath"]);
        assert!(ports.out.contains("switch:"), "{}", ports.out);
        assert!(!ports.out.contains("ap-mt76"), "{}", ports.out);
        home.expect(2, &["inspect", "ports", "--device", "typo"]);
        home.expect(2, &["inspect", "nothing"]);
    }

    #[test]
    fn inspect_takes_hostile_shapes() {
        for body in [
            json!(null),
            json!([null, []]),
            json!(u64::MAX),
            json!({"result": [{"port": u64::MAX, "speed": u64::MAX, "link": true}, null, 1],
                   "results": [null, {"rx": {"rate": u64::MAX}, "connected_time": u64::MAX,
                                      "signal": i64::MIN}],
                   "uptime": u64::MAX, "release": [], "board_name": {}}),
            json!({"radio0": {"interfaces": [null, {"ifname": "w0", "config": []}]},
                   "eth0": {"link-supported": [], "carrier": 7,
                            "link-partner-advertising": [1, "base", "99999999999999999999baseT"]}}),
        ] {
            let mut d = device("ap-one");
            d.clock_skew_ms = Some(i64::MIN);
            let mut sources: Vec<String> =
                registry::device_plan().iter().map(Source::name).collect();
            sources.extend(
                registry::interface_plan(&wrtscope::types::IfName::parse("w0").expect("name"))
                    .iter()
                    .map(Source::name),
            );
            for source in &sources {
                put(&mut d, source, body.clone());
            }
            // Gives the client and WLAN tables an interface to read.
            put(
                &mut d,
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0"}]}}),
            );
            let mut plain = d.clone();
            put(&mut plain, "network.wireless.status", body.clone());
            for devices in [vec![d], vec![plain]] {
                let home = Home::new();
                home.record(&[devices]);
                for table in ["radios", "ports", "clients", "wlans", "devices"] {
                    let run = home.expect(0, &["inspect", table]);
                    assert!(!run.err.contains("panicked"), "{}", run.err);
                }
            }
        }
    }

    #[test]
    fn check_exits_1_only_for_a_warning() {
        let home = Home::new();
        let mut d = device("ap-one");
        d.planned.pop();
        home.record(&[vec![d]]);
        let run = home.expect(0, &["check"]);
        assert!(run.out.contains("INFO "), "{}", run.out);
        assert!(!run.out.contains("WARN "), "{}", run.out);

        let store = home.store();
        for _ in 0..5 {
            store
                .append_run(&RunRecord {
                    started_ms: Some(1),
                    collector: "c".to_string(),
                    ok: false,
                    failed_devices: vec!["ap-one".to_string()],
                    error: None,
                })
                .expect("append");
        }
        home.expect(1, &["check"]);
    }
}
