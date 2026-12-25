//! `wrtscope check --new` with the real binary, on a synthetic site.

#[cfg(test)]
mod t {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use serde_json::{Map, Value, json};
    use wrtscope::events::{Batch, EVENT_SCHEMA, Entry};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::store::{RunRecord, Store};
    use wrtscope::types::{Mac, Site};

    const T0: u64 = 1_767_225_600_000;
    const MIN: u64 = 60_000;
    const HOUR: u64 = 60 * MIN;
    const STEP: u64 = 15 * MIN;
    /// 49.75 hours. Snapshot 103 is 24 hours before the newest one.
    const READS: u64 = 200;
    const NEWEST: u64 = READS - 1;
    const CUT: u64 = NEWEST - 96;
    const ONE: &str = "02:00:00:00:00:01";
    const TWO: &str = "02:00:00:00:00:02";
    const IFNAME: &str = "phy0-ap0";

    const UPLINK: &str = "ap_health.uplink_speed_below_max";

    /// What one device shows at one time.
    #[derive(Clone)]
    struct State {
        down: bool,
        slow_port: bool,
        old_collector: bool,
        uptime_s: u64,
        weak_clients: u8,
        revision: &'static str,
    }

    fn good(n: u64) -> State {
        State {
            down: false,
            slow_port: false,
            old_collector: false,
            uptime_s: 90_000 + n * 900,
            weak_clients: 0,
            revision: "r1",
        }
    }

    fn record(source: &str, outcome: FetchOutcome) -> FetchRecord {
        FetchRecord {
            source: source.to_string(),
            outcome,
            sent_ms: None,
            elapsed_ms: 0,
        }
    }

    fn device(two: bool, state: &State) -> DeviceSnapshot {
        let (name, id) = if two {
            ("ap-two", TWO)
        } else {
            ("ap-one", ONE)
        };
        let mut planned: Vec<String> = registry::device_plan().iter().map(Source::name).collect();
        if state.old_collector {
            planned.pop();
        }
        let mut d = DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse(id).expect("mac")),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: Some(0),
            planned,
            records: Vec::new(),
            responses: Map::new(),
        };
        if state.down {
            d.id = None;
            d.connect_error = Some("timeout".to_string());
            return d;
        }
        d.records = registry::device_plan()
            .iter()
            .map(|s| record(&s.name(), FetchOutcome::Absent))
            .collect();
        let mut put = |source: &str, body: Value| {
            d.records.retain(|r| r.source != source);
            d.records.push(record(source, FetchOutcome::Ok));
            d.responses.insert(source.to_string(), body);
        };
        put(
            "uci.wireless",
            json!({"values": {
                "radio0": {".type": "wifi-device", ".index": 0, "band": "5g", "channel": "100",
                    "htmode": "HE80", "country": "DE", "txpower": "20"},
                "main": {".type": "wifi-iface", ".index": 1, "device": "radio0", "mode": "ap",
                    "ssid": "example", "encryption": "sae"},
            }}),
        );
        put("system.info", json!({"uptime": state.uptime_s}));
        put(
            "system.board",
            json!({"board_name": "example,ap",
                "release": {"version": "25.12.7", "revision": state.revision}}),
        );
        put(
            "network.wireless.status",
            json!({"radio0": {"up": true, "disabled": false, "interfaces": [{
                "section": "main", "ifname": IFNAME,
                "config": {"mode": "ap", "ssid": "example", "encryption": "sae"}}]}}),
        );
        put(
            &format!("hostapd.get_status:{IFNAME}"),
            json!({"status": "ENABLED", "channel": 100, "freq": 5500}),
        );
        put(
            &format!("iwinfo.info:{IFNAME}"),
            json!({"channel": 100, "frequency": 5500, "center_chan1": 106, "htmode": "HE80",
                "txpower": 20}),
        );
        let clients: Vec<Value> = (0..state.weak_clients)
            .map(|i| {
                json!({"mac": format!("02:00:00:00:01:{i:02x}"), "signal": -80,
                    "signal_avg": -80, "noise": -95, "inactive": 100})
            })
            .collect();
        put(
            &format!("iwinfo.assoclist:{IFNAME}"),
            json!({ "results": clients }),
        );
        let speed = if state.slow_port { "100F" } else { "1000F" };
        let modes = json!(["100baseT-F", "1000baseT-F"]);
        put(
            "network.device.status",
            json!({"lan1": {"carrier": true, "speed": speed, "link-supported": modes,
                "link-advertising": modes, "link-partner-advertising": modes}}),
        );
        d
    }

    struct Run {
        code: i32,
        out: String,
        err: String,
    }

    struct Home(tempfile::TempDir, Store);

    impl Home {
        fn empty() -> Self {
            let home = tempfile::tempdir().expect("temp dir");
            let config = home.path().join("config.toml");
            let mut text = "site = \"home\"\ndata_dir = \"data\"\n".to_string();
            for (name, host) in [("ap-one", 2), ("ap-two", 3)] {
                text.push_str(&format!(
                    "[[device]]\nname = \"{name}\"\nurl = \"https://192.0.2.{host}\"\n\
                     role = \"ap\"\n"
                ));
            }
            std::fs::write(&config, text).expect("write config");
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
            let data = home.path().join("data");
            let store = Store::create(&data, &Site::parse("home").expect("site")).expect("store");
            Home(home, store)
        }

        /// One snapshot and one run at each of `reads`, in steps of 15 minutes from `T0`.
        /// `change` sets what differs from a good device.
        fn site(reads: &[u64], change: impl Fn(u64, &mut State, &mut State)) -> Self {
            let home = Self::empty();
            for &n in reads {
                let (mut one, mut two) = (good(n), good(n));
                change(n, &mut one, &mut two);
                let taken_ms = T0 + n * STEP;
                home.1
                    .append(&Snapshot {
                        schema: SCHEMA,
                        collector: "example".to_string(),
                        site: "home".to_string(),
                        taken_ms,
                        devices: vec![device(false, &one), device(true, &two)],
                    })
                    .expect("append");
                let failed = two.down.then(|| "ap-two".to_string());
                home.1
                    .append_run(&RunRecord {
                        started_ms: Some(taken_ms),
                        collector: "example".to_string(),
                        ok: failed.is_none(),
                        failed_devices: failed.into_iter().collect(),
                        error: None,
                    })
                    .expect("run line");
            }
            home
        }

        fn full(change: impl Fn(u64, &mut State, &mut State)) -> Self {
            Self::site(&(0..READS).collect::<Vec<_>>(), change)
        }

        fn run(&self, args: &[&str]) -> Run {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .current_dir(self.0.path())
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.0.path().join("config.toml"))
                .args(args)
                .output()
                .expect("run");
            Run {
                code: output.status.code().expect("exit code"),
                out: String::from_utf8_lossy(&output.stdout).into_owned(),
                err: String::from_utf8_lossy(&output.stderr).into_owned(),
            }
        }

        fn new_text(&self) -> Run {
            let run = self.run(&["check", "--new"]);
            assert_ne!(run.code, 2, "{}", run.err);
            run
        }

        fn new_json(&self) -> Value {
            let run = self.run(&["check", "--new", "--json"]);
            serde_json::from_str(&run.out).expect("only JSON")
        }

        fn damage(&self, n: u64) {
            let list = self.1.list().expect("list");
            let found = list.iter().find(|r| r.taken_ms == T0 + n * STEP);
            std::fs::write(&found.expect("snapshot").path, b"damaged").expect("write");
        }
    }

    /// The lines that start a finding or an INDET, without evidence.
    fn heads(run: &Run) -> Vec<&str> {
        run.out.lines().filter(|l| !l.starts_with("  ")).collect()
    }

    fn has(run: &Run, start: &str) -> bool {
        heads(run).iter().any(|l| l.starts_with(start))
    }

    #[test]
    fn nothing_new_on_a_stable_site() {
        let home = Home::full(|_, one, two| {
            one.slow_port = true;
            two.revision = "r2";
        });
        let run = home.new_text();
        assert_eq!(run.code, 0, "{}", run.out);
        let lines = heads(&run);
        assert_eq!(lines.len(), 3, "{}", run.out);
        assert_eq!(lines[0], "compared with 2026-01-02T01:45:00Z");
        assert_eq!(lines[1], "nothing is new");
        assert_eq!(lines[2], "3 findings are unchanged", "{}", run.out);
        let plain = home.run(&["check"]).out;
        assert!(
            plain.contains("capacity.own_site_channel_overlap"),
            "{plain}"
        );
    }

    #[test]
    fn a_new_info_finding_is_shown_and_the_exit_code_stays() {
        let home = Home::full(|n, one, two| {
            two.slow_port = true;
            one.old_collector = n == NEWEST;
        });
        let run = home.new_text();
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(
            has(&run, "NEW INFO governance.collector_behind_binary: ap-one:"),
            "{}",
            run.out
        );
        assert!(run.out.contains("\n  falsifier: "), "{}", run.out);
        assert!(!run.out.contains("nothing is new"), "{}", run.out);
        assert!(!has(&run, "NEW WARN"), "{}", run.out);
    }

    #[test]
    fn a_new_warning_sets_the_exit_code() {
        let home = Home::full(|n, one, _| one.slow_port = n == NEWEST);
        let run = home.new_text();
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            has(&run, &format!("NEW WARN {UPLINK}: ap-one lan1")),
            "{}",
            run.out
        );
    }

    #[test]
    fn info_that_became_a_warning_is_worse() {
        // One restart before the cut, one more after it.
        let home = Home::full(|n, one, _| {
            if n >= 150 {
                one.uptime_s = (n - 150) * 900 + 60;
            } else if n >= 102 {
                one.uptime_s = (n - 102) * 900 + 60;
            }
        });
        let run = home.new_text();
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            has(&run, "WORSE WARN ap_health.device_reboot_observed"),
            "{}",
            run.out
        );
        assert!(
            !has(&run, "NEW WARN ap_health.device_reboot_observed"),
            "{}",
            run.out
        );
        assert!(
            !has(&run, "GONE ap_health.device_reboot_observed"),
            "{}",
            run.out
        );
    }

    #[test]
    fn a_finding_that_is_not_found_now_is_gone() {
        let home = Home::full(|n, one, _| one.slow_port = n < 150);
        let run = home.new_text();
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(
            has(&run, &format!("GONE {UPLINK}: ap-one lan1")),
            "{}",
            run.out
        );
        assert!(!run.out.contains("nothing is new"), "{}", run.out);
    }

    #[test]
    fn an_unreachable_device_is_not_known_now() {
        let home = Home::full(|n, _, two| {
            two.slow_port = true;
            two.revision = "r2";
            two.down = n == NEWEST;
        });
        let run = home.new_text();
        for rule in [UPLINK, "governance.firmware_skew"] {
            assert!(
                has(&run, &format!("NOT KNOWN NOW {rule}: ")),
                "{rule}: {}",
                run.out
            );
        }
        assert!(!has(&run, "GONE"), "{}", run.out);
    }

    #[test]
    fn a_device_that_is_not_in_the_newest_snapshot_is_not_known_now() {
        // As after `collect --device ap-one`: no rule says INDET for the other device.
        let home = Home::full(|_, _, two| two.slow_port = true);
        home.1
            .append(&Snapshot {
                schema: SCHEMA,
                collector: "example".to_string(),
                site: "home".to_string(),
                taken_ms: T0 + READS * STEP,
                devices: vec![device(false, &good(READS))],
            })
            .expect("append");
        let run = home.new_text();
        let line = format!("NOT KNOWN NOW {UPLINK}: ap-two lan1");
        assert!(has(&run, &line), "{}", run.out);
        assert!(!has(&run, "GONE"), "{}", run.out);
    }

    #[test]
    fn a_rule_that_cannot_decide_now_is_not_known_now() {
        // Both devices answer, but the port list of one of them does not.
        let home = Home::full(|_, one, _| one.slow_port = true);
        let mut snapshot = Snapshot {
            schema: SCHEMA,
            collector: "example".to_string(),
            site: "home".to_string(),
            taken_ms: T0 + READS * STEP,
            devices: vec![device(false, &good(READS)), device(true, &good(READS))],
        };
        let d = &mut snapshot.devices[0];
        d.responses.remove("network.device.status");
        d.records.retain(|r| r.source != "network.device.status");
        home.1.append(&snapshot).expect("append");
        let run = home.new_text();
        assert!(has(&run, &format!("INDET {UPLINK}")), "{}", run.out);
        assert!(
            has(&run, &format!("NOT KNOWN NOW {UPLINK}: ")),
            "{}",
            run.out
        );
        assert!(!has(&run, "GONE"), "{}", run.out);
    }

    #[test]
    fn a_grouped_finding_with_more_clients_is_unchanged() {
        let home = Home::full(|n, one, _| one.weak_clients = if n <= CUT { 7 } else { 9 });
        let plain = home.run(&["check"]);
        assert!(
            plain
                .out
                .contains("ap-one: the signal of 9 clients stays weak"),
            "{}",
            plain.out
        );
        let run = home.new_text();
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(!run.out.contains("signal of"), "{}", run.out);
        assert!(run.out.contains("nothing is new"), "{}", run.out);
    }

    fn batch(read: u64, radar: &[u64]) -> Batch {
        Batch {
            schema: EVENT_SCHEMA,
            collector: "example".to_string(),
            device: "ap-one".to_string(),
            read_ms: T0 + read * STEP,
            covers_from_ms: T0 - 48 * HOUR,
            gap: None,
            buffer_ms: Some(30 * MIN),
            last: None,
            skipped: 0,
            unreadable: 0,
            entries: radar
                .iter()
                .map(|n| Entry {
                    id: *n,
                    time_ms: T0 + n * STEP,
                    at_ms: Some(T0 + n * STEP),
                    priority: 30,
                    msg: format!("hostapd: {IFNAME}: DFS-RADAR-DETECTED freq=5500"),
                })
                .collect(),
        }
    }

    #[test]
    fn the_state_before_does_not_see_later_log_lines() {
        let home = Home::full(|_, _, _| ());
        let one = Mac::parse(ONE).expect("mac");
        for batch in [batch(CUT, &[]), batch(NEWEST, &[150, 151, 152])] {
            home.1
                .append_events(&one, |_| Some(batch.clone()))
                .expect("events");
        }
        let run = home.new_text();
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            has(&run, "NEW WARN governance.dfs_radar_recurring: ap-one:"),
            "{}",
            run.out
        );
    }

    #[test]
    fn the_state_before_does_not_see_later_runs() {
        let home = Home::full(|n, _, two| two.down = n > CUT && n < NEWEST - 10);
        let run = home.new_text();
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            has(
                &run,
                "NEW WARN governance.collector_transport_failures: ap-two:"
            ),
            "{}",
            run.out
        );
    }

    #[test]
    fn a_snapshot_at_the_limit_is_old_enough() {
        let home = Home::site(&[CUT, NEWEST], |_, _, _| ());
        let run = home.new_text();
        assert!(run.out.starts_with("compared with "), "{}", run.out);
        assert!(!run.out.contains("note:"), "{}", run.out);
    }

    #[test]
    fn no_old_enough_snapshot_is_an_error() {
        let home = Home::site(&[CUT + 1, NEWEST], |_, _, _| ());
        for args in [&["check", "--new"][..], &["check", "--new", "--json"]] {
            let run = home.run(args);
            assert_eq!(run.code, 2, "{}", run.out);
            assert!(run.out.is_empty(), "{}", run.out);
            assert!(run.err.contains("24 h"), "{}", run.err);
            assert!(run.err.contains("23 h 45 min"), "{}", run.err);
        }
        for home in [Home::empty(), Home::site(&[], |_, _, _| ())] {
            let run = home.run(&["check", "--new"]);
            assert_eq!(run.code, 2, "{}", run.out);
            assert!(run.err.contains("no snapshot"), "{}", run.err);
        }
    }

    #[test]
    fn a_gap_in_the_record_is_named() {
        let home = Home::site(&[0, 193], |_, _, _| ());
        let run = home.new_text();
        assert!(
            run.out
                .contains("\nnote: that snapshot is 48 h 15 min older"),
            "{}",
            run.out
        );
        let json = home.run(&["check", "--new", "--json"]);
        assert!(json.err.contains("48 h 15 min"), "{}", json.err);
        let none = Home::site(&[0, 192], |_, _, _| ());
        assert!(!none.new_text().out.contains("note:"));
    }

    #[test]
    fn a_damaged_snapshot_is_shown_and_not_compared() {
        let home = Home::full(|_, _, _| ());
        home.damage(NEWEST);
        let run = home.new_text();
        assert!(has(&run, "INDET store: "), "{}", run.out);
        // The newest readable snapshot is one step older, so the cut is too.
        assert!(
            run.out.starts_with("compared with 2026-01-02T01:30:00Z"),
            "{}",
            run.out
        );

        let old = Home::site(&[CUT, NEWEST], |_, _, _| ());
        old.damage(CUT);
        let run = old.run(&["check", "--new"]);
        assert_eq!(run.code, 2, "{}", run.out);
        assert!(run.err.contains("cannot be read"), "{}", run.err);
    }

    #[test]
    fn json_has_each_list() {
        let home = Home::full(|n, one, two| {
            one.slow_port = n == NEWEST;
            two.slow_port = n < 150;
        });
        let value = home.new_json();
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        let mut expected = [
            "compared_with",
            "new",
            "worse",
            "gone",
            "not_known_now",
            "indeterminate",
            "unchanged",
        ];
        expected.sort_unstable();
        assert_eq!(keys, expected);
        assert_eq!(value["compared_with"], "2026-01-02T01:45:00Z");
        assert_eq!(value["new"][0]["rule"], UPLINK);
        assert_eq!(value["new"][0]["severity"], "warn");
        assert!(value["new"][0].get("key").is_none(), "{value}");
        assert_eq!(value["gone"][0]["rule"], UPLINK);
        assert_eq!(value["worse"], json!([]));
        assert_eq!(value["not_known_now"], json!([]));
        assert_eq!(value["unchanged"], 1);
        assert_eq!(value["indeterminate"], json!([]));
    }

    #[test]
    fn plain_check_is_unchanged() {
        let home = Home::full(|_, one, _| one.weak_clients = 7);
        let text = home.run(&["check"]);
        assert!(text.out.contains("WARN "), "{}", text.out);
        assert!(!text.out.contains("compared with"), "{}", text.out);
        assert!(!text.out.contains("unchanged"), "{}", text.out);
        let json: Value = serde_json::from_str(&home.run(&["check", "--json"]).out).expect("JSON");
        let keys: Vec<&String> = json.as_object().expect("object").keys().collect();
        assert_eq!(keys, ["findings", "indeterminate"]);
        assert!(json["findings"][0].get("key").is_none(), "{json}");
    }

    #[test]
    fn an_unknown_with_another_number_is_not_new() {
        use wrtscope::check::{Indeterminate, Report, compare};
        let one = |reason: &str| Report {
            indeterminate: vec![Indeterminate {
                rule: UPLINK,
                reason: reason.to_string(),
            }],
            ..Report::default()
        };
        let new =
            |before: &str, now: &str| compare(&one(before), &one(now), true).indeterminate.len();
        let log = "ap-1: the log is complete for 75% of the last 24 hours, 1 gaps";
        assert_eq!(
            new(log, &log.replace("75%", "8%").replace(", 1", ", 12")),
            0
        );
        // Another device, radio, client or reason is new.
        assert_eq!(new(log, &log.replace("ap-1", "ap-2")), 1);
        assert_eq!(new("ap radio0: 1 reads", "ap radio1: 1 reads"), 1);
        assert_eq!(
            new("02:00:00:00:00:01: 1 reads", "02:00:00:00:00:02: 1 reads"),
            1
        );
        assert_eq!(new("ap: no log is recorded", log), 1);
    }

    impl Home {
        fn config(&self, text: &str) {
            let path = self.0.path().join("config.toml");
            let old = std::fs::read_to_string(&path).expect("read");
            std::fs::write(&path, format!("{old}{text}")).expect("write");
        }
    }

    fn quiet_rule(text: &str, until: &str) -> String {
        format!(
            "[[quiet]]\nrule = \"{UPLINK}\"\nmatch = \"{text}\"\nwhy = \"old switch\"\n\
             until = \"{until}\"\n"
        )
    }

    #[test]
    fn check_counts_a_quiet_finding_and_does_not_warn() {
        let home = Home::full(|_, one, _| one.slow_port = true);
        let plain = home.run(&["check"]);
        assert_eq!(plain.code, 1, "{}", plain.out);
        assert!(!plain.out.contains("quiet"), "{}", plain.out);
        home.config(&quiet_rule("ap-one lan1", "2026-12-31"));

        let run = home.run(&["check"]);
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(!run.out.contains(UPLINK), "{}", run.out);
        assert!(
            has(&run, "1 finding is quiet, --all shows it"),
            "{}",
            run.out
        );

        let run = home.run(&["check", "--all"]);
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(
            has(&run, &format!("QUIET WARN {UPLINK}: ap-one lan1")),
            "{}",
            run.out
        );
        assert!(
            run.out
                .contains("\n  quiet (until 2026-12-31): old switch\n"),
            "{}",
            run.out
        );
        assert!(!run.out.contains("matches no finding"), "{}", run.out);

        let run = home.run(&["check", "--json"]);
        assert_eq!(run.code, 0, "{}", run.out);
        let json: Value = serde_json::from_str(&run.out).expect("JSON");
        assert_eq!(json["quiet"][0]["rule"], UPLINK);
        assert_eq!(json["quiet"][0]["why"], "old switch");
        assert_eq!(json["quiet"][0]["until"], "2026-12-31");
        let shown = json["findings"].as_array().expect("list");
        assert!(shown.iter().all(|f| f["rule"] != UPLINK), "{json}");
    }

    #[test]
    fn a_quiet_rule_for_another_device_or_one_that_ended_hides_nothing() {
        let home = Home::full(|_, one, _| one.slow_port = true);
        home.config(&quiet_rule("ap-two", "2026-12-31"));
        // The newest snapshot is of 3 January.
        home.config(&quiet_rule("ap-one", "2026-01-02"));
        let run = home.run(&["check", "--all"]);
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(
            has(&run, &format!("WARN {UPLINK}: ap-one lan1")),
            "{}",
            run.out
        );
        let note = "\n  a quiet rule for this ended after 2026-01-02: old switch\n";
        assert!(run.out.contains(note), "{}", run.out);
        let unused = format!("quiet rule 1: {UPLINK} with \"ap-two\" matches no finding now");
        assert!(has(&run, &unused), "{}", run.out);
        assert!(!run.out.contains("quiet rule 2"), "{}", run.out);
        assert!(!run.out.contains("finding is quiet"), "{}", run.out);
    }

    #[test]
    fn check_new_leaves_out_quiet_findings() {
        // New on ap-one, gone on ap-two.
        let home = Home::full(|n, one, two| {
            one.slow_port = n == NEWEST;
            two.slow_port = n <= CUT;
        });
        let run = home.new_text();
        assert_eq!(run.code, 1, "{}", run.out);
        assert!(has(&run, &format!("GONE {UPLINK}: ap-two")), "{}", run.out);
        home.config(&quiet_rule("lan1", "2026-12-31"));

        let run = home.new_text();
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(!run.out.contains(UPLINK), "{}", run.out);
        assert!(has(&run, "1 finding is quiet"), "{}", run.out);

        let run = home.run(&["check", "--new", "--all"]);
        assert_eq!(run.code, 0, "{}", run.out);
        assert!(
            has(&run, &format!("QUIET NEW WARN {UPLINK}: ap-one lan1")),
            "{}",
            run.out
        );
        assert!(has(&run, &format!("GONE {UPLINK}: ap-two")), "{}", run.out);

        let json = home.new_json();
        let new = json["new"].as_array().expect("list");
        assert!(new.iter().all(|f| f["rule"] != UPLINK), "{json}");
        assert_eq!(json["gone"], json!([]));
        assert_eq!(json["quiet"][0]["rule"], UPLINK);
    }

    #[test]
    fn limits_of_the_config_are_used_and_printed() {
        let home = Home::full(|_, one, _| one.weak_clients = 1);
        let weak = "WARN coverage.client_signal_sustained";
        assert!(home.run(&["check"]).out.contains(weak));
        home.config("[thresholds]\nclient_signal_dbm = -84\n");
        let line = "limit from the config: client_signal_dbm -84 (default -72)";
        for args in [&["check"][..], &["check", "--new"]] {
            let run = home.run(args);
            assert!(!run.out.contains(weak), "{}", run.out);
            assert!(has(&run, line), "{}", run.out);
        }
        // The state of the day before is judged with the same limits, so nothing is gone.
        assert!(has(&home.new_text(), "nothing is new"));
        let limits = json!([{"key": "client_signal_dbm", "value": -84.0, "default": -72.0}]);
        assert_eq!(home.new_json()["limits"], limits);
        let run = home.run(&["check", "--json"]);
        let json: Value = serde_json::from_str(&run.out).expect("JSON");
        assert_eq!(json["limits"], limits);
    }
}
