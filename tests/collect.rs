//! Collection against a fake device.

#[cfg(test)]
mod t {
    use std::collections::HashMap;

    use serde_json::{Value, json};
    use wrtscope::collect::{EventRead, collect_device, collect_site, read_events};
    use wrtscope::fingerprint::Fingerprinter;
    use wrtscope::inventory::{Device, Role};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord};
    use wrtscope::registry::{self, Source};
    use wrtscope::transport::{ConnectError, Fetched, Fetcher, TlsPolicy};
    use wrtscope::types::{IfName, Site};

    /// Collector time of every request: midpoint is 1_000_000_000_500 ms.
    const SENT_MS: u64 = 1_000_000_000_000;
    const ELAPSED_MS: u64 = 1000;

    #[derive(Clone, Default)]
    struct Fake {
        replies: HashMap<String, (FetchOutcome, Option<Value>)>,
    }

    impl Fake {
        fn ok(mut self, source: &Source, body: Value) -> Self {
            self.replies
                .insert(source.name(), (FetchOutcome::Ok, Some(body)));
            self
        }
        fn outcome(mut self, source: &Source, outcome: FetchOutcome) -> Self {
            self.replies.insert(source.name(), (outcome, None));
            self
        }
    }

    impl Fetcher for Fake {
        fn fetch(&self, source: &Source) -> Fetched {
            let (outcome, body) = self
                .replies
                .get(&source.name())
                .cloned()
                .unwrap_or((FetchOutcome::Absent, None));
            Fetched {
                record: FetchRecord {
                    source: source.name(),
                    outcome,
                    sent_ms: Some(SENT_MS),
                    elapsed_ms: ELAPSED_MS,
                },
                body,
            }
        }
    }

    fn device(name: &str) -> Device {
        Device {
            name: name.to_string(),
            url: http::Uri::from_static("https://192.0.2.2"),
            role: Role::Ap,
            username: "wrtscope".to_string(),
            tls: TlsPolicy::Verify,
            uplink_port: None,
            apply_username: None,
            ping: None,
        }
    }

    fn secrets() -> Fingerprinter {
        Fingerprinter::from_key([1; 32])
    }

    fn collect(fake: Fake) -> DeviceSnapshot {
        collect_device(&device("ap"), || Ok(fake), &secrets(), false)
    }

    fn ifname(name: &str) -> IfName {
        IfName::parse(name).expect("valid name")
    }

    fn wireless(names: &[&str]) -> Value {
        let list: Vec<Value> = names.iter().map(|n| json!({"ifname": n})).collect();
        json!({"radio0": {"up": true, "interfaces": list}})
    }

    fn record<'a>(out: &'a DeviceSnapshot, source: &Source) -> &'a FetchRecord {
        out.records
            .iter()
            .find(|r| r.source == source.name())
            .expect("record")
    }

    #[test]
    fn plans_and_keeps_every_outcome() {
        let out = collect(
            Fake::default()
                .ok(&Source::SystemBoard, json!({"model": "x"}))
                .outcome(&Source::SystemInfo, FetchOutcome::Denied),
        );
        let names: Vec<String> = registry::device_plan().iter().map(Source::name).collect();
        assert_eq!(out.planned, names);
        assert_eq!(out.records.len(), names.len());
        assert_eq!(
            record(&out, &Source::SystemInfo).outcome,
            FetchOutcome::Denied
        );
        assert_eq!(
            record(&out, &Source::DeviceStatus).outcome,
            FetchOutcome::Absent
        );
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.role, "ap");
    }

    /// Counts the calls that are sent.
    struct Counted(Fake, std::sync::Mutex<Vec<String>>);

    impl Fetcher for &Counted {
        fn fetch(&self, source: &Source) -> Fetched {
            self.1.lock().expect("lock").push(source.name());
            self.0.fetch(source)
        }
    }

    fn sent(fake: Fake) -> (DeviceSnapshot, Vec<String>) {
        let counted = Counted(fake, std::sync::Mutex::default());
        let out = collect_device(&device("ap"), || Ok(&counted), &secrets(), false);
        (out, counted.1.into_inner().expect("lock"))
    }

    #[test]
    fn what_a_reply_rules_out_is_not_asked() {
        let plan: Vec<String> = registry::device_plan().iter().map(Source::name).collect();
        let base = || {
            Fake::default()
                .ok(
                    &Source::UciConfigs,
                    json!({"configs": ["network", "wireless"]}),
                )
                .ok(&Source::DeviceStatus, json!({"eth0": {}, "lan1": {}}))
        };
        let (out, calls) = sent(base());
        let names: Vec<&str> = out.records.iter().map(|r| r.source.as_str()).collect();
        assert_eq!(names, plan);
        for record in &out.records {
            let asked = calls.contains(&record.source);
            assert_eq!(asked, record.sent_ms.is_some(), "{record:?}");
            assert!(
                asked || record.outcome == FetchOutcome::Absent,
                "{record:?}"
            );
        }
        let asked = |part: &str| calls.iter().filter(|c| c.contains(part)).count();
        let uci = |calls: &[String]| calls.iter().filter(|c| c.starts_with("uci.")).count();
        assert_eq!(asked("/sys/class/net/"), 4, "{calls:?}");
        assert_eq!(uci(&calls), 3, "{calls:?}");
        assert_eq!((asked("_input"), asked("/name")), (4, 0));
        assert_eq!((asked("/temp"), asked("/type")), (8, 0));
        assert_eq!((asked("dawn."), asked("usteer.")), (1, 1));

        // A sensor and a daemon that are there.
        let sensor = plan.iter().position(|s| s.ends_with("hwmon1/temp1_input"));
        let sensor = &registry::device_plan()[sensor.expect("sensor")];
        let (_, calls) = sent(
            base()
                .ok(sensor, json!({"data": "41000"}))
                .ok(&Source::UsteerClients, json!({}))
                .outcome(&Source::DawnHearingMap, FetchOutcome::Denied),
        );
        for name in ["hwmon1/name", "usteer.remote_info", "dawn.get_network"] {
            assert!(calls.iter().any(|c| c.ends_with(name)), "{name}: {calls:?}");
        }

        // A reply that is missing or has another form rules out nothing.
        let ports = plan.iter().filter(|s| s.contains("/net/")).count();
        let packages = uci(&plan);
        for (configs, status) in [
            (json!({}), json!({})),
            (json!({"configs": []}), json!([])),
            (json!({"configs": ["network", 1]}), json!(null)),
        ] {
            let (_, calls) = sent(
                Fake::default()
                    .ok(&Source::UciConfigs, configs)
                    .ok(&Source::DeviceStatus, status),
            );
            let asked = |part: &str| calls.iter().filter(|c| c.contains(part)).count();
            assert_eq!((asked("/net/"), uci(&calls)), (ports, packages));
        }
    }

    #[test]
    fn calls_that_are_not_sent_do_not_hide_a_dead_device() {
        /// Answers the first replies, then nothing any more.
        struct Dies(std::sync::Mutex<usize>);
        impl Fetcher for &Dies {
            fn fetch(&self, source: &Source) -> Fetched {
                let fake = Fake::default().ok(&Source::DeviceStatus, json!({"lan4": {}}));
                let mut dead = self.0.lock().expect("lock");
                if *dead > 0 || source.name().ends_with("/proc/stat") {
                    *dead += 1;
                    let reason = "timed out".to_string();
                    return fake
                        .outcome(source, FetchOutcome::Failed { reason })
                        .fetch(source);
                }
                fake.fetch(source)
            }
        }
        // Four sensors are asked for, then only one of seven ports.
        let dies = Dies(std::sync::Mutex::new(0));
        collect_device(&device("ap"), || Ok(&dies), &secrets(), false);
        assert_eq!(*dies.0.lock().expect("lock"), 5);
    }

    fn log_reply() -> Fake {
        let row = |id: u64, msg: &str| json!({"id": id, "priority": 30, "source": 1, "time": SENT_MS - 1000, "msg": msg});
        Fake::default()
            .ok(
                &Source::SystemInfo,
                json!({"uptime": 600, "localtime": SENT_MS / 1000}),
            )
            .ok(
                &Source::DeviceStatus,
                json!({"br-lan": {"macaddr": "02:00:00:00:00:AA"}}),
            )
            .ok(
                &Source::Log,
                json!({"log": [row(4, "a: b"), row(5, "app: password=hunter2")]}),
            )
    }

    fn events(fake: Fake) -> EventRead {
        read_events(&device("ap"), || Ok(fake), &secrets())
    }

    #[test]
    fn a_log_read_has_its_clocks_and_no_secret() {
        let (id, read) = events(log_reply()).result.expect("read");
        assert_eq!(id.as_str(), "02:00:00:00:00:aa");
        assert_eq!(read.read_ms, SENT_MS);
        assert_eq!(read.boot_ms, Some(SENT_MS - 600_000));
        // The clock of the device is read in the middle of the call.
        assert_eq!(read.skew_ms, Some(-500));
        assert_eq!(read.entries[0].at_ms, Some(SENT_MS - 500));
        assert!(read.entries[1].msg.starts_with("app: password=hmac:"));
        assert!(!format!("{read:?}").contains("hunter2"));
    }

    #[test]
    fn a_log_that_cannot_be_used_says_why() {
        let failed = FetchOutcome::Failed {
            reason: "timed out".to_string(),
        };
        for (fake, why) in [
            (
                log_reply().outcome(&Source::Log, FetchOutcome::Denied),
                "log.read: refused by the ACL",
            ),
            (
                log_reply().outcome(&Source::Log, FetchOutcome::Absent),
                "log.read is absent",
            ),
            (
                log_reply().outcome(&Source::Log, failed.clone()),
                "timed out",
            ),
            (
                log_reply().ok(&Source::Log, json!({"log": 1})),
                "log.read: unexpected shape",
            ),
            (
                log_reply().outcome(&Source::DeviceStatus, failed.clone()),
                "the MAC address of the device is not known",
            ),
        ] {
            let read = events(fake);
            assert!(read.connected);
            let error = read.result.expect_err(why);
            assert!(error.contains(why), "{error}");
        }
        // Without the clock the text is still used, but it has no place in time.
        let (_, read) = events(log_reply().outcome(&Source::SystemInfo, failed))
            .result
            .expect("read");
        assert_eq!((read.boot_ms, read.skew_ms), (None, None));
        assert_eq!(read.entries[0].at_ms, None);

        let down = read_events(
            &device("ap"),
            || Err::<Fake, _>(ConnectError::Unreachable("refused".to_string())),
            &secrets(),
        );
        assert!(!down.connected && down.result.is_err());
    }

    #[test]
    fn a_dead_radio_is_recorded_as_absent() {
        let status = Source::HostapdStatus(ifname("phy0-ap0"));
        let out = collect(
            Fake::default().ok(&Source::WirelessStatus, wireless(&["phy0-ap0", "phy0-ap0"])),
        );
        assert_eq!(record(&out, &status).outcome, FetchOutcome::Absent);
        assert_eq!(
            out.planned.iter().filter(|p| **p == status.name()).count(),
            1
        );
        assert_eq!(out.planned.len(), out.records.len());
    }

    #[test]
    fn hostile_and_too_many_interface_names() {
        let mut names = vec![
            "../x".to_string(),
            "a b".to_string(),
            "x".repeat(100),
            String::new(),
        ];
        names.extend((0..10_000).map(|i| format!("w{i}")));
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let out = collect(Fake::default().ok(&Source::WirelessStatus, wireless(&refs)));
        let per_interface = registry::interface_plan(&ifname("w0")).len();
        assert_eq!(
            out.planned.len(),
            registry::device_plan().len() + 32 * per_interface
        );
        assert!(!out.planned.iter().any(|p| p.contains("..")));
    }

    #[test]
    fn odd_shapes_and_missing_fields_do_not_panic() {
        for body in [
            json!(null),
            json!([1]),
            json!({"radio0": 1}),
            json!({"radio0": {"interfaces": {}}}),
            json!({"radio0": {"interfaces": [{}, {"ifname": 3}]}}),
        ] {
            let out = collect(
                Fake::default()
                    .ok(&Source::WirelessStatus, body.clone())
                    .ok(&Source::DeviceStatus, body.clone())
                    .ok(&Source::SystemInfo, body),
            );
            assert_eq!(out.planned.len(), registry::device_plan().len());
            assert_eq!(out.id, None);
            assert_eq!(out.clock_skew_ms, None);
        }
    }

    #[test]
    fn id_prefers_the_bridge_and_skips_bad_values() {
        let id = |body| {
            collect(Fake::default().ok(&Source::DeviceStatus, body))
                .id
                .map(|m| m.to_string())
        };
        assert_eq!(
            id(json!({"eth0": {"macaddr": "02:00:00:00:00:01"},
                      "br-lan": {"macaddr": "02:00:00:00:00:02"}})),
            Some("02:00:00:00:00:02".to_string())
        );
        assert_eq!(
            id(json!({"br-lan": {"macaddr": "nonsense"},
                      "lan1": {"macaddr": "02:00:00:00:00:03"}})),
            Some("02:00:00:00:00:03".to_string())
        );
    }

    #[test]
    fn clock_skew_removes_the_time_zone() {
        let skew = |localtime: Value| {
            collect(Fake::default().ok(&Source::SystemInfo, json!({"localtime": localtime})))
                .clock_skew_ms
        };
        let now = 1_000_000_000i64;
        // Collector midpoint is now + 0.5 s.
        assert_eq!(skew(json!(now + 30)), Some(29_500));
        assert_eq!(skew(json!(now - 30)), Some(-30_500));
        assert_eq!(skew(json!(now + 5 * 3600 + 45 * 60 + 2)), Some(1_500));
        assert_eq!(skew(json!(now - 8 * 3600)), Some(-500));
        assert_eq!(skew(json!(now + 7 * 60)), None);
        assert_eq!(skew(json!(0)), None);
        assert_eq!(skew(json!(i64::MAX)), None);
        assert_eq!(skew(json!("soon")), None);
    }

    #[test]
    fn secrets_are_replaced_in_every_body() {
        let secret = "correct-horse-battery";
        let body = json!({"radio0": {"interfaces": [{"ifname": "w0",
            "config": {"key": secret}}]}, "values": {"a": {"password": secret}}});
        let out = collect(
            Fake::default()
                .ok(&Source::WirelessStatus, body.clone())
                .ok(&Source::SystemBoard, body.clone())
                .ok(&Source::HostapdStatus(ifname("w0")), body),
        );
        assert_eq!(out.responses.len(), 3);
        let text = serde_json::to_string(&out).expect("json");
        assert!(!text.contains(secret), "{text}");
    }

    #[test]
    fn one_device_down_or_broken_does_not_stop_the_others() {
        let devices = [device("up"), device("down"), device("bug")];
        let snapshot = collect_site(
            &Site::parse("home").expect("site"),
            5,
            &devices,
            |d| match d.name.as_str() {
                "down" => Err(ConnectError::LoginRefused),
                "bug" => panic!("boom"),
                _ => Ok(Fake::default()),
            },
            &secrets(),
            false,
        );
        let [up, down, bug] = snapshot.devices.as_slice() else {
            panic!("three devices");
        };
        assert_eq!(
            (up.name.as_str(), up.connect_error.as_deref()),
            ("up", None)
        );
        assert!(!up.records.is_empty());
        assert!(down.connect_error.is_some() && down.records.is_empty());
        assert!(!down.planned.is_empty());
        assert_eq!(bug.connect_error.as_deref(), Some("internal error"));
        assert_eq!(snapshot.taken_ms, 5);
    }

    #[test]
    fn a_device_that_stops_answering_gets_no_more_calls() {
        let timeout = || FetchOutcome::Failed {
            reason: "timed out".to_string(),
        };
        let plan = registry::device_plan();
        let sent = |failing: &[Source]| {
            let fake = failing
                .iter()
                .fold(Fake::default(), |f, s| f.outcome(s, timeout()));
            let out = collect(fake);
            assert_eq!(out.records.len(), plan.len());
            let failed = |r: &&FetchRecord| matches!(r.outcome, FetchOutcome::Failed { .. });
            (
                out.records.iter().filter(|r| r.sent_ms.is_some()).count(),
                out.records.iter().filter(failed).count(),
            )
        };
        assert_eq!(sent(&plan[3..]), (3 + 5, plan.len() - 3));
        // Four failures in a row are not enough. The kinds of 8 absent sensors and the second
        // reply of 2 absent daemons are not asked for.
        assert_eq!(sent(&plan[3..7]), (plan.len() - 10, 4));
    }

    /// A `Fake` that keeps the order of what was asked.
    struct Recording<'a>(Fake, &'a std::cell::RefCell<Vec<Source>>);

    impl Fetcher for Recording<'_> {
        fn fetch(&self, source: &Source) -> Fetched {
            self.1.borrow_mut().push(source.clone());
            self.0.fetch(source)
        }
    }

    fn collect_asking(fake: Fake, neighbors: bool) -> (DeviceSnapshot, Vec<Source>) {
        let asked = std::cell::RefCell::new(Vec::new());
        let fetcher = Recording(fake, &asked);
        let out = collect_device(&device("ap"), || Ok(fetcher), &secrets(), neighbors);
        (out, asked.into_inner())
    }

    fn scanned(asked: &[Source]) -> Vec<String> {
        asked
            .iter()
            .filter(|s| matches!(s, Source::IwinfoScan(_)))
            .map(Source::name)
            .collect()
    }

    fn radio_status() -> Value {
        let iface = |mode: &str, ifname: &str| json!({"ifname": ifname, "config": {"mode": mode}});
        json!({
            "radio0": {"disabled": false, "interfaces":
                [{"config": {"mode": "ap"}}, {"ifname": "../x", "config": {"mode": "ap"}},
                 iface("monitor", "mon0"), iface("ap", "a0"), iface("ap", "a1")]},
            "radio1": {"disabled": true, "interfaces": [iface("ap", "b0")]},
            "radio2": {"disabled": false, "interfaces": [iface("ap", "c0"), iface("sta", "c1")]},
            "radio3": {"disabled": false, "interfaces": [iface("ap", "d0"), iface("mesh", "d1")]},
            "radio4": {"disabled": false, "interfaces": [iface("ap", "e0")]},
        })
    }

    #[test]
    fn a_normal_collect_never_scans() {
        let fake = Fake::default().ok(&Source::WirelessStatus, radio_status());
        let (out, asked) = collect_asking(fake, false);
        assert_eq!(scanned(&asked), Vec::<String>::new());
        assert!(!out.planned.iter().any(|p| p.contains("scan")));
    }

    #[test]
    fn a_scan_is_last_and_once_for_each_radio_that_can() {
        let fake = Fake::default().ok(&Source::WirelessStatus, radio_status());
        let (out, asked) = collect_asking(fake, true);
        let expected = ["iwinfo.scan:a0", "iwinfo.scan:e0"];
        assert_eq!(scanned(&asked), expected);
        let last: Vec<String> = asked[asked.len() - 2..].iter().map(Source::name).collect();
        assert_eq!(last, expected);
        assert_eq!(out.planned[out.planned.len() - 2..], expected);
        assert_eq!(out.planned.len(), out.records.len());
    }

    /// Radios whose counters grow with the time that was waited.
    struct Radios {
        /// Transmit ms in a second before the scan, and after it.
        tx: (u64, u64),
        /// The survey is updated.
        fresh: bool,
        scan: FetchOutcome,
        scanned: std::cell::Cell<bool>,
        ms: std::cell::Cell<u64>,
    }

    impl Radios {
        fn new(before: u64, after: u64) -> Self {
            Radios {
                tx: (before, after),
                fresh: true,
                scan: FetchOutcome::Ok,
                scanned: false.into(),
                ms: 0.into(),
            }
        }
    }

    impl Fetcher for Radios {
        fn fetch(&self, source: &Source) -> Fetched {
            let status = |name: &str| json!({"ifname": name, "config": {"mode": "ap"}});
            let ms = self.ms.get();
            let fake = match source {
                Source::WirelessStatus => Fake::default().ok(
                    source,
                    json!({"radio0": {"interfaces": [status("w0")]},
                        "radio1": {"interfaces": [status("w1")]}}),
                ),
                Source::HostapdStatus(_) => Fake::default().ok(source, json!({"freq": 5180})),
                Source::IwinfoSurvey(_) => {
                    let rate = if self.scanned.get() {
                        self.tx.1
                    } else {
                        self.tx.0
                    };
                    let active = if self.fresh { 10_000 + ms } else { 10_000 };
                    let row = |mhz: u64, tx: u64| json!({"mhz": mhz, "active_time": active, "tx_time": tx});
                    // Another frequency always stands still.
                    Fake::default().ok(
                        source,
                        json!({"results": [row(5200, 7),
                            row(5180, self.tx.0 * 100 + rate * ms / 1000)]}),
                    )
                }
                Source::IwinfoScan(_) => {
                    self.scanned.set(true);
                    match &self.scan {
                        FetchOutcome::Ok => Fake::default().ok(source, json!({"results": []})),
                        other => Fake::default().outcome(source, other.clone()),
                    }
                }
                _ => Fake::default(),
            };
            fake.fetch(source)
        }

        fn wait(&self, time: std::time::Duration) {
            self.ms
                .set(self.ms.get() + u64::try_from(time.as_millis()).expect("short"));
        }
    }

    /// The failures of a collect with a scan: source and reason.
    fn after_scan(radios: Radios) -> Vec<(String, String)> {
        let out = collect_device(&device("ap"), || Ok(radios), &secrets(), true);
        assert_eq!(out.planned.len(), out.records.len());
        failures(&out)
    }

    fn failures(out: &DeviceSnapshot) -> Vec<(String, String)> {
        out.records
            .iter()
            .filter_map(|r| match &r.outcome {
                FetchOutcome::Failed { reason } => Some((r.source.clone(), reason.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_radio_that_stops_after_its_scan_ends_all_scans() {
        let found = after_scan(Radios::new(4, 0));
        let [(check, why), (next, skipped)] = &found[..] else {
            panic!("{found:?}");
        };
        assert_eq!(
            (check.as_str(), next.as_str()),
            ("scan.check:w0", "iwinfo.scan:w1")
        );
        assert!(why.ends_with("wifi down radio0; wifi up radio0"), "{why}");
        assert!(skipped.starts_with("not scanned"), "{skipped}");
        // The answer was lost, but the scan ran.
        let mut lost = Radios::new(4, 0);
        lost.scan = FetchOutcome::Failed {
            reason: "timeout".to_string(),
        };
        assert!(after_scan(lost).iter().any(|(s, _)| s == "scan.check:w0"));
    }

    #[test]
    fn no_warning_for_a_radio_that_sends_or_cannot_be_judged() {
        assert_eq!(after_scan(Radios::new(4, 4)), []);
        // Less than before, but it sends.
        assert_eq!(after_scan(Radios::new(4, 1)), []);
        // The driver never counts transmit time.
        assert_eq!(after_scan(Radios::new(0, 0)), []);
        // The survey itself stands still.
        let mut old = Radios::new(4, 0);
        old.fresh = false;
        assert_eq!(after_scan(old), []);
        // The scan was refused, so it cannot be the reason.
        let mut refused = Radios::new(4, 0);
        refused.scan = FetchOutcome::Denied;
        assert_eq!(after_scan(refused), []);
    }

    #[test]
    fn a_stopped_radio_ends_the_scans_of_the_other_devices() {
        let devices = [device("one"), device("two")];
        let snapshot = collect_site(
            &Site::parse("home").expect("site"),
            5,
            &devices,
            |_| Ok(Radios::new(4, 0)),
            &secrets(),
            true,
        );
        let mut found: Vec<usize> = snapshot
            .devices
            .iter()
            .map(|d| {
                failures(d)
                    .iter()
                    .filter(|f| f.1.starts_with("not scanned"))
                    .count()
            })
            .collect();
        // Either device can be the first one.
        found.sort_unstable();
        assert_eq!(found, [1, 2]);
    }

    #[test]
    fn a_hostile_status_cannot_ask_for_endless_scans() {
        let radios: serde_json::Map<String, Value> = (0..100)
            .map(|i| {
                let iface = json!({"ifname": format!("w{i}"), "config": {"mode": "ap"}});
                (format!("radio{i}"), json!({"interfaces": [iface]}))
            })
            .collect();
        let fake = Fake::default().ok(&Source::WirelessStatus, Value::Object(radios));
        let (_, asked) = collect_asking(fake, true);
        assert_eq!(scanned(&asked).len(), 32);
    }

    #[test]
    fn a_scan_reply_keeps_radio_data_only() {
        let scan = Source::IwinfoScan(ifname("w0"));
        let row = json!({"ssid": "stranger", "bssid": "02:00:00:00:00:10", "mode": "Master",
            "band": 5, "channel": 36, "mhz": 5180, "signal": -70, "quality": 40,
            "ht_operation": {"primary_channel": 36, "secondary_channel_offset": "above",
                "channel_width": 2040, "ssid": "stranger"},
            "vht_operation": {"channel_width": 80, "center_freq_1": 42, "center_freq_2": 0},
            "he_operation": {"channel_width": 80}, "eht_operation": {"channel_width": 160},
            "encryption": {"enabled": true}});
        let wrong = json!({"bssid": "stranger", "band": "stranger", "channel": ["stranger"],
            "mhz": {"ssid": "stranger"}, "signal": null, "ht_operation": "stranger",
            "vht_operation": {"channel_width": "stranger", "secondary_channel_offset": "stranger"}});
        let kept = |body: Value| {
            let fake = Fake::default()
                .ok(&Source::WirelessStatus, wireless(&["w0"]))
                .ok(&scan, body);
            collect_asking(fake, true).0.responses[&scan.name()].clone()
        };
        let body =
            json!({"results": [row, "stranger", 7, ["stranger"], wrong], "ssid": "stranger"});
        assert_eq!(
            kept(body),
            json!({"results": [
                {"bssid": "02:00:00:00:00:10", "band": 5, "channel": 36, "mhz": 5180,
                 "signal": -70,
                 "ht_operation": {"primary_channel": 36, "secondary_channel_offset": "above",
                     "channel_width": 2040},
                 "vht_operation": {"channel_width": 80, "center_freq_1": 42, "center_freq_2": 0},
                 "he_operation": {"channel_width": 80},
                 "eht_operation": {"channel_width": 160}},
                {"vht_operation": {}},
            ]})
        );
        // No list is not an empty list.
        assert_eq!(
            kept(json!({"results": "stranger", "x": "stranger"})),
            json!({})
        );
    }

    /// Redacted replies of real devices. `tag` is the Wi-Fi driver family.
    struct Recorded {
        tag: &'static str,
    }

    impl Fetcher for Recorded {
        fn fetch(&self, source: &Source) -> Fetched {
            let name = source.name();
            let file = match name.split_once(':') {
                Some((call, ifname)) => format!("{call}@{}-{ifname}.json", self.tag),
                None => format!("{name}@{}.json", self.tag),
            };
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(file.replace('/', "_"));
            let fake = match std::fs::read_to_string(&path) {
                Ok(text) => Fake::default().ok(source, serde_json::from_str(&text).expect("JSON")),
                Err(_) => Fake::default(),
            };
            fake.fetch(source)
        }
    }

    #[test]
    fn replies_of_real_devices() {
        let count = |value: &Value| value.to_string().matches("\"SECRET\"").count();
        for (tag, ifnames, extra) in [
            ("ath", ["phy0-ap0", "phy1-ap0"], 1),
            ("mt76", ["wl0-ap0", "wl1-ap0"], 0),
        ] {
            let out = collect_device(&device(tag), || Ok(Recorded { tag }), &secrets(), false);
            for ifname in ifnames.map(ifname) {
                for source in registry::interface_plan(&ifname) {
                    // No reply of a real device is recorded for this one yet.
                    if matches!(source, Source::IwinfoFreqlist(_)) {
                        continue;
                    }
                    assert_eq!(
                        record(&out, &source).outcome,
                        FetchOutcome::Ok,
                        "{source:?}"
                    );
                }
            }
            // Eight device sources and six for each interface. Only `ath` has a swconfig switch.
            assert_eq!(out.responses.len(), 8 + extra + 2 * 6, "{tag}");
            assert!(out.id.is_some());

            // The redactor writes SECRET for each password. The collector must find them all.
            let responses = Value::Object(out.responses.clone());
            assert_eq!(count(&responses), 0);
            let print = secrets().fingerprint("SECRET");
            for source in ["uci.wireless", "network.wireless.status", "uci.dawn"] {
                let text = out.responses[source].to_string();
                assert_eq!(text.matches(&print).count(), 2, "{tag} {source}");
            }
        }
    }
}
