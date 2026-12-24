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
        }
    }

    fn secrets() -> Fingerprinter {
        Fingerprinter::from_key([1; 32])
    }

    fn collect(fake: Fake) -> DeviceSnapshot {
        collect_device(&device("ap"), || Ok(fake), &secrets())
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
            out.records.iter().filter(|r| r.sent_ms.is_some()).count()
        };
        assert_eq!(sent(&plan[3..]), 3 + 5);
        // Four failures in a row are not enough.
        assert_eq!(sent(&plan[3..7]), plan.len());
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
            let out = collect_device(&device(tag), || Ok(Recorded { tag }), &secrets());
            for ifname in ifnames.map(ifname) {
                for source in registry::interface_plan(&ifname) {
                    assert_eq!(
                        record(&out, &source).outcome,
                        FetchOutcome::Ok,
                        "{source:?}"
                    );
                }
            }
            // Seven device sources and six for each interface. Only `ath` has a swconfig switch.
            assert_eq!(out.responses.len(), 7 + extra + 2 * 6, "{tag}");
            assert!(out.id.is_some());

            // The redactor writes SECRET for each password. The collector must find them all.
            let responses = Value::Object(out.responses.clone());
            assert_eq!(count(&responses), 0);
            let print = secrets().fingerprint("SECRET");
            for source in ["uci.wireless", "network.wireless.status"] {
                let text = out.responses[source].to_string();
                assert_eq!(text.matches(&print).count(), 2, "{tag} {source}");
            }
        }
    }
}
