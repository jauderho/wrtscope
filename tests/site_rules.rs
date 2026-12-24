//! The rules that compare devices, and the uplink rule: fire, stay quiet, INDET, boundaries.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};

    const SSID: &str = "roaming.ssid_settings_differ";
    const COUNTRY: &str = "governance.country_differs";
    const CLOCK: &str = "governance.clock_wrong";
    const UPLINK: &str = "capacity.uplink_shares_radio";
    const STATUS: &str = "network.wireless.status";
    const WIRELESS: &str = "uci.wireless";
    /// Stands for the fingerprint that the collector writes. It must not be in any report.
    const KEY: &str = "hmac:00112233445566778899aabbccddeeff";
    const OTHER_KEY: &str = "hmac:ffeeddccbbaa99887766554433221100";

    fn ap() -> Value {
        json!({"mode": "ap", "ssid": "net", "encryption": "psk2+ccmp", "key": KEY,
               "network": ["lan"]})
    }

    /// `ap()` with some options replaced. A string `"-"` removes the option.
    fn with(changes: Value) -> Value {
        let mut config = ap();
        for (name, value) in changes.as_object().expect("object") {
            let config = config.as_object_mut().expect("object");
            if value == "-" {
                config.remove(name);
            } else {
                config.insert(name.clone(), value.clone());
            }
        }
        config
    }

    struct Dev(DeviceSnapshot);

    impl Dev {
        fn new(name: &str) -> Self {
            let mut dev = Self(DeviceSnapshot {
                name: name.to_string(),
                id: None,
                role: "ap".to_string(),
                connect_error: None,
                clock_skew_ms: Some(0),
                planned: Vec::new(),
                records: Vec::new(),
                responses: Map::new(),
            });
            dev.put(STATUS, json!({}));
            dev.put(WIRELESS, json!({"values": {}}));
            dev
        }

        fn put(&mut self, source: &str, body: Value) {
            self.0.records.retain(|r| r.source != source);
            self.0.records.push(FetchRecord {
                source: source.to_string(),
                outcome: FetchOutcome::Ok,
                sent_ms: Some(1),
                elapsed_ms: 0,
            });
            self.0.responses.insert(source.to_string(), body);
        }

        fn fail(mut self, source: &str) -> Self {
            self.0.responses.remove(source);
            for record in self.0.records.iter_mut().filter(|r| r.source == source) {
                record.outcome = FetchOutcome::Failed {
                    reason: "timed out".to_string(),
                };
            }
            self
        }

        /// A radio with these interface configs. Each interface is on air.
        fn radio(mut self, radio: &str, country: Value, configs: &[Value]) -> Self {
            let mut interfaces = Vec::new();
            for (i, config) in configs.iter().enumerate() {
                let ifname = format!("{radio}-{i}");
                self.put(
                    &format!("hostapd.get_status:{ifname}"),
                    json!({"status": "ENABLED"}),
                );
                interfaces.push(
                    json!({"section": ifname, "ifname": ifname, "config": config,
                    "vlans": [], "stations": []}),
                );
            }
            let mut status = self.0.responses[STATUS].clone();
            status[radio] = json!({"disabled": false, "interfaces": interfaces});
            self.put(STATUS, status);
            let mut uci = self.0.responses[WIRELESS].clone();
            let mut section = json!({".type": "wifi-device", ".anonymous": false, ".index": 0});
            if country != "-" {
                section["country"] = country;
            }
            uci["values"][radio] = section;
            self.put(WIRELESS, uci);
            self
        }

        fn set(mut self, source: &str, pointer: &str, value: Value) -> Self {
            let mut body = self.0.responses[source].clone();
            *body.pointer_mut(pointer).expect("pointer") = value;
            self.put(source, body);
            self
        }

        fn skew(mut self, skew: Option<i64>) -> Self {
            self.0.clock_skew_ms = skew;
            self
        }

        fn time(mut self) -> Self {
            self.put("system.info", json!({"localtime": 5}));
            self
        }
    }

    fn one_radio(name: &str, config: Value) -> Dev {
        Dev::new(name).radio("radio0", json!("DE"), &[config])
    }

    fn check(devices: Vec<Dev>) -> Report {
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: 0,
            devices: devices.into_iter().map(|d| d.0).collect(),
        };
        let report = run(&[snapshot], &[], &[]);
        let text = format!("{report:?}");
        for secret in [KEY, OTHER_KEY, "hmac:", "00112233", "ffeeddcc"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        report
    }

    fn pair(one: Value, two: Value) -> Report {
        check(vec![one_radio("ap-one", one), one_radio("ap-two", two)])
    }

    fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == rule)
            .collect()
    }

    fn reasons(report: &Report, rule: &str) -> String {
        let found = report.indeterminate.iter().filter(|i| i.rule == rule);
        found
            .map(|i| i.reason.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn one(report: &Report, rule: &str, severity: Severity) -> String {
        let [finding] = of(report, rule)[..] else {
            panic!("{rule}: {report:#?}");
        };
        assert_eq!(finding.severity(), severity, "{finding:?}");
        format!("{}\n{}", finding.summary(), finding.evidence().join("\n"))
    }

    fn quiet(report: &Report, rule: &str) {
        assert!(of(report, rule).is_empty(), "{report:#?}");
        assert_eq!(reasons(report, rule), "", "{report:#?}");
    }

    fn has(text: &str, parts: &[&str]) {
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
    }

    #[test]
    fn equal_settings_are_quiet() {
        quiet(&pair(ap(), ap()), SSID);
        quiet(&pair(ap(), with(json!({"encryption": "psk2+tkip"}))), SSID);
        quiet(&pair(ap(), with(json!({"network": "lan"}))), SSID);
        quiet(&pair(ap(), with(json!({"ieee80211r": false}))), SSID);
        let ft = with(json!({"ieee80211r": true}));
        quiet(&pair(ft.clone(), ft), SSID);
        let domain = |d: &str| with(json!({"ieee80211r": true, "mobility_domain": d}));
        quiet(&pair(domain("AB12"), domain("ab12")), SSID);
        // The domain has no effect without 802.11r.
        quiet(&pair(ap(), with(json!({"mobility_domain": "1111"}))), SSID);
        // Another SSID, such as one for each band.
        let other = with(json!({"ssid": "net-5g", "key": OTHER_KEY, "encryption": "sae"}));
        quiet(&pair(ap(), other), SSID);
    }

    #[test]
    fn different_passwords_are_a_warning() {
        for encryption in ["psk2", "sae", "sae-mixed"] {
            let a = with(json!({"encryption": encryption}));
            let b = with(json!({"encryption": encryption, "key": OTHER_KEY}));
            let text = one(&pair(a, b), SSID, Severity::Warn);
            has(
                &text,
                &[
                    "SSID \"net\"",
                    "the passwords differ: ap-one/radio0; ap-two/radio0",
                ],
            );
        }
    }

    #[test]
    fn encryption_network_and_roaming_differences() {
        let text = one(
            &pair(ap(), with(json!({"encryption": "none", "key": "-"}))),
            SSID,
            Severity::Warn,
        );
        has(
            &text,
            &[
                "one side is open",
                "none on ap-two/radio0; psk2 on ap-one/radio0",
            ],
        );
        // No option is the same as `none`.
        let unset = with(json!({"encryption": "-", "key": "-"}));
        one(&pair(unset, ap()), SSID, Severity::Warn);
        let open = |e: &str| with(json!({"encryption": e, "key": "-"}));
        let text = one(&pair(open("none"), open("owe")), SSID, Severity::Info);
        has(
            &text,
            &["encryption differs: none on ap-one/radio0; owe on"],
        );
        let text = one(
            &pair(ap(), with(json!({"encryption": "sae-mixed"}))),
            SSID,
            Severity::Info,
        );
        has(
            &text,
            &["psk2 on ap-one/radio0; sae-mixed on ap-two/radio0"],
        );
        let text = one(
            &pair(ap(), with(json!({"network": ["guest"]}))),
            SSID,
            Severity::Info,
        );
        has(&text, &["network differs: guest on ap-two/radio0; lan on"]);
        let text = one(
            &pair(ap(), with(json!({"ieee80211r": "1"}))),
            SSID,
            Severity::Info,
        );
        has(
            &text,
            &["802.11r differs: off on ap-one/radio0; on on ap-two/radio0"],
        );
        let ft = |d: &str| with(json!({"ieee80211r": true, "mobility_domain": d}));
        let text = one(&pair(ft("1111"), ft("2222")), SSID, Severity::Info);
        has(
            &text,
            &["mobility_domain differs: 1111 on ap-one/radio0; 2222"],
        );
        let text = one(&pair(ft("1111"), ft("-")), SSID, Severity::Info);
        has(&text, &["not set on ap-two/radio0"]);
    }

    #[test]
    fn two_radios_of_one_device() {
        let both = |a: Value, b: Value| {
            check(vec![
                Dev::new("ap-one").radio("radio0", json!("DE"), &[a]).radio(
                    "radio1",
                    json!("DE"),
                    &[b],
                ),
            ])
        };
        let open = with(json!({"encryption": "none", "key": "-"}));
        one(&both(ap(), open.clone()), SSID, Severity::Info);
        let text = one(
            &both(ap(), with(json!({"key": OTHER_KEY}))),
            SSID,
            Severity::Warn,
        );
        has(&text, &["ap-one/radio0; ap-one/radio1"]);
        // One device with both kinds, and another device: open and not open meet across.
        let report = check(vec![
            Dev::new("ap-one")
                .radio("radio0", json!("DE"), &[ap()])
                .radio("radio1", json!("DE"), std::slice::from_ref(&open)),
            one_radio("ap-two", ap()),
        ]);
        one(&report, SSID, Severity::Warn);
    }

    #[test]
    fn disabled_interfaces_and_radios_are_skipped() {
        let bad = with(json!({"key": OTHER_KEY}));
        quiet(
            &pair(ap(), with(json!({"key": OTHER_KEY, "disabled": true}))),
            SSID,
        );
        let off = one_radio("ap-two", bad).set(STATUS, "/radio0/disabled", json!(true));
        quiet(&check(vec![one_radio("ap-one", ap()), off]), SSID);
        quiet(
            &pair(ap(), with(json!({"mode": "sta", "key": OTHER_KEY}))),
            SSID,
        );
    }

    #[test]
    fn passwords_that_cannot_be_compared() {
        let gap = |report: Report| {
            assert!(of(&report, SSID).is_empty(), "{report:#?}");
            has(
                &reasons(&report, SSID),
                &["ap-two/radio0 SSID \"net\": cannot compare the password"],
            );
        };
        for changes in [
            json!({"key": "-"}),
            json!({"key": ""}),
            json!({"key": 12}),
            json!({"wpa_psk_file": "/etc/psk"}),
            json!({"sae_password_file": "/etc/sae"}),
            json!({"ppsk": "1"}),
        ] {
            gap(pair(ap(), with(changes)));
        }
        for list in ["stations", "vlans"] {
            let two = one_radio("ap-two", ap()).set(
                STATUS,
                &format!("/radio0/interfaces/0/{list}"),
                json!([{"config": {}}]),
            );
            gap(check(vec![one_radio("ap-one", ap()), two]));
        }
        // No password is needed, or there is nothing to compare with.
        let eap = with(json!({"encryption": "wpa2", "key": "-"}));
        quiet(&pair(eap.clone(), eap.clone()), SSID);
        let report = pair(eap, with(json!({"key": "-"})));
        assert_eq!(reasons(&report, SSID), "");
    }

    #[test]
    fn settings_that_cannot_be_read() {
        for bad in [json!(5), json!(null), json!([]), json!({}), json!("+ccmp")] {
            let report = pair(ap(), with(json!({"encryption": bad})));
            has(&reasons(&report, SSID), &["cannot compare the encryption"]);
            assert!(of(&report, SSID).is_empty(), "{report:#?}");
        }
        for bad in [json!(5), json!(null), json!({})] {
            let report = pair(ap(), with(json!({"network": bad})));
            has(&reasons(&report, SSID), &["cannot compare the network"]);
            assert!(of(&report, SSID).is_empty(), "{report:#?}");
        }
        for bad in [json!("maybe"), json!(null), json!([])] {
            let report = pair(ap(), with(json!({"ieee80211r": bad})));
            has(&reasons(&report, SSID), &["cannot compare the ieee80211r"]);
        }
        let ft = |d: Value| with(json!({"ieee80211r": true, "mobility_domain": d}));
        let report = pair(ft(json!("1111")), ft(json!([1])));
        has(
            &reasons(&report, SSID),
            &["cannot compare the mobility_domain"],
        );
        assert!(of(&report, SSID).is_empty(), "{report:#?}");
        for bad in [json!(null), json!([]), json!({})] {
            let report = pair(ap(), with(json!({"ssid": bad})));
            has(&reasons(&report, SSID), &["ap-two/radio0: an SSID"]);
        }
        let report = pair(ap(), with(json!({"ssid": "-"})));
        has(&reasons(&report, SSID), &["ap-two/radio0: an SSID"]);
    }

    #[test]
    fn countries() {
        let two = |a: Value, b: Value| {
            check(vec![
                Dev::new("ap-one").radio("radio0", a, &[ap()]),
                Dev::new("ap-two").radio("radio0", b, &[ap()]),
            ])
        };
        quiet(&two(json!("DE"), json!("de")), COUNTRY);
        let text = one(&two(json!("DE"), json!("US")), COUNTRY, Severity::Info);
        has(
            &text,
            &["DE: ap-one/radio0", "US: ap-two/radio0", "over a border"],
        );
        assert!(!text.contains("world domain"), "{text}");
        for (value, shown) in [
            (json!("-"), "not set"),
            (json!(""), "not set"),
            (json!("00"), "00"),
        ] {
            let text = one(&two(value.clone(), value.clone()), COUNTRY, Severity::Info);
            has(
                &text,
                &[
                    "no country is set",
                    &format!("{shown}: ap-one/radio0, ap-two/radio0"),
                    "world domain",
                ],
            );
            one(&two(json!("DE"), value), COUNTRY, Severity::Info);
        }
        for bad in [json!(null), json!([]), json!({})] {
            let report = two(json!("DE"), bad);
            assert!(of(&report, COUNTRY).is_empty(), "{report:#?}");
            has(&reasons(&report, COUNTRY), &["ap-two/radio0: the country"]);
        }
        one(&two(json!("DE"), json!(276)), COUNTRY, Severity::Info);
        let off = Dev::new("ap-two")
            .radio("radio0", json!("US"), &[ap()])
            .set(STATUS, "/radio0/disabled", json!(true));
        quiet(&check(vec![one_radio("ap-one", ap()), off]), COUNTRY);
        // An enabled radio counts, also without an interface.
        let empty = Dev::new("ap-two").radio("radio0", json!("US"), &[]);
        one(
            &check(vec![one_radio("ap-one", ap()), empty]),
            COUNTRY,
            Severity::Info,
        );
        let no_section = one_radio("ap-two", ap()).set(WIRELESS, "/values", json!({}));
        let report = check(vec![one_radio("ap-one", ap()), no_section]);
        assert!(of(&report, COUNTRY).is_empty(), "{report:#?}");
        has(&reasons(&report, COUNTRY), &["ap-two/radio0: uci.wireless"]);
    }

    #[test]
    fn clock_boundaries() {
        let at = |skew: i64| check(vec![Dev::new("ap-one").skew(Some(skew))]);
        for skew in [0, 29_999, -29_999] {
            quiet(&at(skew), CLOCK);
        }
        for (skew, words) in [
            (30_000, "30 s ahead of the collector"),
            (-30_000, "30 s behind the collector"),
            (-35_900, "35 s behind the collector"),
        ] {
            let text = one(&at(skew), CLOCK, Severity::Info);
            has(&text, &["ap-one: ", words, "15 minutes", "NTP is off"]);
            assert!(!text.contains("all devices"), "{text}");
        }
    }

    #[test]
    fn a_clock_without_a_value() {
        let text = one(
            &check(vec![Dev::new("ap-one").skew(None).time()]),
            CLOCK,
            Severity::Warn,
        );
        has(
            &text,
            &["more than 2 minutes, or the time zone offset is not usual"],
        );
        let gap = |dev: Dev| {
            let report = check(vec![dev]);
            assert!(of(&report, CLOCK).is_empty(), "{report:#?}");
            has(&reasons(&report, CLOCK), &["ap-one: "]);
        };
        gap(Dev::new("ap-one").skew(None));
        gap(Dev::new("ap-one").skew(None).time().fail("system.info"));
        let mut unsent = Dev::new("ap-one").skew(None).time();
        for record in &mut unsent.0.records {
            record.sent_ms = None;
        }
        gap(unsent);
        for bad in [json!("soon"), json!(null), json!([5])] {
            gap(Dev::new("ap-one")
                .skew(None)
                .time()
                .set("system.info", "/localtime", bad));
        }
    }

    #[test]
    fn the_collector_can_be_wrong() {
        let line = "check the clock of the collector first";
        let said = |devices: Vec<Dev>| {
            let report = check(devices);
            let found = of(&report, CLOCK);
            assert!(!found.is_empty(), "{report:#?}");
            found
                .iter()
                .all(|f| f.evidence().iter().any(|e| e.contains(line)))
        };
        let skewed = |name: &str, skew: i64| Dev::new(name).skew(Some(skew));
        let lost = |name: &str| Dev::new(name).skew(None).time();
        assert!(said(vec![skewed("a", 40_000), skewed("b", 90_000)]));
        assert!(said(vec![skewed("a", -40_000), skewed("b", -90_000)]));
        assert!(said(vec![lost("a"), lost("b")]));
        assert!(!said(vec![skewed("a", 40_000), skewed("b", -40_000)]));
        assert!(!said(vec![skewed("a", 40_000), skewed("b", 0)]));
        assert!(!said(vec![skewed("a", 40_000), lost("b")]));
        assert!(!said(vec![lost("a"), Dev::new("b").skew(None)]));
        assert!(!said(vec![lost("a")]));
    }

    fn sta() -> Value {
        json!({"mode": "sta", "ssid": "upstream"})
    }

    fn repeater(client: Value) -> Dev {
        Dev::new("ap-one").radio("radio0", json!("DE"), &[client, ap()])
    }

    #[test]
    fn an_uplink_and_an_access_point_on_one_radio() {
        for mode in ["sta", "mesh"] {
            let report = check(vec![repeater(json!({ "mode": mode }))]);
            let text = one(&report, UPLINK, Severity::Info);
            has(
                &text,
                &[
                    "ap-one radio0: ",
                    "sent twice",
                    "sets the channel",
                    "no other active radio",
                    "travel router",
                ],
            );
        }
        let five = json!({".type": "wifi-device", ".anonymous": false, ".index": 1, "band": "5g",
            "country": "DE"});
        let dual = repeater(sta()).radio("radio1", json!("DE"), &[ap()]).set(
            WIRELESS,
            "/values/radio1",
            five,
        );
        let text = one(&check(vec![dual]), UPLINK, Severity::Info);
        has(
            &text,
            &["radio1 on 5 GHz has no uplink: clients there do not share the air with it"],
        );
        assert!(!text.contains("no other active radio"), "{text}");
        // Both radios have an uplink: neither is free.
        let both = repeater(sta()).radio("radio1", json!("DE"), &[sta(), ap()]);
        let report = check(vec![both]);
        assert_eq!(of(&report, UPLINK).len(), 2);
        for finding in of(&report, UPLINK) {
            has(&finding.evidence().join("\n"), &["no other active radio"]);
        }
    }

    #[test]
    fn no_shared_uplink() {
        quiet(&check(vec![one_radio("ap-one", ap())]), UPLINK);
        quiet(&check(vec![one_radio("ap-one", sta())]), UPLINK);
        let off = json!({"mode": "sta", "disabled": true});
        quiet(&check(vec![repeater(off)]), UPLINK);
        quiet(
            &check(vec![repeater(sta()).set(
                STATUS,
                "/radio0/disabled",
                json!(true),
            )]),
            UPLINK,
        );
        let ap_off = repeater(sta()).set(STATUS, "/radio0/interfaces/1/config", {
            with(json!({"disabled": true}))
        });
        quiet(&check(vec![ap_off]), UPLINK);
        let down = repeater(sta()).set("hostapd.get_status:radio0-1", "/status", json!("DISABLED"));
        quiet(&check(vec![down]), UPLINK);
        for dev in [
            repeater(sta()).set("hostapd.get_status:radio0-1", "/status", json!("DFS")),
            repeater(sta()).fail("hostapd.get_status:radio0-1"),
        ] {
            let report = check(vec![dev]);
            assert!(of(&report, UPLINK).is_empty(), "{report:#?}");
            has(&reasons(&report, UPLINK), &["ap-one radio0: "]);
        }
    }

    #[test]
    fn unknown_radios_no_device_and_no_snapshot() {
        let report = check(vec![one_radio("ap-one", ap()).fail(STATUS)]);
        for rule in [SSID, COUNTRY, UPLINK] {
            has(
                &reasons(&report, rule),
                &["ap-one: network.wireless.status"],
            );
        }
        quiet(&report, CLOCK);
        for report in [check(Vec::new()), run(&[], &[], &[])] {
            for rule in [SSID, COUNTRY, CLOCK, UPLINK] {
                assert!(!reasons(&report, rule).is_empty(), "{rule}");
            }
        }
    }

    #[test]
    fn the_order_of_devices_does_not_matter() {
        let site = || {
            vec![
                repeater(sta()).skew(Some(60_000)),
                one_radio(
                    "ap-two",
                    with(json!({"key": OTHER_KEY, "network": ["guest"]})),
                ),
                Dev::new("ap-six")
                    .radio("radio0", json!("US"), &[with(json!({"encryption": "sae"}))])
                    .skew(Some(-60_000)),
            ]
        };
        let sorted = |report: Report| {
            let mut found: Vec<String> = report.findings.iter().map(|f| format!("{f:?}")).collect();
            found.sort();
            found
        };
        let forward = sorted(check(site()));
        let mut back = site();
        back.reverse();
        assert_eq!(forward, sorted(check(back)));
        assert!(forward.len() >= 5, "{forward:#?}");
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        for bad in [
            json!(1),
            json!([]),
            json!([null]),
            json!({}),
            json!(null),
            json!("x"),
        ] {
            let config = json!({"mode": "ap", "ssid": "net", "encryption": bad, "key": bad,
                "network": bad, "ieee80211r": bad, "mobility_domain": bad, "disabled": bad,
                "ppsk": bad});
            let mut dev = one_radio("ap-two", config);
            for pointer in ["stations", "vlans"] {
                dev = dev.set(
                    STATUS,
                    &format!("/radio0/interfaces/0/{pointer}"),
                    bad.clone(),
                );
            }
            check(vec![one_radio("ap-one", ap()), dev.skew(None).time()]);
            check(vec![
                one_radio("ap-one", ap()).set(STATUS, "/radio0/interfaces/0", bad.clone()),
                one_radio("ap-two", ap()).set(WIRELESS, "/values", bad.clone()),
            ]);
        }
        check(vec![
            Dev::new("a").skew(Some(i64::MIN)),
            Dev::new("b").skew(Some(i64::MAX)),
        ]);
    }
}
