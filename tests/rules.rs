//! The rules on one snapshot: fire, stay quiet, INDET, boundaries, and real replies.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run, run_with};
    use wrtscope::collect::collect_device;
    use wrtscope::fingerprint::Fingerprinter;
    use wrtscope::inventory::{Device, Role};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::thresholds::Thresholds;
    use wrtscope::transport::{Fetched, Fetcher, TlsPolicy};

    const AUTO: &str = "governance.channel_auto";
    const CHANNEL: &str = "governance.channel_not_in_effect";
    const WIDTH: &str = "governance.width_not_in_effect";
    const POWER: &str = "governance.tx_power_auto_or_max";
    const IMBALANCE: &str = "governance.tx_power_band_imbalance";
    const OVERLAP_2G: &str = "governance.band_2g_overlap_risk";
    const MIN_RSSI: &str = "governance.min_rssi_active";
    const ROAMING: &str = "governance.wlan_roaming_assistant_active";
    const HYGIENE: &str = "governance.wlan_protocol_hygiene";
    const OPTIMIZER: &str = "governance.optimizer_state";
    const SKEW: &str = "governance.firmware_skew";
    const SITE: &str = "capacity.own_site_channel_overlap";
    const COVERAGE: &str = "coverage.classification";
    const UPLINK: &str = "ap_health.uplink_speed_below_max";
    const ALL: [&str; 14] = [
        AUTO, CHANNEL, WIDTH, POWER, IMBALANCE, OVERLAP_2G, MIN_RSSI, ROAMING, HYGIENE, OPTIMIZER,
        SKEW, SITE, COVERAGE, UPLINK,
    ];

    const WIRELESS: &str = "uci.wireless";
    const STATUS: &str = "network.wireless.status";
    const HOSTAPD2: &str = "hostapd.get_status:phy0-ap0";
    const INFO2: &str = "iwinfo.info:phy0-ap0";
    const INFO5: &str = "iwinfo.info:phy1-ap0";
    const HOSTAPD5: &str = "hostapd.get_status:phy1-ap0";
    const TXLIST2: &str = "iwinfo.txpowerlist:phy0-ap0";
    const PORTS: &str = "network.device.status";
    const SWITCH: &str = "luci.getSwconfigPortState";
    const CONFIGS: &str = "uci.configs";
    const BOARD: &str = "system.board";

    /// Replies of one device by source name. A source without a reply is absent.
    #[derive(Clone)]
    struct Ap {
        name: &'static str,
        replies: Map<String, Value>,
        outcomes: Vec<(String, FetchOutcome)>,
    }

    fn section(kind: &str, index: u64, options: &Value) -> Value {
        let mut body = json!({".type": kind, ".anonymous": false, ".index": index});
        if let (Some(to), Some(from)) = (body.as_object_mut(), options.as_object()) {
            to.extend(from.clone());
        }
        body
    }

    fn package(sections: &[(&str, &str, Value)]) -> Value {
        let values: Map<String, Value> = sections
            .iter()
            .zip(0..)
            .map(|((name, kind, options), i)| ((*name).to_string(), section(kind, i, options)))
            .collect();
        json!({ "values": values })
    }

    fn radio_status(ifname: &str, ssid: &str) -> Value {
        json!({"up": true, "disabled": false, "interfaces": [{
            "section": ssid, "ifname": ifname,
            "config": {"mode": "ap", "ssid": ssid, "dtim_period": 2, "encryption": "psk2+ccmp",
                       "ieee80211r": true, "ieee80211k": true}}]})
    }

    fn iwinfo(channel: u64, center: u64, frequency: u64, htmode: &str, txpower: i64) -> Value {
        json!({"channel": channel, "center_chan1": center, "frequency": frequency,
               "htmode": htmode, "txpower": txpower})
    }

    fn port(speed: &str, ours: &[&str], peer: &[&str]) -> Value {
        json!({"carrier": true, "speed": speed, "link-supported": ours,
               "link-advertising": ours, "link-partner-advertising": peer})
    }

    impl Ap {
        /// A dual-band AP with nothing to report.
        fn new(name: &'static str) -> Self {
            let gigabit = ["100baseT-F", "1000baseT-F"];
            let mut replies = Map::new();
            let mut add = |source: &str, body: Value| replies.insert(source.to_string(), body);
            add(
                WIRELESS,
                package(&[
                    (
                        "radio0",
                        "wifi-device",
                        json!({"band": "2g", "channel": "1", "htmode": "HT20", "country": "US",
                               "txpower": "14"}),
                    ),
                    (
                        "radio1",
                        "wifi-device",
                        json!({"band": "5g", "channel": "36", "htmode": "VHT80", "country": "US",
                               "txpower": "20"}),
                    ),
                ]),
            );
            add(
                STATUS,
                json!({"radio0": radio_status("phy0-ap0", "net-a"),
                       "radio1": radio_status("phy1-ap0", "net-b")}),
            );
            add(
                HOSTAPD2,
                json!({"status": "ENABLED", "freq": 2412, "channel": 1}),
            );
            add(
                HOSTAPD5,
                json!({"status": "ENABLED", "freq": 5180, "channel": 36}),
            );
            add(INFO2, iwinfo(1, 1, 2412, "HT20", 14));
            add(INFO5, iwinfo(36, 42, 5180, "VHT80", 20));
            add(TXLIST2, json!({"results": [{"dbm": 0}, {"dbm": 20}]}));
            add(
                "iwinfo.txpowerlist:phy1-ap0",
                json!({"results": [{"dbm": 23}]}),
            );
            add(
                CONFIGS,
                json!({"configs": ["wireless", "network", "system"]}),
            );
            add(
                BOARD,
                json!({"board_name": "vendor,model",
                       "release": {"version": "25.12.7", "revision": "r1"}}),
            );
            add(PORTS, json!({"lan1": port("1000F", &gigabit, &gigabit)}));
            Self {
                name,
                replies,
                outcomes: Vec::new(),
            }
        }

        /// The second AP, on other channels.
        fn two() -> Self {
            Self::new("ap-two")
                .uci("radio0", "channel", json!("6"))
                .uci("radio1", "channel", json!("149"))
                .reply(
                    HOSTAPD2,
                    json!({"status": "ENABLED", "freq": 2437, "channel": 6}),
                )
                .reply(
                    HOSTAPD5,
                    json!({"status": "ENABLED", "freq": 5745, "channel": 149}),
                )
                .reply(INFO2, iwinfo(6, 6, 2437, "HT20", 14))
                .reply(INFO5, iwinfo(149, 155, 5745, "VHT80", 20))
        }

        fn reply(mut self, source: &str, body: Value) -> Self {
            self.replies.insert(source.to_string(), body);
            self
        }

        fn without(mut self, source: &str) -> Self {
            self.replies.remove(source);
            self
        }

        fn outcome(mut self, source: &str, outcome: FetchOutcome) -> Self {
            self.replies.remove(source);
            self.outcomes.push((source.to_string(), outcome));
            self
        }

        fn failed(self, source: &str) -> Self {
            self.outcome(
                source,
                FetchOutcome::Failed {
                    reason: "timed out".to_string(),
                },
            )
        }

        /// Sets the value at a JSON pointer of a reply, or removes it for `null`.
        fn set(mut self, source: &str, parent: &str, key: &str, value: Value) -> Self {
            let object = self
                .replies
                .get_mut(source)
                .and_then(|body| body.pointer_mut(parent))
                .and_then(Value::as_object_mut)
                .expect("object");
            if value.is_null() {
                object.remove(key);
            } else {
                object.insert(key.to_string(), value);
            }
            self
        }

        fn uci(self, radio: &str, key: &str, value: Value) -> Self {
            self.set(WIRELESS, &format!("/values/{radio}"), key, value)
        }

        fn iface(self, radio: &str, key: &str, value: Value) -> Self {
            let parent = format!("/{radio}/interfaces/0/config");
            self.set(STATUS, &parent, key, value)
        }

        fn snapshot(self) -> DeviceSnapshot {
            let record = |source: &str, outcome| FetchRecord {
                source: source.to_string(),
                outcome,
                sent_ms: None,
                elapsed_ms: 0,
            };
            let mut records: Vec<FetchRecord> = self
                .replies
                .keys()
                .map(|s| record(s, FetchOutcome::Ok))
                .collect();
            records.extend(self.outcomes.iter().map(|(s, o)| record(s, o.clone())));
            // The collector records an outcome for every planned source.
            let mut wanted: Vec<String> =
                registry::device_plan().iter().map(Source::name).collect();
            wanted.extend([HOSTAPD2, HOSTAPD5].map(str::to_string));
            for source in wanted {
                if !records.iter().any(|r| r.source == source) {
                    records.push(record(&source, FetchOutcome::Absent));
                }
            }
            DeviceSnapshot {
                name: self.name.to_string(),
                id: None,
                role: "ap".to_string(),
                connect_error: None,
                clock_skew_ms: None,
                planned: registry::device_plan().iter().map(Source::name).collect(),
                records,
                responses: self.replies,
            }
        }
    }

    fn check_devices(devices: Vec<DeviceSnapshot>) -> Report {
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: 0,
            devices,
        };
        run(&[snapshot], &[], &[])
    }

    fn check(aps: &[Ap]) -> Report {
        check_devices(aps.iter().cloned().map(Ap::snapshot).collect())
    }

    /// `ap` as ap-one beside a healthy ap-two.
    fn pair(ap: Ap) -> Report {
        check(&[ap, Ap::two()])
    }

    fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == rule)
            .collect()
    }

    fn reasons(report: &Report, rule: &str) -> String {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.reason.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The only finding of a rule, with its severity, as summary and evidence text.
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

    fn unknown(report: &Report, rule: &str, part: &str) {
        let text = reasons(report, rule);
        assert!(text.contains(part), "{rule} {part:?}: {report:#?}");
    }

    fn has(text: &str, parts: &[&str]) {
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
    }

    #[test]
    fn healthy_aps_have_no_finding_and_no_gap() {
        let report = check(&[Ap::new("ap-one"), Ap::two()]);
        for rule in ALL {
            quiet(&report, rule);
        }
    }

    #[test]
    fn no_snapshot_no_device_and_no_connection() {
        let report = run(&[], &[], &[]);
        for rule in ALL {
            assert_eq!(reasons(&report, rule), "no snapshot is recorded", "{rule}");
        }
        let empty = check(&[]);
        for rule in ALL {
            unknown(&empty, rule, "no device");
        }
        let mut down = Ap::new("ap-one").snapshot();
        down.connect_error = Some("refused".to_string());
        down.records.clear();
        down.responses.clear();
        let report = check_devices(vec![down]);
        for rule in ALL {
            unknown(&report, rule, "ap-one: ");
        }
        assert!(report.findings.is_empty(), "{report:#?}");
    }

    #[test]
    fn unknown_radios_are_indeterminate_in_every_radio_rule() {
        let report = check(&[Ap::new("ap-one").failed(STATUS), Ap::two()]);
        for rule in [
            AUTO, CHANNEL, WIDTH, POWER, IMBALANCE, OVERLAP_2G, MIN_RSSI, HYGIENE, OPTIMIZER, SITE,
        ] {
            unknown(&report, rule, "ap-one: network.wireless.status: timed out");
        }
    }

    #[test]
    fn disabled_and_empty_radios_are_skipped() {
        let bad = |ap: Ap| ap.uci("radio0", "channel", json!("auto"));
        let off = bad(Ap::new("ap-one")).set(STATUS, "/radio0", "disabled", json!(true));
        let empty = bad(Ap::new("ap-one")).set(STATUS, "/radio0", "interfaces", json!([]));
        for ap in [off, empty] {
            quiet(&pair(ap), AUTO);
        }
    }

    #[test]
    fn channel_auto() {
        for value in [json!("auto"), json!("0"), Value::Null] {
            let report = pair(Ap::new("ap-one").uci("radio0", "channel", value));
            let text = one(&report, AUTO, Severity::Info);
            has(
                &text,
                &["ap-one radio0: ", "operating channel: 1", "not each night"],
            );
            assert!(!text.contains("uplink"));
        }
        let mesh = Ap::new("ap-one")
            .uci("radio0", "channel", json!("auto"))
            .iface("radio0", "mode", json!("sta"));
        has(
            &one(&pair(mesh), AUTO, Severity::Info),
            &["break the uplink"],
        );
        let bad = pair(Ap::new("ap-one").uci("radio0", "channel", json!("six")));
        assert!(of(&bad, AUTO).is_empty());
        unknown(&bad, AUTO, "ap-one radio0: UCI channel");
        unknown(
            &pair(Ap::new("ap-one").failed(WIRELESS)),
            AUTO,
            "uci.wireless",
        );
    }

    #[test]
    fn channel_not_in_effect() {
        let report = pair(Ap::new("ap-one").uci("radio1", "channel", json!("52")));
        let text = one(&report, CHANNEL, Severity::Warn);
        has(
            &text,
            &[
                "ap-one radio1: ",
                "UCI channel 52, operating channel 36",
                "not reloaded",
                "radar",
            ],
        );
        assert!(!text.contains("uplink"));
        let text = one(
            &pair(Ap::new("ap-one").uci("radio0", "channel", json!("11"))),
            CHANNEL,
            Severity::Warn,
        );
        assert!(!text.contains("radar"), "{text}");

        let report = pair(Ap::new("ap-one").failed(WIRELESS));
        unknown(&report, CHANNEL, "ap-one radio0: ");
        let report = pair(
            Ap::new("ap-one")
                .set(INFO2, "", "channel", Value::Null)
                .set(HOSTAPD2, "", "channel", Value::Null),
        );
        unknown(&report, CHANNEL, "operating channel is not known");
    }

    #[test]
    fn an_interface_off_air() {
        for channel in ["1", "auto"] {
            let dead = Ap::new("ap-one")
                .uci("radio0", "channel", json!(channel))
                .without(HOSTAPD2);
            let report = pair(dead);
            let text = one(&report, CHANNEL, Severity::Warn);
            has(
                &text,
                &["\"net-a\" is not on air", "radio up: true", "hostapd"],
            );
            assert_eq!(reasons(&report, CHANNEL), "");
            quiet(&report, WIDTH);
        }
        let starting = Ap::new("ap-one").reply(
            HOSTAPD5,
            json!({"status": "ENABLED", "dfs": {"cac_active": true}}),
        );
        let report = pair(starting);
        assert!(of(&report, CHANNEL).is_empty());
        unknown(&report, CHANNEL, "ap-one radio1: DFS radar check");
        for rule in [IMBALANCE, SITE] {
            unknown(&report, rule, "ap-one radio1: ");
        }
        let report = pair(Ap::new("ap-one").failed(HOSTAPD2));
        unknown(&report, CHANNEL, "timed out");
        unknown(&report, OVERLAP_2G, "on-air state");
    }

    #[test]
    fn one_interface_off_air_beside_another() {
        // An interface without a name is off air.
        let dead = json!({"section": "d", "config": {"mode": "ap", "ssid": "dead"}});
        let with = |other: Value| {
            let ap = Ap::new("ap-one").uci("radio0", "channel", json!("11")).set(
                STATUS,
                "/radio0",
                "interfaces",
                json!([dead.clone(), other]),
            );
            let report = pair(ap);
            of(&report, CHANNEL)
                .iter()
                .map(|f| f.summary().to_string())
                .collect::<Vec<_>>()
        };
        // An AP interface transmits, so the channel is compared too.
        let on = json!({"ifname": "phy0-ap0", "config": {"mode": "ap", "ssid": "live"}});
        assert_eq!(with(on).len(), 2);
        // Only a client interface has a channel: the dead AP is the one finding.
        let client = json!({"ifname": "phy0-ap0", "config": {"mode": "sta"}});
        let found = with(client);
        assert_eq!(found.len(), 1);
        assert!(found[0].contains("\"dead\" is not on air"), "{found:?}");
    }

    #[test]
    fn width_not_in_effect() {
        let report = pair(Ap::new("ap-one").uci("radio0", "htmode", json!("HT40")));
        has(
            &one(&report, WIDTH, Severity::Warn),
            &[
                "ap-one radio0: ",
                "(40 MHz), operating width 20 MHz",
                "noscan is not set",
            ],
        );
        let report = pair(Ap::new("ap-one").uci("radio1", "htmode", json!("VHT40")));
        assert!(!one(&report, WIDTH, Severity::Warn).contains("coexistence"));
        quiet(
            &pair(Ap::new("ap-one").uci("radio0", "htmode", Value::Null)),
            WIDTH,
        );
        let report = pair(Ap::new("ap-one").uci("radio0", "htmode", json!("WIDE")));
        unknown(&report, WIDTH, "htmode");
        let report = pair(Ap::new("ap-one").set(INFO2, "", "htmode", Value::Null));
        unknown(&report, WIDTH, "operating width");
    }

    #[test]
    fn tx_power_auto_or_max() {
        let unset = || Ap::new("ap-one").uci("radio0", "txpower", Value::Null);
        has(
            &one(&pair(unset()), POWER, Severity::Info),
            &["ap-one radio0: ", "txpower is not set"],
        );
        // The maximum of radio0 is 20 dBm.
        let at = |dbm: i64| pair(Ap::new("ap-one").set(INFO2, "", "txpower", json!(dbm)));
        has(
            &one(&at(20), POWER, Severity::Info),
            &["power 20 dBm, maximum 20 dBm"],
        );
        quiet(&at(19), POWER);
        let both = unset().set(INFO2, "", "txpower", json!(20));
        has(
            &one(&pair(both), POWER, Severity::Info),
            &["not set", "maximum"],
        );
        // One AP only.
        quiet(&check(&[unset()]), POWER);
        // One known AP and one device that could be an AP.
        let report = check(&[unset(), Ap::two().failed(STATUS)]);
        assert!(of(&report, POWER).is_empty());
        unknown(&report, POWER, "ap-two: ");
        let report = pair(Ap::new("ap-one").without(TXLIST2));
        assert!(of(&report, POWER).is_empty());
        unknown(
            &report,
            POWER,
            "ap-one radio0: the transmit power is not known",
        );
        let report = pair(Ap::new("ap-one").failed(WIRELESS).without(TXLIST2));
        unknown(&report, POWER, "ap-one radio0: ");
    }

    #[test]
    fn tx_power_band_imbalance() {
        let five = |dbm: i64| Ap::new("ap-one").set(INFO5, "", "txpower", json!(dbm));
        let text = one(&pair(five(19)), IMBALANCE, Severity::Warn);
        has(
            &text,
            &[
                "ap-one radio0/radio1: ",
                "2.4 GHz 14 dBm, 5 GHz 19 dBm",
                "antenna gain",
            ],
        );
        quiet(&pair(five(20)), IMBALANCE);
        one(&check(&[five(19)]), IMBALANCE, Severity::Info);
        let report = pair(Ap::new("ap-one").set(INFO5, "", "txpower", Value::Null));
        unknown(&report, IMBALANCE, "ap-one: a transmit power is not known");
        let single = Ap::new("ap-one").set(STATUS, "/radio1", "disabled", json!(true));
        unknown(&check(&[single]), IMBALANCE, "no device has radios");
    }

    /// ap-one with its 2.4 GHz radio on a channel and width, in a country.
    fn on_2g(channel: u64, htmode: &str, country: Value) -> Report {
        let frequency = 2407 + 5 * channel;
        pair(
            Ap::new("ap-one")
                .uci("radio0", "country", country)
                .reply(
                    HOSTAPD2,
                    json!({"status": "ENABLED", "freq": frequency, "channel": channel}),
                )
                .reply(INFO2, iwinfo(channel, channel, frequency, htmode, 14)),
        )
    }

    #[test]
    fn band_2g_overlap_risk() {
        for channel in [1, 6, 11] {
            quiet(&on_2g(channel, "HT20", json!("US")), OVERLAP_2G);
        }
        let text = one(&on_2g(1, "HT40", json!("US")), OVERLAP_2G, Severity::Info);
        has(
            &text,
            &["ap-one radio0: ", "channel 1, width 40 MHz, country US"],
        );
        one(&on_2g(3, "HT20", json!("DE")), OVERLAP_2G, Severity::Info);
        for country in ["US", "CA", "TW"] {
            one(
                &on_2g(13, "HT20", json!(country)),
                OVERLAP_2G,
                Severity::Info,
            );
        }
        for channel in [5, 9, 13] {
            quiet(&on_2g(channel, "HT20", json!("DE")), OVERLAP_2G);
        }
        one(&on_2g(13, "HT40", json!("DE")), OVERLAP_2G, Severity::Info);
        for country in [Value::Null, json!("00")] {
            let report = on_2g(13, "HT20", country);
            has(
                &one(&report, OVERLAP_2G, Severity::Info),
                &["1/5/9/13", "not known"],
            );
        }
        let report = pair(Ap::new("ap-one").set(INFO2, "", "htmode", Value::Null));
        unknown(&report, OVERLAP_2G, "channel or width");
    }

    #[test]
    fn min_rssi_active() {
        let device = Ap::new("ap-one").uci("radio0", "rssi_reject_assoc_rssi", json!("-75"));
        has(
            &one(&pair(device), MIN_RSSI, Severity::Info),
            &[
                "ap-one radio0: ",
                "rssi_reject_assoc_rssi = -75",
                "never disconnect",
                "weaker",
            ],
        );
        let iface = Ap::new("ap-one").iface("radio0", "rssi_ignore_probe_request", json!(-1));
        has(
            &one(&pair(iface), MIN_RSSI, Severity::Info),
            &["\"net-a\"", "rssi_ignore_probe_request = -1"],
        );
        quiet(
            &pair(Ap::new("ap-one").uci("radio0", "rssi_reject_assoc_rssi", json!("0"))),
            MIN_RSSI,
        );
        for bad in ["1", "low"] {
            let ap = Ap::new("ap-one").uci("radio0", "rssi_ignore_probe_request", json!(bad));
            let report = pair(ap);
            assert!(of(&report, MIN_RSSI).is_empty());
            unknown(&report, MIN_RSSI, "ap-one radio0: ");
        }
        unknown(
            &pair(Ap::new("ap-one").failed(WIRELESS)),
            MIN_RSSI,
            "ap-one radio0: ",
        );
    }

    fn dawn(options: Value) -> Ap {
        Ap::new("ap-one")
            .reply("uci.dawn", package(&[("global", "metric", options)]))
            .reply("dawn.get_network", json!({}))
    }

    fn usteer(options: Value) -> Ap {
        Ap::new("ap-one")
            .reply("uci.usteer", package(&[("main", "usteer", options)]))
            .reply("usteer.get_clients", json!({}))
    }

    #[test]
    fn roaming_assistant_dawn() {
        let report = pair(dawn(
            json!({"kicking_threshold": "20", "rssi_center": "-70"}),
        ));
        has(
            &one(&report, ROAMING, Severity::Info),
            &[
                "ap-one: ",
                "kicking = 3",
                "kicking_threshold = 20",
                "rssi_center = -70",
            ],
        );
        let soft = pair(dawn(json!({"kicking": "2"})));
        has(
            &one(&soft, ROAMING, Severity::Info),
            &["absolute RSSI", "soft"],
        );
        has(
            &one(
                &pair(dawn(json!({"kicking": "1"}))),
                ROAMING,
                Severity::Info,
            ),
            &["compares APs"],
        );
        quiet(&pair(dawn(json!({"kicking": "0"}))), ROAMING);
        for bad in ["4", "x"] {
            unknown(&pair(dawn(json!({"kicking": bad}))), ROAMING, "0 to 3");
        }
        // The anonymous section counts when there is no `global` one.
        let anonymous = json!({"values": {"cfg1": {".type": "metric", ".anonymous": true,
            ".index": 0, "kicking": "0"}}});
        quiet(&pair(dawn(json!({})).reply("uci.dawn", anonymous)), ROAMING);
        // Installed but not running, or not installed.
        quiet(&pair(dawn(json!({})).without("dawn.get_network")), ROAMING);
        quiet(&pair(dawn(json!({})).without("uci.dawn")), ROAMING);
        unknown(
            &pair(dawn(json!({})).failed("dawn.get_network")),
            ROAMING,
            "timed out",
        );
        unknown(
            &pair(dawn(json!({})).failed("uci.dawn")),
            ROAMING,
            "timed out",
        );
        unknown(
            &pair(dawn(json!({})).reply("uci.dawn", json!(1))),
            ROAMING,
            "shape",
        );
    }

    #[test]
    fn roaming_assistant_usteer() {
        for (name, value) in [
            ("min_snr", "-5"),
            ("roam_trigger_snr", "15"),
            ("load_kick_enabled", "1"),
        ] {
            let report = pair(usteer(json!({ name: value })));
            has(&one(&report, ROAMING, Severity::Info), &["usteer", name]);
        }
        let off = json!({"min_snr": "0", "roam_trigger_snr": "0", "load_kick_enabled": "0"});
        quiet(&pair(usteer(off)), ROAMING);
        unknown(&pair(usteer(json!({"min_snr": "x"}))), ROAMING, "min_snr");
        unknown(
            &pair(usteer(json!({"load_kick_enabled": "x"}))),
            ROAMING,
            "load_kick",
        );
        quiet(
            &pair(usteer(json!({"min_snr": "9"})).without("usteer.get_clients")),
            ROAMING,
        );
    }

    #[test]
    fn hygiene_ssids() {
        let many = |count: usize| {
            let ifaces: Vec<Value> = (0..count)
                .map(|i| {
                    json!({"ifname": "phy0-ap0", "config": {"mode": "ap", "ssid": format!("n{i}")}})
                })
                .collect();
            pair(Ap::new("ap-one").set(STATUS, "/radio0", "interfaces", json!(ifaces)))
        };
        has(
            &one(&many(4), HYGIENE, Severity::Info),
            &["4 AP SSIDs", "n0, n1, n2, n3"],
        );
        quiet(&many(3), HYGIENE);
    }

    #[test]
    fn hygiene_slow_rates() {
        let with = |key: &str, value: Value| pair(Ap::new("ap-one").uci("radio0", key, value));
        for report in [
            with("legacy_rates", json!("1")),
            with("basic_rate", json!(["5500", "12000"])),
            with("basic_rate", json!("11000")),
            with("supported_rates", json!("1000 6000")),
        ] {
            has(
                &one(&report, HYGIENE, Severity::Info),
                &["ap-one radio0: ", "802.11b"],
            );
        }
        quiet(&with("basic_rate", json!("6000 12000 24000")), HYGIENE);
        quiet(&with("cell_density", json!("0")), HYGIENE);
        let required = Ap::new("ap-one")
            .uci("radio0", "legacy_rates", json!("1"))
            .uci("radio0", "require_mode", json!("g"));
        quiet(&pair(required), HYGIENE);
        // Not a 2.4 GHz radio.
        quiet(
            &pair(Ap::new("ap-one").uci("radio1", "legacy_rates", json!("1"))),
            HYGIENE,
        );
        unknown(&with("basic_rate", json!("fast")), HYGIENE, "basic_rate");
        unknown(&with("legacy_rates", json!("x")), HYGIENE, "legacy_rates");
        unknown(
            &pair(Ap::new("ap-one").failed(WIRELESS)),
            HYGIENE,
            "ap-one radio0: ",
        );
    }

    #[test]
    fn hygiene_interface_options() {
        let with = |key: &str, value: Value| pair(Ap::new("ap-one").iface("radio0", key, value));
        let text = one(&with("dtim_period", json!(1)), HYGIENE, Severity::Info);
        has(&text, &["ap-one radio0: SSID \"net-a\"", "dtim_period = 1"]);
        quiet(&with("dtim_period", json!(2)), HYGIENE);
        quiet(&with("dtim_period", Value::Null), HYGIENE);
        unknown(&with("dtim_period", json!("x")), HYGIENE, "dtim_period");

        let no_k = with("ieee80211k", json!(false));
        has(
            &one(&no_k, HYGIENE, Severity::Info),
            &["802.11r without 802.11k"],
        );
        one(&with("ieee80211k", Value::Null), HYGIENE, Severity::Info);
        let report = Ap::new("ap-one")
            .iface("radio0", "ieee80211k", json!(false))
            .iface("radio0", "rrm_neighbor_report", json!(true));
        quiet(&pair(report), HYGIENE);
        unknown(&with("ieee80211r", json!("x")), HYGIENE, "ieee80211r");

        let pmf = |w: &str, encryption: &str| {
            pair(
                Ap::new("ap-one")
                    .iface("radio0", "ieee80211w", json!(w))
                    .iface("radio0", "encryption", json!(encryption)),
            )
        };
        for wpa2 in ["psk2+ccmp", "wpa2"] {
            has(
                &one(&pmf("2", wpa2), HYGIENE, Severity::Info),
                &["ieee80211w = 2", wpa2],
            );
        }
        quiet(&pmf("1", "psk2"), HYGIENE);
        quiet(&pmf("2", "sae-mixed"), HYGIENE);
        unknown(&pmf("x", "psk2"), HYGIENE, "ieee80211w");
    }

    fn schedule(global: &str, entry: &str) -> Value {
        package(&[
            ("g", "global", json!({"enabled": global})),
            (
                "night",
                "entry",
                json!({"enabled": entry, "starttime": "01:00", "stoptime": "05:00",
                       "daysofweek": ["Monday", "Friday"]}),
            ),
        ])
    }

    #[test]
    fn optimizer_state() {
        let with = |body| pair(Ap::new("ap-one").reply("uci.wifi_schedule", body));
        let report = with(schedule("1", "1"));
        has(
            &one(&report, OPTIMIZER, Severity::Info),
            &[
                "ap-one: ",
                "night: starttime 01:00, stoptime 05:00, daysofweek Monday Friday",
            ],
        );
        quiet(&with(schedule("0", "1")), OPTIMIZER);
        quiet(&with(schedule("1", "0")), OPTIMIZER);
        unknown(&with(schedule("x", "1")), OPTIMIZER, "not a boolean");
        unknown(&with(json!(null)), OPTIMIZER, "shape");

        let auto = pair(Ap::new("ap-one").uci("radio0", "channel", json!("auto")));
        has(
            &one(&auto, OPTIMIZER, Severity::Info),
            &["radio0: the channel is automatic"],
        );
        // DAWN only collects data when it neither kicks nor refuses clients.
        quiet(&pair(dawn(json!({"kicking": "0"}))), OPTIMIZER);
        quiet(
            &pair(dawn(json!({"kicking": "0", "eval_auth_req": "0"}))),
            OPTIMIZER,
        );
        for options in [
            json!({}),
            json!({"kicking": "1"}),
            json!({"kicking": "x"}),
            json!({"kicking": "0", "eval_probe_req": "1"}),
            json!({"kicking": "0", "eval_auth_req": "1"}),
            json!({"kicking": "0", "eval_assoc_req": "x"}),
        ] {
            let report = pair(dawn(options));
            has(&one(&report, OPTIMIZER, Severity::Info), &["DAWN runs"]);
        }
        has(
            &one(&pair(usteer(json!({}))), OPTIMIZER, Severity::Info),
            &["usteer runs"],
        );

        let report = pair(Ap::new("ap-one").failed("uci.wifi_schedule"));
        assert!(of(&report, OPTIMIZER).is_empty());
        unknown(&report, OPTIMIZER, "ap-one: uci.wifi_schedule");
        unknown(
            &pair(Ap::new("ap-one").failed(WIRELESS)),
            OPTIMIZER,
            "ap-one radio0: ",
        );
        unknown(
            &pair(dawn(json!({})).failed("dawn.get_network")),
            OPTIMIZER,
            "timed out",
        );
    }

    #[test]
    fn firmware_skew() {
        let newer = || Ap::two().set(BOARD, "/release", "revision", json!("r2"));
        let report = check(&[newer(), Ap::new("ap-one")]);
        has(
            &one(&report, SKEW, Severity::Info),
            &[
                "ap-one, ap-two: ",
                "25.12.7 r1: ap-one",
                "25.12.7 r2: ap-two",
            ],
        );
        let version = Ap::two().set(BOARD, "/release", "version", json!("24.10.0"));
        one(&pair_with(version), SKEW, Severity::Info);
        let other = newer().set(BOARD, "", "board_name", json!("vendor,other"));
        quiet(&pair_with(other), SKEW);
        unknown(
            &pair_with(Ap::two().without(BOARD)),
            SKEW,
            "ap-two: system.board is absent",
        );
        let report = pair_with(Ap::two().set(BOARD, "/release", "revision", Value::Null));
        unknown(&report, SKEW, "ap-two: ");
    }

    /// A healthy ap-one beside `ap`.
    fn pair_with(ap: Ap) -> Report {
        check(&[Ap::new("ap-one"), ap])
    }

    /// ap-two with its 5 GHz radio 80 MHz wide at this center channel.
    fn moved(center: u64) -> Ap {
        let frequency = 5000 + 5 * center;
        Ap::two().reply(INFO5, iwinfo(149, center, frequency, "VHT80", 20))
    }

    #[test]
    fn own_site_overlap() {
        // ap-one occupies 5170 to 5250 MHz.
        let report = pair_with(moved(42));
        has(
            &one(&report, SITE, Severity::Info),
            &[
                "ap-one radio1: ",
                "ap-two radio1",
                "5170-5250",
                "airtime is not measured",
                "how well they hear each other is not known: no scan of both",
            ],
        );
        // Center 58 starts at 5250: the edges touch.
        quiet(&pair_with(moved(58)), SITE);
        one(&pair_with(moved(57)), SITE, Severity::Info);
        let uplink = moved(42).iface("radio1", "mode", json!("sta"));
        quiet(&pair_with(uplink), SITE);
        let report = pair_with(Ap::two().set(INFO5, "", "center_chan1", Value::Null));
        unknown(&report, SITE, "ap-two radio1: the occupied frequencies");
        quiet(&check(&[Ap::new("ap-one")]), SITE);
        let report = check(&[Ap::new("ap-one"), Ap::two().failed(STATUS)]);
        unknown(&report, SITE, "ap-two: ");
    }

    #[test]
    fn overlap_names_the_limit_of_2g_reuse() {
        let same = |names: &[&'static str]| {
            let aps: Vec<Ap> = names.iter().map(|n| Ap::new(n)).collect();
            check(&aps)
        };
        let text = |report: &Report| {
            of(report, SITE)
                .iter()
                .flat_map(|f| f.evidence())
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let three = same(&["ap-a", "ap-b", "ap-c"]);
        assert_eq!(of(&three, SITE).len(), 6);
        assert!(!text(&three).contains("cannot be avoided"));
        has(
            &text(&same(&["ap-a", "ap-b", "ap-c", "ap-d"])),
            &["4 APs", "cannot be avoided"],
        );
        // The order of the devices does not change the findings.
        assert_eq!(
            of(&same(&["ap-b", "ap-a"]), SITE),
            of(&same(&["ap-a", "ap-b"]), SITE)
        );
    }

    #[test]
    fn coverage_classification() {
        let configs = |list| Ap::new("ap-one").reply(CONFIGS, json!({ "configs": list }));
        let report = check(&[configs(json!(["wireless", "uhttpd", "dropbear", "uhttpd"]))]);
        has(
            &one(&report, COVERAGE, Severity::Info),
            &["ap-one: 2 ", "not collected: dropbear, uhttpd", "not seen"],
        );
        quiet(&check(&[configs(json!([]))]), COVERAGE);
        for ap in [
            Ap::new("ap-one").without(CONFIGS),
            Ap::new("ap-one").failed(CONFIGS),
            configs(json!([1])),
            Ap::new("ap-one").reply(CONFIGS, json!([])),
        ] {
            unknown(&check(&[ap]), COVERAGE, "ap-one: ");
        }
    }

    fn ports(body: Value) -> Report {
        check(&[Ap::new("ap-one").reply(PORTS, json!({ "lan1": body }))])
    }

    const UP_TO_1000: [&str; 3] = ["100baseT-H", "100baseT-F", "1000baseT-F"];

    #[test]
    fn uplink_speed_against_the_peer() {
        let report = ports(port("100F", &UP_TO_1000, &UP_TO_1000));
        has(
            &one(&report, UPLINK, Severity::Warn),
            &[
                "ap-one lan1: ",
                "offer 1000 Mbit/s, the link runs at 100",
                "cable",
            ],
        );
        quiet(&ports(port("1000F", &UP_TO_1000, &UP_TO_1000)), UPLINK);
        // The peer offers no more.
        quiet(&ports(port("100F", &UP_TO_1000, &["100baseT-F"])), UPLINK);
        let report = ports(port(
            "1000F",
            &["2500baseT-F", "1000baseT-F"],
            &["2500baseT-F"],
        ));
        one(&report, UPLINK, Severity::Warn);

        let mut down = port("100F", &UP_TO_1000, &UP_TO_1000);
        down["carrier"] = json!(false);
        quiet(&ports(down), UPLINK);
        quiet(&ports(port("100F", &[], &UP_TO_1000)), UPLINK);

        for speed in ["-1", "F", "1000", "+100F", "99999999999999999999999F"] {
            unknown(
                &ports(port(speed, &UP_TO_1000, &UP_TO_1000)),
                UPLINK,
                "speed",
            );
        }
        let mut none = port("100F", &UP_TO_1000, &UP_TO_1000);
        none["speed"] = Value::Null;
        unknown(&ports(none), UPLINK, "ap-one lan1: the link speed");
        unknown(
            &ports(port("100F", &UP_TO_1000, &["pause"])),
            UPLINK,
            "common speed",
        );
        for ap in [
            Ap::new("ap-one").without(PORTS),
            Ap::new("ap-one").failed(PORTS),
            Ap::new("ap-one").reply(PORTS, json!([])),
        ] {
            unknown(&check(&[ap]), UPLINK, "ap-one: ");
        }
    }

    fn switch(rows: Value) -> Ap {
        Ap::new("ap-one")
            .reply(PORTS, json!({"eth0": port("1000F", &["1000baseT-F"], &[])}))
            .reply(SWITCH, json!({ "result": rows }))
    }

    #[test]
    fn uplink_speed_behind_a_switch() {
        let row =
            |port: u64, link: bool, speed: u64| json!({"port": port, "link": link, "speed": speed});
        for slow in [10, 100] {
            let report = check(&[switch(json!([row(1, true, slow)]))]);
            has(
                &one(&report, UPLINK, Severity::Info),
                &["ap-one switch port 1: ", "slow peer or bad cable"],
            );
            assert_eq!(reasons(&report, UPLINK), "");
        }
        // The last row of a port counts. The CPU port is like any other.
        let stale = json!([row(0, true, 100), row(0, true, 1000), row(1, false, 100)]);
        quiet(&check(&[switch(stale)]), UPLINK);
        one(
            &check(&[switch(json!([row(0, true, 1000), row(0, true, 100)]))]),
            UPLINK,
            Severity::Info,
        );
        for rows in [
            json!([{"port": 1, "link": true}]),
            json!([{"port": 1, "link": true, "speed": 0}]),
            json!([{"port": 1, "speed": 100}]),
            json!([{"link": true}]),
            json!({}),
        ] {
            unknown(&check(&[switch(rows)]), UPLINK, "ap-one");
        }
        // No switch: an empty peer list says nothing.
        // LuCI answers with an error text and a good status on a device that has none.
        let none = json!({"error": "No such switch"});
        for ap in [
            switch(json!([])),
            switch(json!([])).without(SWITCH),
            switch(json!([])).reply(SWITCH, none),
        ] {
            let report = check(&[ap]);
            assert_eq!(
                reasons(&report, UPLINK).lines().count(),
                1,
                "{:?}",
                report.indeterminate
            );
            unknown(&report, UPLINK, "ap-one eth0: the peer's modes");
        }
        let report = check(&[switch(json!([])).failed(SWITCH)]);
        unknown(&report, UPLINK, "luci.getSwconfigPortState: timed out");
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        let huge = json!(u64::MAX);
        let low = json!(i64::MIN);
        let mut shapes = vec![
            json!(null),
            json!(true),
            json!(-1),
            huge.clone(),
            low.clone(),
            json!(""),
            json!("99999999999999999999"),
            json!([]),
            json!([null, [], {}]),
            json!({}),
            json!({"values": {"a": {".type": "metric", "kicking": [1], ".index": u64::MAX}}}),
            json!({"result": [{"port": huge, "link": true, "speed": huge}]}),
            json!({"configs": [null]}),
            json!({"board_name": [], "release": 1}),
        ];
        for n in [&huge, &low, &json!("x"), &json!([])] {
            // A huge frequency is left out: see `a_huge_frequency_does_not_panic`.
            let frequency = if *n == huge { &low } else { n };
            shapes.push(json!({"status": "ENABLED", "freq": frequency, "channel": n,
                "frequency": frequency, "center_chan1": n, "center_chan2": n, "htmode": "VHT80",
                "txpower": n, "results": [{"dbm": n}], "dfs": n, "up": n}));
            shapes.push(json!({"radio0": {"disabled": n, "up": n, "interfaces": [
                {"ifname": "phy0-ap0", "section": n, "config": {"mode": "ap", "ssid": n,
                 "dtim_period": n, "ieee80211w": n, "ieee80211r": n, "encryption": n,
                 "rssi_reject_assoc_rssi": n}}]}}));
            shapes.push(
                json!({"values": {"radio0": {".type": "wifi-device", "channel": n,
                "htmode": n, "txpower": n, "country": n, "basic_rate": n}}}),
            );
            shapes.push(
                json!({"lan1": {"carrier": true, "speed": n, "link-supported": [n],
                "link-advertising": n, "link-partner-advertising": [n]}}),
            );
        }
        let mut sources: Vec<String> = registry::device_plan().iter().map(Source::name).collect();
        sources.extend(
            [
                HOSTAPD2,
                HOSTAPD5,
                INFO2,
                INFO5,
                TXLIST2,
                "iwinfo.txpowerlist:phy1-ap0",
            ]
            .map(str::to_string),
        );
        // A running daemon and a schedule, so that their configs are read.
        let base = Ap::new("ap-one")
            .reply("dawn.get_network", json!({}))
            .reply("usteer.get_clients", json!({}));
        for source in &sources {
            for shape in &shapes {
                pair(base.clone().reply(source, shape.clone()));
            }
        }
        for shape in &shapes {
            let mut everything = base.clone();
            for source in &sources {
                everything = everything.reply(source, shape.clone());
            }
            pair(everything);
        }
    }

    #[test]
    fn a_huge_frequency_does_not_panic() {
        for frequency in [1, u64::MAX] {
            let status = json!({"status": "ENABLED", "freq": frequency, "channel": 1});
            pair(Ap::new("ap-one").reply(HOSTAPD2, status));
        }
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
            let body = std::fs::read_to_string(path)
                .ok()
                .map(|text| serde_json::from_str(&text).expect("JSON"));
            Fetched {
                record: FetchRecord {
                    source: name,
                    outcome: if body.is_some() {
                        FetchOutcome::Ok
                    } else {
                        FetchOutcome::Absent
                    },
                    sent_ms: Some(0),
                    elapsed_ms: 0,
                },
                body,
            }
        }
    }

    #[test]
    fn replies_of_real_devices() {
        let devices = ["ath", "mt76"].map(|tag| {
            let device = Device {
                name: tag.to_string(),
                url: http::Uri::from_static("https://192.0.2.2"),
                role: Role::Ap,
                username: "wrtscope".to_string(),
                tls: TlsPolicy::Verify,
                uplink_port: None,
                apply_username: None,
                ping: None,
            };
            let secrets = Fingerprinter::from_key([1; 32]);
            collect_device(&device, || Ok(Recorded { tag }), &secrets, false)
        });
        let report = check_devices(devices.into());
        let found: Vec<(&str, Severity, &str)> = report
            .findings
            .iter()
            .map(|f| {
                let who = f.summary().split(':').next().unwrap_or("");
                (f.rule(), f.severity(), who)
            })
            .collect();
        assert_eq!(
            found,
            [
                (POWER, Severity::Info, "ath radio0"),
                (POWER, Severity::Info, "ath radio1"),
                (POWER, Severity::Info, "mt76 radio0"),
                (POWER, Severity::Info, "mt76 radio1"),
                (IMBALANCE, Severity::Warn, "ath radio1/radio0"),
                (IMBALANCE, Severity::Warn, "mt76 radio0/radio1"),
                (SKEW, Severity::Info, "ath, mt76"),
                (UPLINK, Severity::Info, "ath switch port 5"),
            ],
            "{report:#?}"
        );
        // The fixtures have no `uci.configs` reply.
        for rule in ALL {
            let text = reasons(&report, rule);
            assert_eq!(rule == COVERAGE, !text.is_empty(), "{rule}: {text}");
        }
    }

    fn fixture(file: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
        serde_json::from_str(&std::fs::read_to_string(path.join(file)).unwrap()).unwrap()
    }

    /// The section of this type, with one option changed.
    fn changed(mut body: Value, kind: &str, option: &str, value: &str) -> Value {
        let sections = body["values"].as_object_mut().unwrap();
        let section = sections.values_mut().find(|s| s[".type"] == kind).unwrap();
        section[option] = json!(value);
        body
    }

    #[test]
    fn steering_configs_of_real_devices() {
        for file in ["uci.dawn@ath.json", "uci.dawn@mt76.json"] {
            let with = |body| pair(dawn(json!({})).reply("uci.dawn", body));
            quiet(&with(fixture(file)), ROAMING);
            let kicks = changed(fixture(file), "metric", "kicking", "3");
            has(
                &one(&with(kicks), ROAMING, Severity::Info),
                &[
                    "DAWN kicking = 3",
                    "kicking_threshold = 20",
                    "rssi_center = -70 in x",
                ],
            );
        }
        let with = |body| pair(usteer(json!({})).reply("uci.usteer", body));
        let usteer = || fixture("uci.usteer@default.json");
        quiet(&with(usteer()), ROAMING);
        let kicks = changed(usteer(), "usteer", "min_snr", "15");
        has(
            &one(&with(kicks), ROAMING, Severity::Info),
            &["usteer min_snr = 15"],
        );
    }

    #[test]
    fn the_default_wifi_schedule_is_off() {
        let with = |body| pair(Ap::new("ap-one").reply("uci.wifi_schedule", body));
        let default = || fixture("uci.wifi_schedule@default.json");
        quiet(&with(default()), OPTIMIZER);
        let global = changed(default(), "global", "enabled", "1");
        quiet(&with(global.clone()), OPTIMIZER);
        let on = changed(global, "entry", "enabled", "1");
        has(
            &one(&with(on), OPTIMIZER, Severity::Info),
            &["wifi_schedule x", "starttime x", "daysofweek x"],
        );
    }

    /// Findings of `rule` with one limit from the config.
    fn with_limit(site: &[Snapshot], rule: &str, key: &str, value: f64) -> Vec<Finding> {
        let limits = Thresholds::new(&BTreeMap::from([(key.to_string(), value)])).unwrap();
        let mut findings = run_with(site, &[], &[], &limits, &Default::default()).findings;
        findings.retain(|f| f.rule() == rule);
        findings
    }

    #[test]
    fn the_band_power_limit_from_the_config_is_used() {
        let site = [Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: 0,
            // 14 dBm at 2.4 GHz and 17 dBm at 5 GHz.
            devices: vec![
                Ap::new("ap-one")
                    .set(INFO5, "", "txpower", json!(17))
                    .snapshot(),
            ],
        }];
        let found = |limit| with_limit(&site, IMBALANCE, "band_power_delta_db", limit);
        assert!(found(4.0)[0].falsifier().contains("at least 4 dB"));
        assert!(found(3.0).is_empty());
    }
}
