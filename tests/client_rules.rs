//! Rules 15, 17 to 19, 21 to 24 and the silent radio over a series: fire, quiet, INDET and exact boundaries.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run, run_with};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::thresholds::Thresholds;
    use wrtscope::types::Mac;

    const AP_RETRY: &str = "capacity.ap_retry_share";
    const RADIO_RETRY: &str = "capacity.radio_tx_retry_sustained";
    const AIRTIME: &str = "capacity.airtime_not_self_sustained";
    const SITE: &str = "capacity.own_site_channel_overlap";
    const SIGNAL: &str = "coverage.client_signal_sustained";
    const LOW_RATE: &str = "throughput.client_rate_concentrated_low";
    const CLIENT_RETRY: &str = "throughput.client_tx_retry_sustained";
    const ALTERNATE: &str = "roaming.client_alternate_ap_observed";
    const SILENT: &str = "ap_health.radio_silent";
    const BUSY: &str = "capacity.radio_busy_sustained";
    const RULES: [&str; 9] = [
        AP_RETRY,
        RADIO_RETRY,
        AIRTIME,
        SIGNAL,
        LOW_RATE,
        CLIENT_RETRY,
        ALTERNATE,
        SILENT,
        BUSY,
    ];

    const QUARTER_MS: u64 = 900_000;
    const CLIENT: &str = "02:00:00:00:00:01";
    const ASSOC: &str = "iwinfo.assoclist:w0";
    const SURVEY: &str = "iwinfo.survey:w0";
    const CLIENTS: &str = "hostapd.get_clients:w0";
    const HEARING: &str = "dawn.get_hearing_map";
    const USTEER: &str = "usteer.get_clients";
    const NODES: &str = "usteer.remote_info";
    const INFO: &str = "iwinfo.info:w0";

    /// One read of one AP. Counters are the increase since the read before.
    #[derive(Clone)]
    struct Read {
        packets: u64,
        retries: u64,
        failed: u64,
        /// The client is associated.
        client: bool,
        signal: i64,
        rate: u64,
        inactive: u64,
        /// Survey times in ms of 900000 active.
        busy: u64,
        tx: u64,
        /// Airtime of our clients in ms. `None`: the driver does not count it.
        own: Option<u64>,
        frequency: u64,
        rebooted: bool,
        down: bool,
        hearing: Option<Value>,
        /// The clients and the nodes of other devices.
        usteer: Option<(Value, Value)>,
    }

    /// An AP with one busy and healthy client.
    fn healthy() -> Read {
        Read {
            packets: 1000,
            retries: 10,
            failed: 0,
            client: true,
            signal: -55,
            rate: 300_000,
            inactive: 10,
            busy: 90_000,
            tx: 45_000,
            own: Some(9_000),
            frequency: 2437,
            rebooted: false,
            down: false,
            hearing: Some(json!({})),
            usteer: None,
        }
    }

    struct Ap {
        name: &'static str,
        reads: Vec<Read>,
    }

    fn ap(name: &'static str, count: u64, change: impl Fn(u64, &mut Read)) -> Ap {
        let reads = (0..count)
            .map(|n| {
                let mut read = healthy();
                change(n, &mut read);
                read
            })
            .collect();
        Ap { name, reads }
    }

    fn bssid(index: usize) -> String {
        format!("02:00:00:00:00:{:02x}", 0xb0 + index)
    }

    fn device(index: usize, name: &str, n: u64, reads: &[Read]) -> DeviceSnapshot {
        let read = &reads[usize::try_from(n).unwrap()];
        let so_far = &reads[..=usize::try_from(n).unwrap()];
        let total = |value: fn(&Read) -> u64| so_far.iter().map(value).sum::<u64>();
        let seconds = n * 900;
        let uptime = so_far
            .iter()
            .rposition(|r| r.rebooted)
            .map_or(10_000 + seconds, |boot| 10 + (n - boot as u64) * 900);
        let rows = if read.client {
            json!([{"mac": CLIENT, "signal": read.signal, "inactive": read.inactive,
                "connected_time": 5_000 + seconds, "rx": {"rate": read.rate},
                "tx": {"packets": total(|r| r.packets), "retries": total(|r| r.retries),
                       "failed": total(|r| r.failed)}}])
        } else {
            json!([])
        };
        let own: u64 = so_far.iter().filter_map(|r| r.own).sum();
        let mut replies: Map<String, Value> = [
            ("system.info", json!({ "uptime": uptime })),
            (
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}}]}}),
            ),
            (
                "hostapd.get_status:w0",
                json!({"status": "ENABLED", "freq": read.frequency, "channel": 6}),
            ),
            (
                INFO,
                json!({"bssid": bssid(index), "htmode": "HT20", "center_chan1": 6, "channel": 6}),
            ),
            (ASSOC, json!({ "results": rows })),
            (
                SURVEY,
                json!({"results": [{"mhz": read.frequency, "active_time": 1 + n * 900_000,
                    "busy_time": total(|r| r.busy), "tx_time": total(|r| r.tx)}]}),
            ),
            (
                CLIENTS,
                json!({"clients": {CLIENT: {"airtime": {"rx": own * 1000},
                    "packets": {"rx": 1 + n * 500}}}}),
            ),
        ]
        .into_iter()
        .map(|(source, body)| (source.to_string(), body))
        .collect();
        if let Some(map) = &read.hearing {
            replies.insert(HEARING.to_string(), map.clone());
        }
        if let Some((clients, nodes)) = &read.usteer {
            replies.insert(USTEER.to_string(), clients.clone());
            replies.insert(NODES.to_string(), nodes.clone());
        }
        let record = |source: &str, outcome| FetchRecord {
            source: source.to_string(),
            outcome,
            sent_ms: Some(n * QUARTER_MS + 1),
            elapsed_ms: 0,
        };
        let mut records: Vec<FetchRecord> = replies
            .keys()
            .map(|s| record(s, FetchOutcome::Ok))
            .collect();
        for source in [HEARING, USTEER, NODES] {
            if !replies.contains_key(source) {
                records.push(record(source, FetchOutcome::Absent));
            }
        }
        let mut device = DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse(&format!("02:00:00:00:01:{index:02x}")).unwrap()),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records,
            responses: replies,
        };
        if read.down {
            device.connect_error = Some("refused".to_string());
            device.records.clear();
            device.responses.clear();
        }
        device
    }

    fn snapshots(aps: &[Ap]) -> Vec<Snapshot> {
        let count = aps.first().map_or(0, |a| a.reads.len());
        (0..count)
            .map(|i| {
                let n = i as u64;
                Snapshot {
                    schema: SCHEMA,
                    collector: "c".to_string(),
                    site: "s".to_string(),
                    taken_ms: n * QUARTER_MS,
                    devices: aps
                        .iter()
                        .enumerate()
                        .map(|(index, a)| device(index, a.name, n, &a.reads))
                        .collect(),
                }
            })
            .collect()
    }

    fn check(aps: &[Ap]) -> Report {
        run(&snapshots(aps), &[], &[])
    }

    fn one_ap(count: u64, change: impl Fn(u64, &mut Read)) -> Report {
        check(&[ap("ap-one", count, change)])
    }

    fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == rule)
            .collect()
    }

    fn reasons(report: &Report, rule: &str) -> Vec<String> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.reason.clone())
            .collect()
    }

    fn fires(report: &Report, rule: &str, severity: Severity, parts: &[&str]) {
        let [finding] = of(report, rule)[..] else {
            panic!("{rule}: {report:#?}");
        };
        assert_eq!(finding.severity(), severity, "{finding:?}");
        let text = format!("{}\n{}", finding.summary(), finding.evidence().join("\n"));
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
    }

    fn quiet(report: &Report, rule: &str) {
        assert!(of(report, rule).is_empty(), "{report:#?}");
        assert!(reasons(report, rule).is_empty(), "{report:#?}");
    }

    fn unknown(report: &Report, rule: &str, part: &str) {
        assert!(of(report, rule).is_empty(), "{report:#?}");
        let all = reasons(report, rule);
        assert!(all.len() == 1 && all[0].contains(part), "{rule} {all:?}");
    }

    fn retrying(packets: u64, retries: u64) -> impl Fn(u64, &mut Read) {
        move |_, r| {
            r.packets = packets;
            r.retries = retries;
        }
    }

    #[test]
    fn a_healthy_series_has_no_finding_and_no_gap() {
        let report = check(&[ap("ap-one", 17, |_, _| {}), ap("ap-two", 17, |_, _| {})]);
        for rule in RULES {
            quiet(&report, rule);
        }
    }

    #[test]
    fn no_snapshot_no_read_and_unknown_radios() {
        let report = run(&[], &[], &[]);
        for rule in RULES {
            assert_eq!(
                reasons(&report, rule),
                ["no snapshot is recorded"],
                "{rule}"
            );
        }
        let report = one_ap(3, |_, r| r.down = true);
        for rule in RULES {
            unknown(&report, rule, "ap-one: no good read is recorded");
        }
        let mut all = snapshots(&[ap("ap-one", 2, |_, _| {})]);
        for snapshot in &mut all {
            let d = &mut snapshot.devices[0];
            d.records.retain(|r| r.source != "network.wireless.status");
        }
        let report = run(&all, &[], &[]);
        for rule in RULES {
            assert!(
                reasons(&report, rule)
                    .iter()
                    .any(|r| r.contains("network.wireless.status: not collected")),
                "{rule}: {report:#?}"
            );
        }
    }

    #[test]
    fn a_device_without_wifi_is_not_judged() {
        let mut all = snapshots(&[ap("ap-one", 2, |_, _| {})]);
        for snapshot in &mut all {
            let d = &mut snapshot.devices[0];
            d.responses["network.wireless.status"] = json!({});
            d.responses[ASSOC] = json!({});
        }
        let report = run(&all, &[], &[]);
        for rule in RULES {
            quiet(&report, rule);
        }
    }

    #[test]
    fn ap_retry_share() {
        // 201 of 1001 is just above 20%. Reads 0 to 11 fill three hours, read 12 ends them.
        let report = one_ap(13, retrying(800, 201));
        fires(
            &report,
            AP_RETRY,
            Severity::Info,
            &[
                "ap-one: ",
                "20.1% of 3 settled",
                "1970-01-01T00:00:00Z to 1970-01-01T02:00:00Z",
                "MSDUs",
                "shares its inputs with capacity.radio_tx_retry_sustained",
            ],
        );
        quiet(&one_ap(13, retrying(800, 200)), AP_RETRY);
        unknown(
            &one_ap(12, retrying(800, 201)),
            AP_RETRY,
            "ap-one: 2 settled hours with 200 packets, 3 are needed",
        );
        // Hour 0 has three differences and stays below 200. The others have four.
        let report = one_ap(17, retrying(50, 15));
        fires(&report, AP_RETRY, Severity::Info, &["of 3 settled"]);
        unknown(&one_ap(17, retrying(49, 15)), AP_RETRY, "0 settled hours");
        // The median decides, not the worst hour.
        let report = one_ap(13, |n, r| r.retries = if n < 4 { 900 } else { 10 });
        quiet(&report, AP_RETRY);
    }

    #[test]
    fn radio_tx_retry() {
        let report = one_ap(7, |n, r| {
            r.packets = 800;
            r.retries = if n == 1 { 800 } else { 200 };
        });
        fires(
            &report,
            RADIO_RETRY,
            Severity::Info,
            &[
                "ap-one radio0: ",
                "20.0% (min 20.0%, max 50.0%) of 6 intervals",
            ],
        );
        quiet(&one_ap(7, retrying(800, 199)), RADIO_RETRY);
        unknown(
            &one_ap(6, retrying(800, 200)),
            RADIO_RETRY,
            "ap-one radio0: 5 usable intervals, 6 are needed",
        );
        fires(
            &one_ap(7, retrying(100, 30)),
            RADIO_RETRY,
            Severity::Info,
            &["23.1%"],
        );
        unknown(&one_ap(7, retrying(99, 30)), RADIO_RETRY, "0 usable");
    }

    #[test]
    fn failures_that_equal_retries_are_named() {
        let with = |failed| {
            one_ap(7, move |_, r| {
                r.packets = 300;
                r.retries = 100;
                r.failed = failed;
            })
        };
        let named = |report: &Report| {
            of(report, RADIO_RETRY)[0]
                .evidence()
                .iter()
                .any(|e| e.contains("not clear"))
        };
        for (failed, want) in [
            (100, true),
            (96, true),
            (104, true),
            (95, false),
            (105, false),
            (0, false),
        ] {
            assert_eq!(named(&with(failed)), want, "{failed}");
        }
    }

    #[test]
    fn resets_reboots_and_outages() {
        let base = |_: u64, r: &mut Read| {
            r.packets = 800;
            r.retries = 200;
        };
        // One restart takes one interval away, two leave too few.
        let restarts = |at: &'static [u64]| {
            one_ap(8, move |n, r| {
                base(n, r);
                r.rebooted = at.contains(&n);
            })
        };
        fires(
            &restarts(&[4]),
            RADIO_RETRY,
            Severity::Info,
            &["of 6 intervals"],
        );
        unknown(&restarts(&[3, 5]), RADIO_RETRY, "5 usable intervals");
        // A counter that goes down is not a difference.
        for (n, count) in [(8, 6), (7, 5)] {
            let mut all = snapshots(&[ap("ap-one", n, base)]);
            all[3].devices[0].responses[ASSOC]["results"][0]["tx"]["packets"] = json!(0);
            // Read 3 goes down; the step from 3 to 4 is large but good.
            let report = run(&all, &[], &[]);
            if count == 6 {
                fires(&report, RADIO_RETRY, Severity::Info, &["of 6 intervals"]);
            } else {
                unknown(&report, RADIO_RETRY, "5 usable");
            }
        }
        // An outage joins the reads on both sides.
        let report = one_ap(8, |n, r| {
            base(n, r);
            r.down = n == 3;
        });
        fires(&report, RADIO_RETRY, Severity::Info, &["of 6 intervals"]);
    }

    fn air(busy: u64, own: Option<u64>) -> impl Fn(u64, &mut Read) {
        move |_, r| {
            r.busy = busy;
            r.tx = 45_000;
            r.own = own;
        }
    }

    #[test]
    fn airtime_not_self() {
        // 50% busy minus 5% tx and 5% from our clients is 40%.
        fires(
            &one_ap(7, air(450_000, Some(45_000))),
            AIRTIME,
            Severity::Warn,
            &[
                "ap-one radio0: ",
                "40.0% of 6 intervals at 2437 MHz, 20 MHz wide",
                "median busy 50.0%, median own tx 5.0%",
                "neighbor networks",
            ],
        );
        quiet(&one_ap(7, air(449_910, Some(45_000))), AIRTIME);
        unknown(
            &one_ap(6, air(450_000, Some(45_000))),
            AIRTIME,
            "ap-one radio0: 5 usable intervals, 6 are needed",
        );
        fires(
            &one_ap(7, air(450_000, None)),
            AIRTIME,
            Severity::Info,
            &["45.0%", "upper bound"],
        );
    }

    /// Transmits `tx` ms in each interval from read `at`.
    fn silent_from(at: u64, tx: u64) -> impl Fn(u64, &mut Read) {
        move |n, r| {
            if n >= at {
                r.tx = tx;
            }
        }
    }

    #[test]
    fn radio_silent() {
        // Read 0 has sent, so the driver counts. 449 of 900000 ms is just below 0.05%.
        fires(
            &one_ap(3, silent_from(1, 449)),
            SILENT,
            Severity::Warn,
            &[
                "ap-one radio0: hostapd says ENABLED",
                "transmit time 898 ms of 1800000 ms active",
                "2 intervals",
            ],
        );
        quiet(&one_ap(3, silent_from(1, 450)), SILENT);
        fires(
            &one_ap(9, silent_from(7, 0)),
            SILENT,
            Severity::Warn,
            &["transmit time 0 ms of 1800000 ms"],
        );
        // One silent interval is not enough, and a radio that recovered is not silent.
        quiet(&one_ap(9, silent_from(8, 0)), SILENT);
        let recovered = |n: u64, r: &mut Read| r.tx = if n == 8 { 45_000 } else { 0 };
        quiet(&one_ap(9, recovered), SILENT);
        unknown(
            &one_ap(2, silent_from(1, 0)),
            SILENT,
            "ap-one radio0: 1 usable intervals, 2 are needed",
        );
    }

    #[test]
    fn a_driver_without_transmit_time_is_not_a_silent_radio() {
        unknown(
            &one_ap(9, silent_from(0, 0)),
            SILENT,
            "ap-one radio0: no transmit time in any read",
        );
        let mut all = snapshots(&[ap("ap-one", 5, silent_from(1, 0))]);
        for snapshot in &mut all {
            let survey = &mut snapshot.devices[0].responses[SURVEY];
            survey["results"][0]
                .as_object_mut()
                .unwrap()
                .remove("tx_time");
        }
        unknown(&run(&all, &[], &[]), SILENT, "0 usable intervals");
    }

    #[test]
    fn only_a_radio_that_hostapd_enabled_can_be_silent() {
        let with_status = |read: usize, status: &str| {
            let mut all = snapshots(&[ap("ap-one", 5, silent_from(1, 0))]);
            all[read].devices[0].responses["hostapd.get_status:w0"]["status"] = json!(status);
            run(&all, &[], &[])
        };
        // Not on air now: another rule reports that.
        quiet(&with_status(4, "DISABLED"), SILENT);
        // A radar check at the start of an interval explains the silence.
        unknown(&with_status(3, "DFS"), SILENT, "1 usable intervals");
        unknown(&with_status(2, "DFS"), SILENT, "1 usable intervals");
        fires(&with_status(1, "DFS"), SILENT, Severity::Warn, &[]);
    }

    #[test]
    fn a_restart_is_not_silence() {
        let report = one_ap(5, |n, r| {
            r.rebooted = n == 4;
            silent_from(1, 0)(n, r);
        });
        unknown(&report, SILENT, "1 usable intervals");
    }

    #[test]
    fn airtime_judges_the_newest_channel_only() {
        let moved = |at: u64| {
            move |n: u64, r: &mut Read| {
                r.busy = 500_000;
                if n >= at {
                    r.frequency = 2462;
                }
            }
        };
        // Reads 4 to 9 are on the new channel: five intervals.
        unknown(&one_ap(10, moved(4)), AIRTIME, "5 usable intervals");
        fires(
            &one_ap(11, moved(4)),
            AIRTIME,
            Severity::Warn,
            &["of 6 intervals at 2462 MHz"],
        );
    }

    #[test]
    fn overlap_uses_the_measured_airtime() {
        let shared = |busy| air(busy, Some(45_000));
        let pair = |one: u64, two: u64, count: u64| {
            check(&[
                ap("ap-one", count, shared(one)),
                ap("ap-two", count, shared(two)),
            ])
        };
        let text = |report: &Report| of(report, SITE)[0].evidence().join("\n");
        // 45% and 40%, both at or above 40%.
        let report = pair(495_000, 450_000, 7);
        fires(
            &report,
            SITE,
            Severity::Warn,
            &[
                "ap-one radio0: median air time used by others 45.0% in 6",
                "ap-two radio0: median air time used by others 40.0% in 6",
            ],
        );
        assert!(!text(&report).contains("not measured"));
        for (one, two) in [(495_000, 449_100), (449_100, 495_000)] {
            let report = pair(one, two, 7);
            fires(&report, SITE, Severity::Info, &["45.0%", "39.9%"]);
            assert!(!text(&report).contains("not measured"));
        }
        fires(
            &pair(495_000, 495_000, 6),
            SITE,
            Severity::Info,
            &["not measured yet"],
        );
        let report = check(&[
            ap("ap-one", 7, air(495_000, None)),
            ap("ap-two", 7, shared(495_000)),
        ]);
        fires(&report, SITE, Severity::Info, &["50.0% (upper bound)"]);
        // A median from another channel or width says nothing about this one.
        // 40 MHz around 2447 MHz; then only the newest read differs.
        for (center, htmode) in [(1, "HT40"), (8, "HT20")] {
            let mut all = snapshots(&[
                ap("ap-one", 7, shared(495_000)),
                ap("ap-two", 7, shared(495_000)),
            ]);
            let wide = |d: &mut DeviceSnapshot, center: u64, htmode: &str| {
                d.responses[INFO]["center_chan1"] = json!(center);
                d.responses[INFO]["htmode"] = json!(htmode);
            };
            for snapshot in &mut all {
                for d in &mut snapshot.devices {
                    wide(d, 8, "HT40");
                }
            }
            fires(&run(&all, &[], &[]), SITE, Severity::Warn, &["2427-2467"]);
            // No airtime in the newest interval, so the group is that of the 40 MHz reads.
            let mut all = [all.clone(), all[6..].to_vec()].concat();
            for d in &mut all[7].devices {
                wide(d, center, htmode);
                d.records.retain(|r| r.source != SURVEY);
            }
            fires(
                &run(&all, &[], &[]),
                SITE,
                Severity::Info,
                &["not measured yet"],
            );
        }
    }

    #[test]
    fn one_sample_without_own_airtime_gives_an_upper_bound() {
        let report = one_ap(7, |n, r| {
            r.busy = 600_000;
            r.own = (n != 3).then_some(9_000);
        });
        // Read 3 adds no airtime, so two intervals have packets and no airtime of ours.
        fires(&report, AIRTIME, Severity::Info, &["upper bound"]);
    }

    /// Adds a second interface with its own client list to every read of a device.
    fn second_iface(all: &mut [Snapshot], index: usize, rows: impl Fn(u64) -> Value) {
        for (n, snapshot) in all.iter_mut().enumerate() {
            let d = &mut snapshot.devices[index];
            d.responses["network.wireless.status"]["radio0"]["interfaces"] = json!([
                {"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}},
                {"ifname": "w1", "config": {"mode": "ap"}}]);
            let name = "iwinfo.assoclist:w1".to_string();
            d.responses.insert(name.clone(), rows(n as u64));
            let mut record = d.records[0].clone();
            record.source = name;
            d.records.push(record);
        }
    }

    #[test]
    fn the_active_association_wins() {
        let mut all = snapshots(&[ap("ap-one", 8, |_, r| r.rate = 1000)]);
        // An old entry on another interface is idle and fast.
        second_iface(
            &mut all,
            0,
            |_| json!({"results": [{"mac": CLIENT, "inactive": 90_000, "rx": {"rate": 54_000}}]}),
        );
        fires(&run(&all, &[], &[]), LOW_RATE, Severity::Info, &["8 of 8"]);
    }

    #[test]
    fn a_client_with_few_intervals_is_not_judged() {
        let mut all = snapshots(&[ap("ap-one", 9, retrying(400, 100))]);
        second_iface(&mut all, 0, |n| {
            if n > 3 {
                return json!({"results": []});
            }
            json!({"results": [{"mac": "02:00:00:00:00:02", "connected_time": 5_000 + n * 900,
                "tx": {"packets": n * 100, "retries": n * 900, "failed": 0}}]})
        });
        fires(
            &run(&all, &[], &[]),
            CLIENT_RETRY,
            Severity::Info,
            &[CLIENT],
        );
    }

    #[test]
    fn a_disabled_radio_is_not_judged() {
        let mut all = snapshots(&[ap("ap-one", 3, |_, r| r.client = false)]);
        for snapshot in &mut all {
            let d = &mut snapshot.devices[0];
            d.responses["network.wireless.status"]["radio0"]["disabled"] = json!(true);
            d.records.retain(|r| r.source != SURVEY);
        }
        let report = run(&all, &[], &[]);
        for rule in RULES {
            quiet(&report, rule);
        }
    }

    fn weak(signal: i64) -> impl Fn(u64, &mut Read) {
        move |_, r| r.signal = signal
    }

    #[test]
    fn client_signal() {
        fires(
            &one_ap(13, weak(-72)),
            SIGNAL,
            Severity::Warn,
            &[
                "ap-one 02:00:00:00:00:01: ",
                "-72.0 dBm, 12 samples in 3 settled",
                "how the AP hears the client",
            ],
        );
        quiet(&one_ap(13, weak(-71)), SIGNAL);
        unknown(&one_ap(12, weak(-80)), SIGNAL, "ap-one: 2 settled hours");
        // Two samples in an hour are enough, one is not.
        let samples = |per_hour: u64| {
            one_ap(13, move |n, r| {
                r.signal = -80;
                r.client = n % 4 < per_hour;
            })
        };
        fires(&samples(2), SIGNAL, Severity::Warn, &["6 samples in 3"]);
        unknown(&samples(1), SIGNAL, "0 settled hours");
    }

    fn slow(rate: u64, inactive: u64) -> impl Fn(u64, &mut Read) {
        move |_, r| {
            r.rate = rate;
            r.inactive = inactive;
        }
    }

    #[test]
    fn client_low_rate() {
        fires(
            &one_ap(8, slow(6000, 9_999)),
            LOW_RATE,
            Severity::Info,
            &["8 of 8 samples", "inactive time 10.0 s", "power-save frame"],
        );
        quiet(&one_ap(8, slow(6001, 10)), LOW_RATE);
        quiet(&one_ap(8, slow(1000, 10_000)), LOW_RATE);
        unknown(
            &one_ap(7, slow(1000, 10)),
            LOW_RATE,
            "7 rate samples for the best client, 8 are needed",
        );
        let share = |fast: u64| {
            one_ap(10, move |n, r| {
                r.rate = if n < fast { 54_000 } else { 6000 };
            })
        };
        fires(&share(2), LOW_RATE, Severity::Info, &["8 of 10"]);
        quiet(&share(3), LOW_RATE);
        let mut all = snapshots(&[ap("ap-one", 8, slow(1000, 10))]);
        for snapshot in &mut all {
            let row = &mut snapshot.devices[0].responses[ASSOC]["results"][0];
            row.as_object_mut().unwrap().remove("inactive");
        }
        unknown(
            &run(&all, &[], &[]),
            LOW_RATE,
            "inactive time is not reported",
        );
    }

    #[test]
    fn old_rates_of_a_modern_client_are_control_frames() {
        // Reads before `old` have the frame `rx`. The others have an old rate.
        let with = |old: usize, rx: &Value, tx: &Value, hostapd: &Value| {
            let mut all = snapshots(&[ap("ap-one", 20, slow(6000, 10))]);
            for (n, snapshot) in all.iter_mut().enumerate() {
                let replies = &mut snapshot.devices[0].responses;
                let row = &mut replies[ASSOC]["results"][0];
                if n < old {
                    row["rx"] = rx.clone();
                }
                for (key, value) in tx.as_object().unwrap() {
                    row["tx"][key] = value.clone();
                }
                for (key, value) in hostapd.as_object().unwrap() {
                    replies[CLIENTS]["clients"][CLIENT][key] = value.clone();
                }
            }
            run(&all, &[], &[])
        };
        let none = json!({});
        let he = |mcs: u64| json!({"rate": 36_000, "he": true, "mcs": mcs});
        let ht = |mcs: u64| json!({"rate": 6500, "ht": true, "mcs": mcs});
        // 12 of 20 samples are old, but the frames with an MCS are good.
        quiet(&with(8, &he(5), &none, &none), LOW_RATE);
        quiet(&with(20, &he(8), &none, &none), LOW_RATE);
        for (rx, part) in [(he(0), "MCS 0"), (ht(0), "MCS 0"), (ht(8), "MCS 0")] {
            let report = with(8, &rx, &none, &none);
            fires(&report, LOW_RATE, Severity::Info, &["8 of 8", part]);
            let falsifier = of(&report, LOW_RATE)[0].falsifier();
            assert!(falsifier.contains(part), "{falsifier}");
        }
        quiet(&with(8, &ht(1), &none, &none), LOW_RATE);
        unknown(&with(7, &he(0), &none, &none), LOW_RATE, "7 rate samples");
        // Each side can show that the client is modern. Then only old frames say nothing.
        let flag = json!({"he": true});
        unknown(&with(0, &none, &flag, &none), LOW_RATE, "0 rate samples");
        unknown(&with(0, &none, &none, &flag), LOW_RATE, "0 rate samples");
        let no = json!({"he": false});
        let report = with(0, &none, &no, &no);
        fires(
            &report,
            LOW_RATE,
            Severity::Info,
            &["20 of 20", "6000 kbit/s"],
        );
    }

    #[test]
    fn a_client_on_two_interfaces_counts_once_per_read() {
        let mut all = snapshots(&[ap("ap-one", 4, slow(1000, 10))]);
        for snapshot in &mut all {
            let d = &mut snapshot.devices[0];
            d.responses["network.wireless.status"] = json!({"radio0": {"interfaces": [
                {"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}},
                {"ifname": "w1", "config": {"mode": "ap"}}]}});
            let rows = d.responses[ASSOC].clone();
            d.responses.insert("iwinfo.assoclist:w1".to_string(), rows);
            let mut record = d.records[0].clone();
            record.source = "iwinfo.assoclist:w1".to_string();
            d.records.push(record);
        }
        unknown(&run(&all, &[], &[]), LOW_RATE, "4 rate samples");
    }

    #[test]
    fn client_tx_retry() {
        let report = one_ap(9, retrying(400, 100));
        fires(
            &report,
            CLIENT_RETRY,
            Severity::Info,
            &[
                "ap-one 02:00:00:00:00:01: ",
                "20.0% of 8 intervals",
                "median signal -55.0 dBm, median inactive time 0.0 s",
                "MPDUs",
            ],
        );
        quiet(&one_ap(9, retrying(400, 99)), CLIENT_RETRY);
        unknown(
            &one_ap(8, retrying(400, 100)),
            CLIENT_RETRY,
            "ap-one: 7 usable intervals for the best client, 8 are needed",
        );
        fires(
            &one_ap(9, retrying(50, 50)),
            CLIENT_RETRY,
            Severity::Info,
            &["50.0%"],
        );
        unknown(&one_ap(9, retrying(49, 50)), CLIENT_RETRY, "0 usable");
    }

    fn map(entries: &[(usize, i64)]) -> Value {
        let aps: Map<String, Value> = entries
            .iter()
            .map(|(index, signal)| (bssid(*index), json!({ "signal": signal })))
            .collect();
        json!({"net-a": {CLIENT: aps}})
    }

    /// ap-one hears its client at `own`; its hearing map is `heard`. ap-two and ap-three have
    /// no client.
    fn roam(count: u64, own: i64, heard: &[(usize, i64)]) -> Report {
        let idle = |name| {
            ap(name, count, |_, r| {
                r.client = false;
                r.hearing = Some(json!({}));
            })
        };
        check(&[
            ap("ap-one", count, |_, r| {
                r.signal = own;
                r.hearing = Some(map(heard));
            }),
            idle("ap-two"),
            idle("ap-three"),
        ])
    }

    fn unknown_reasons(report: &Report) -> String {
        let of_rule = report.indeterminate.iter().filter(|i| i.rule == ALTERNATE);
        of_rule.map(|i| i.reason.as_str()).collect()
    }

    fn silent(report: &Report) {
        assert!(of(report, ALTERNATE).is_empty(), "{report:#?}");
    }

    #[test]
    fn client_alternate_ap() {
        let report = roam(3, -72, &[(1, -66)]);
        fires(
            &report,
            ALTERNATE,
            Severity::Info,
            &[
                "ap-one 02:00:00:00:00:01: ap-two hears",
                "at ap-one -72.0 dBm, at ap-two -66.0 dBm, in 3 reads",
                "old values",
            ],
        );
        silent(&roam(3, -72, &[(1, -67)]));
        silent(&roam(3, -71, &[(1, -40)]));
        silent(&roam(2, -80, &[(1, -40)]));
        // Heard on another SSID only: the client cannot go there.
        let other_ssid = |own_too: bool| {
            let mut all = snapshots(&[
                ap("ap-one", 3, |_, r| {
                    r.signal = -80;
                    let mut heard = map(&[(1, -40)]);
                    heard["net-b"] = heard["net-a"].take();
                    if own_too {
                        heard["net-a"] = json!({});
                    }
                    r.hearing = Some(heard);
                }),
                ap("ap-two", 3, |_, r| r.client = false),
            ]);
            for snapshot in &mut all {
                if !own_too {
                    let body = &mut snapshot.devices[0].responses[HEARING];
                    body.as_object_mut().unwrap().remove("net-a");
                }
            }
            run(&all, &[], &[])
        };
        silent(&other_ssid(true));
        assert!(!unknown_reasons(&other_ssid(true)).contains("none of the SSIDs"));
        silent(&other_ssid(false));
        assert!(unknown_reasons(&other_ssid(false)).contains("none of the SSIDs"));
        // Its own BSSID and a BSSID of nobody are not another AP.
        silent(&roam(3, -80, &[(0, -40), (9, -40)]));
        // The best of two, once.
        fires(
            &roam(3, -80, &[(1, -60), (2, -50)]),
            ALTERNATE,
            Severity::Info,
            &["ap-three hears"],
        );
    }

    #[test]
    fn the_hearing_map_can_spell_one_mac_in_two_ways() {
        let lower = "02:00:00:00:00:ab";
        let upper = lower.to_uppercase();
        // Both entries count, so the stronger AP wins, whichever spelling comes first.
        for (first, second) in [(lower, upper.as_str()), (upper.as_str(), lower)] {
            let mut all = snapshots(&[
                ap("ap-one", 3, |_, r| r.signal = -80),
                ap("ap-two", 3, |_, r| r.client = false),
                ap("ap-three", 3, |_, r| r.client = false),
            ]);
            for snapshot in &mut all {
                let d = &mut snapshot.devices[0];
                d.responses[ASSOC]["results"][0]["mac"] = json!(upper);
                d.responses[HEARING] = json!({"net-a": {
                    first: {bssid(1): {"signal": -70}},
                    second: {bssid(2): {"signal": -60}},
                }});
            }
            let report = run(&all, &[], &[]);
            fires(
                &report,
                ALTERNATE,
                Severity::Info,
                &["ap-three hears", "at ap-three -60.0 dBm"],
            );
            for snapshot in &mut all {
                let map = &mut snapshot.devices[0].responses[HEARING]["net-a"];
                map[first] = json!({bssid(2): {"signal": -60}});
                map[second] = json!({bssid(1): {"signal": -70}});
            }
            fires(
                &run(&all, &[], &[]),
                ALTERNATE,
                Severity::Info,
                &["ap-three hears"],
            );
            // Two levels for the same AP: the stronger one counts.
            for snapshot in &mut all {
                let map = &mut snapshot.devices[0].responses[HEARING]["net-a"];
                map[first] = json!({bssid(1): {"signal": -60}});
                map[second] = json!({bssid(1): {"signal": -70}});
            }
            fires(
                &run(&all, &[], &[]),
                ALTERNATE,
                Severity::Info,
                &["at ap-two -60.0 dBm"],
            );
        }
    }

    #[test]
    fn client_alternate_ap_bssids() {
        let pair = |count: u64, heard: Value| {
            snapshots(&[
                ap("ap-one", count, |n, r| {
                    r.signal = -80;
                    // The first read has no map. The others are enough.
                    r.hearing = (n > 0).then(|| heard.clone());
                }),
                ap("ap-two", count, |_, r| r.client = false),
            ])
        };
        fires(
            &run(&pair(4, map(&[(1, -60)])), &[], &[]),
            ALTERNATE,
            Severity::Info,
            &["in 3 reads"],
        );
        // The stronger of two interfaces of the other AP counts.
        let mut all = pair(4, map(&[(1, -79), (2, -60)]));
        for snapshot in &mut all {
            let d = &mut snapshot.devices[1];
            d.responses["network.wireless.status"]["radio0"]["interfaces"] = json!([
                {"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}},
                {"ifname": "w1", "config": {"mode": "ap"}}]);
            let name = "iwinfo.info:w1".to_string();
            d.responses
                .insert(name.clone(), json!({ "bssid": bssid(2) }));
            let mut record = d.records[0].clone();
            record.source = name;
            d.records.push(record);
        }
        fires(
            &run(&all, &[], &[]),
            ALTERNATE,
            Severity::Info,
            &["at ap-two -60.0"],
        );
        // A BSSID that two devices report belongs to nobody.
        let mut all = pair(4, map(&[(1, -60)]));
        for snapshot in &mut all {
            snapshot.devices[0].responses[INFO]["bssid"] = json!(bssid(1));
        }
        silent(&run(&all, &[], &[]));
    }

    #[test]
    fn client_alternate_ap_without_data() {
        let report = one_ap(3, |_, r| r.hearing = None);
        unknown(&report, ALTERNATE, "ap-one: needs DAWN or usteer");
        let report = one_ap(3, |_, r| r.hearing = Some(json!([])));
        unknown(&report, ALTERNATE, "unexpected shape");
        let mut all = snapshots(&[ap("ap-one", 3, |_, r| r.hearing = None)]);
        for snapshot in &mut all {
            for record in &mut snapshot.devices[0].records {
                if record.source == HEARING {
                    record.outcome = FetchOutcome::Denied;
                }
            }
        }
        unknown(&run(&all, &[], &[]), ALTERNATE, "refused by the ACL");
        // Without the BSSIDs of the other AP, nothing can be compared.
        let mut all = snapshots(&[ap("ap-one", 3, |_, _| {}), ap("ap-two", 3, |_, _| {})]);
        for snapshot in &mut all {
            for d in &mut snapshot.devices {
                d.records.retain(|r| r.source != INFO);
            }
        }
        let report = run(&all, &[], &[]);
        assert_eq!(reasons(&report, ALTERNATE).len(), 2, "{report:#?}");
    }

    /// The node name that usteer gives to the AP with this number.
    fn node(index: usize) -> String {
        format!("192.0.2.{index}#hostapd.w0")
    }

    /// The replies of usteer on ap-one, in the shape of its source: a client by node, and the
    /// BSSID of a node in a second reply.
    fn usteer(own: i64, heard: &[(usize, i64)]) -> (Value, Value) {
        let mut levels = json!({"hostapd.w0": {"connected": true, "signal": own}});
        let mut nodes = json!({});
        for (index, signal) in heard {
            levels[node(*index)] = json!({"connected": false, "signal": signal});
            nodes[node(*index)] = json!({"bssid": bssid(*index), "ssid": "net-a", "freq": 2437,
                "n_assoc": 0, "noise": -95, "load": 10, "max_assoc": 0,
                "roam_events": {"source": 0, "target": 0}});
        }
        (json!({CLIENT: levels}), nodes)
    }

    /// As `roam`, with usteer in place of DAWN on each AP. `edit` changes the replies on ap-one.
    fn roam_usteer(
        own: i64,
        heard: &[(usize, i64)],
        edit: impl Fn(&mut Value, &mut Value),
    ) -> Report {
        let idle = |name| {
            ap(name, 3, |_, r| {
                r.client = false;
                r.hearing = None;
                r.usteer = Some((
                    json!({}),
                    json!({node(9): {"bssid": bssid(0), "ssid": "net-a"}}),
                ));
            })
        };
        let one = ap("ap-one", 3, |_, r| {
            r.signal = own;
            r.hearing = None;
            let (mut clients, mut nodes) = usteer(own, heard);
            edit(&mut clients, &mut nodes);
            r.usteer = Some((clients, nodes));
        });
        check(&[one, idle("ap-two"), idle("ap-three")])
    }

    #[test]
    fn client_alternate_ap_with_usteer() {
        let same = |_: &mut Value, _: &mut Value| {};
        let report = roam_usteer(-72, &[(1, -66), (2, -70)], same);
        fires(
            &report,
            ALTERNATE,
            Severity::Info,
            &[
                "ap-two hears",
                "at ap-one -72.0 dBm, at ap-two -66.0 dBm, in 3 reads",
            ],
        );
        // DAWN and usteer give the same finding.
        let dawn = roam(3, -72, &[(1, -66), (2, -70)]);
        assert_eq!(
            of(&report, ALTERNATE)[0].evidence(),
            of(&dawn, ALTERNATE)[0].evidence()
        );
        quiet(&roam_usteer(-72, &[(1, -67)], same), ALTERNATE);
        // 255 is "no signal", and not a very good one.
        quiet(&roam_usteer(-80, &[(1, 255)], same), ALTERNATE);
        // A node with another SSID, without a BSSID, or that is not in the list of nodes.
        let other_ssid = |_: &mut Value, nodes: &mut Value| {
            nodes[node(1)]["ssid"] = json!("net-b");
        };
        quiet(
            &roam_usteer(-80, &[(1, -40), (2, -79)], other_ssid),
            ALTERNATE,
        );
        let no_bssid = |_: &mut Value, nodes: &mut Value| {
            nodes[node(1)]["bssid"].take();
        };
        quiet(
            &roam_usteer(-80, &[(1, -40), (2, -79)], no_bssid),
            ALTERNATE,
        );
        let no_node = |_: &mut Value, nodes: &mut Value| {
            nodes.as_object_mut().unwrap().remove(&node(1));
        };
        quiet(&roam_usteer(-80, &[(1, -40), (2, -79)], no_node), ALTERNATE);
    }

    /// Replies of the real usteer in a container, where ap-two hears a client of ap-one at -60 dBm.
    #[test]
    fn recorded_usteer_replies() {
        let read = |method: &str| -> Value {
            let path = format!(
                "{}/tests/fixtures/usteer.{method}@container.json",
                env!("CARGO_MANIFEST_DIR")
            );
            let text = std::fs::read_to_string(path).unwrap();
            // The names of this test.
            let text = text.replace("02:00:00:00:00:0a", CLIENT);
            serde_json::from_str(&text.replace("02:00:00:00:00:b2", &bssid(1))).unwrap()
        };
        let report = roam_usteer(-80, &[], |clients, nodes| {
            *clients = read("get_clients");
            *nodes = read("remote_info");
            nodes["x1"]["ssid"] = json!("net-a");
        });
        fires(
            &report,
            ALTERNATE,
            Severity::Info,
            &["at ap-one -80.0 dBm, at ap-two -60.0 dBm, in 3 reads"],
        );
    }

    #[test]
    fn usteer_without_data() {
        // No other AP runs usteer, or its messages do not arrive.
        let alone = roam_usteer(-80, &[], |_, _| {});
        unknown(
            &alone,
            ALTERNATE,
            "ap-one: usteer knows no other access point",
        );
        let odd_ssid = roam_usteer(-80, &[(1, -40)], |_, nodes| {
            nodes[node(1)]["ssid"] = json!("x");
        });
        unknown(&odd_ssid, ALTERNATE, "none of the SSIDs of this device");
        let shape = roam_usteer(-80, &[(1, -40)], |clients, _| *clients = json!([]));
        unknown(&shape, ALTERNATE, "usteer.get_clients: unexpected shape");
        let shape = roam_usteer(-80, &[(1, -40)], |_, nodes| *nodes = json!(1));
        unknown(&shape, ALTERNATE, "usteer.remote_info: unexpected shape");
        // Snapshots and logins from before this reply was read.
        for (outcome, why) in [
            (None, "usteer.remote_info: not collected"),
            (
                Some(FetchOutcome::Denied),
                "usteer.remote_info: refused by the ACL",
            ),
            (Some(FetchOutcome::Absent), "usteer.remote_info is absent"),
        ] {
            let mut all = snapshots(&[ap("ap-one", 3, |_, r| {
                r.hearing = None;
                r.usteer = Some(usteer(-80, &[(1, -40)]));
            })]);
            for snapshot in &mut all {
                let records = &mut snapshot.devices[0].records;
                records.retain(|r| r.source != NODES || outcome.is_some());
                for record in records.iter_mut().filter(|r| r.source == NODES) {
                    record.outcome = outcome.clone().unwrap();
                }
            }
            unknown(&run(&all, &[], &[]), ALTERNATE, why);
        }
    }

    /// Survey and client airtime in ms of 900000 active.
    fn load(busy: u64, tx: u64, own: Option<u64>) -> impl Fn(u64, &mut Read) {
        move |_, r| {
            r.busy = busy;
            r.tx = tx;
            r.own = own;
        }
    }

    #[test]
    fn radio_busy_with_own_traffic() {
        let report = one_ap(7, load(630_000, 600_000, Some(27_000)));
        fires(
            &report,
            BUSY,
            Severity::Warn,
            &[
                "ap-one radio0: the channel is almost full",
                "median busy 70.0% of 6 intervals at 2437 MHz, 20 MHz wide, threshold 70.0%",
                "median own tx 66.7%, median from our clients 3.0%, median others 0.3%",
                "median clients on this radio: 1.0",
                "sample window: ",
                "many clients, slow clients, many SSIDs, neighbor networks",
            ],
        );
        let [finding] = of(&report, BUSY)[..] else {
            panic!("{report:#?}");
        };
        assert_eq!(
            finding.falsifier(),
            "Later intervals on this channel with a median below 70% disprove this."
        );
        assert!(!finding.evidence().iter().any(|e| e.contains("upper bound")));
        assert!(!finding.evidence().iter().any(|e| e.contains("main cause")));
        quiet(&report, AIRTIME);
        quiet(&one_ap(7, load(629_910, 600_000, Some(27_000))), BUSY);
        // The median decides: two full intervals of six do not.
        let report = one_ap(7, |n, r| r.busy = if n > 4 { 900_000 } else { 90_000 });
        quiet(&report, BUSY);
        unknown(
            &one_ap(6, load(630_000, 600_000, Some(27_000))),
            BUSY,
            "ap-one radio0: 5 usable intervals, 6 are needed",
        );
    }

    #[test]
    fn radio_busy_with_others() {
        let main_cause = "capacity.airtime_not_self_sustained has the main cause";
        // Others hold 40.0%: the other rule warns, and this one steps back.
        let report = one_ap(7, load(630_000, 225_000, Some(45_000)));
        fires(&report, AIRTIME, Severity::Warn, &["40.0%"]);
        fires(&report, BUSY, Severity::Info, &[main_cause, "others 40.0%"]);
        // Just below: the other rule is quiet, and this one warns.
        let report = one_ap(7, load(630_000, 225_090, Some(45_000)));
        quiet(&report, AIRTIME);
        fires(&report, BUSY, Severity::Warn, &["median others 40.0%"]);
        // An upper bound can be our own traffic.
        let report = one_ap(7, load(630_000, 45_000, None));
        fires(&report, AIRTIME, Severity::Info, &["upper bound"]);
        fires(
            &report,
            BUSY,
            Severity::Warn,
            &["from our clients not reported by the driver, median others 65.0% (upper bound)"],
        );
    }

    #[test]
    fn radio_busy_judges_the_newest_channel_only() {
        let moved = |n: u64, r: &mut Read| {
            r.busy = 700_000;
            if n >= 4 {
                r.frequency = 2462;
            }
        };
        unknown(&one_ap(10, moved), BUSY, "5 usable intervals");
        fires(
            &one_ap(11, moved),
            BUSY,
            Severity::Info,
            &["of 6 intervals at 2462 MHz"],
        );
    }

    fn mac(client: u64) -> String {
        format!("02:00:00:02:{:02x}:{:02x}", client / 256, client % 256)
    }

    /// One client of a crowd. `retries` is per interval of 1000 packets.
    #[derive(Clone, Copy)]
    struct Station {
        signal: i64,
        rate: u64,
        retries: u64,
        /// The signal at which the second AP hears it.
        other: Option<i64>,
        /// Associated in the reads before this one.
        until: u64,
    }

    const FINE: Station = Station {
        signal: -55,
        rate: 300_000,
        retries: 10,
        other: None,
        until: u64::MAX,
    };

    /// Replaces the clients of one device, and their entries in its hearing map.
    fn crowd(all: &mut [Snapshot], index: usize, stations: &[Station]) {
        for (n, snapshot) in all.iter_mut().enumerate() {
            let n = n as u64;
            let d = &mut snapshot.devices[index];
            let rows: Vec<Value> = (0..)
                .zip(stations)
                .filter(|(_, s)| n < s.until)
                .map(|(i, s)| {
                    json!({"mac": mac(i), "signal": s.signal, "inactive": 10,
                        "connected_time": 5_000 + n * 900, "rx": {"rate": s.rate},
                        "tx": {"packets": n * 1000, "retries": n * s.retries, "failed": 0}})
                })
                .collect();
            d.responses[ASSOC] = json!({ "results": rows });
            let heard: Map<String, Value> = (0..)
                .zip(stations)
                .filter_map(|(i, s)| {
                    let aps: Map<String, Value> = [(bssid(1), json!({ "signal": s.other? }))]
                        .into_iter()
                        .collect();
                    Some((mac(i).to_uppercase(), Value::Object(aps)))
                })
                .collect();
            d.responses[HEARING] = json!({ "net-a": heard });
        }
    }

    /// Two APs in 13 reads. The second AP has no client unless it is given some.
    fn crowded(first: &[Station], second: &[Station]) -> Report {
        let mut all = snapshots(&[ap("ap-one", 13, |_, _| {}), ap("ap-two", 13, |_, _| {})]);
        crowd(&mut all, 0, first);
        crowd(&mut all, 1, second);
        run(&all, &[], &[])
    }

    fn mix(affected: &[Station], fine: usize) -> Vec<Station> {
        [affected.to_vec(), vec![FINE; fine]].concat()
    }

    struct Case {
        rule: &'static str,
        severity: Severity,
        /// An affected client.
        bad: Station,
        summary: &'static str,
        falsifier_part: &'static str,
    }

    const CASES: [Case; 4] = [
        Case {
            rule: SIGNAL,
            severity: Severity::Warn,
            bad: Station {
                signal: -80,
                ..FINE
            },
            summary: "ap-one: the signal of 6 clients stays weak",
            falsifier_part: "-72 dBm",
        },
        Case {
            rule: LOW_RATE,
            severity: Severity::Info,
            bad: Station { rate: 1000, ..FINE },
            summary: "ap-one: the rate from 6 clients stays low",
            falsifier_part: "6000 kbit/s",
        },
        Case {
            rule: CLIENT_RETRY,
            severity: Severity::Info,
            bad: Station {
                retries: 1000,
                ..FINE
            },
            summary: "ap-one: many transmissions to 6 clients are retried",
            falsifier_part: "below 20%",
        },
        Case {
            rule: ALTERNATE,
            severity: Severity::Info,
            bad: Station {
                signal: -80,
                other: Some(-60),
                ..FINE
            },
            summary: "ap-one: other APs hear 6 clients better",
            falsifier_part: "6 dB better",
        },
    ];

    #[test]
    fn more_than_five_clients_give_one_finding() {
        for case in CASES {
            let report = crowded(&[case.bad; 5], &[]);
            let found = of(&report, case.rule);
            assert_eq!(found.len(), 5, "{report:#?}");
            for (i, finding) in (0..).zip(&found) {
                let start = format!("ap-one {}: ", mac(i));
                assert!(finding.summary().starts_with(&start), "{finding:?}");
            }
            let report = crowded(&[case.bad; 6], &[]);
            fires(
                &report,
                case.rule,
                case.severity,
                &[
                    case.summary,
                    "threshold",
                    "and 1 more",
                    " window: ",
                    "possible causes: ",
                ],
            );
            let finding = of(&report, case.rule)[0];
            assert!(
                finding.falsifier().contains(case.falsifier_part),
                "{finding:?}"
            );
            let text = finding.evidence().join("\n");
            assert!((0..5).all(|i| text.contains(&mac(i))), "{text}");
            assert!(!text.contains(&mac(5)), "{text}");
        }
    }

    #[test]
    fn many_clients_without_inactive_time_give_one_indet() {
        let mut all = snapshots(&[ap("ap-one", 13, |_, _| {})]);
        crowd(&mut all, 0, &[Station { rate: 1000, ..FINE }; 40]);
        for snapshot in &mut all {
            let rows = snapshot.devices[0].responses[ASSOC]["results"].as_array_mut();
            for row in rows.unwrap() {
                row.as_object_mut().unwrap().remove("inactive");
            }
        }
        let report = run(&all, &[], &[]);
        let lines = report.indeterminate.iter().filter(|i| i.rule == LOW_RATE);
        assert_eq!(lines.count(), 1);
        unknown(&report, LOW_RATE, "for 40 clients");
    }

    /// The MACs of the worst clients, in the order of their lines.
    fn named(report: &Report, rule: &str) -> Vec<String> {
        let [finding] = of(report, rule)[..] else {
            panic!("{rule}: {report:#?}");
        };
        finding
            .evidence()
            .iter()
            .filter(|e| e.starts_with("02:"))
            .map(|e| e[..17].to_string())
            .collect()
    }

    #[test]
    fn the_worst_clients_come_first_and_ties_go_by_mac() {
        // Badness by client: 1, 3, 0, 3, 2, 1, 4, 0.
        let order = [6, 1, 3, 4, 0].map(mac);
        let badness = [1, 3, 0, 3, 2, 1, 4, 0];
        let of_each = |station: fn(i64) -> Station| badness.map(station);
        let signal = of_each(|b| Station {
            signal: -73 - b,
            ..FINE
        });
        assert_eq!(named(&crowded(&signal, &[]), SIGNAL), order);
        let retry = of_each(|b| Station {
            retries: 300 + 100 * b.unsigned_abs(),
            ..FINE
        });
        assert_eq!(named(&crowded(&retry, &[]), CLIENT_RETRY), order);
        let heard = of_each(|b| Station {
            signal: -80,
            other: Some(-70 + b),
            ..FINE
        });
        let report = crowded(&heard, &[]);
        assert_eq!(named(&report, ALTERNATE), order);
        fires(
            &report,
            ALTERNATE,
            Severity::Info,
            &["ap-two hears it 14.0 dB better"],
        );

        // The share of low rate: slow from the first read, or with one to two fast reads.
        let mut all = snapshots(&[ap("ap-one", 13, |_, _| {})]);
        crowd(&mut all, 0, &[Station { rate: 1000, ..FINE }; 8]);
        for (client, fast) in badness.map(|b| 4 - b).into_iter().enumerate() {
            // One or two of 13 samples are fast, so each client stays at 80% or more.
            let fast = usize::try_from(fast.min(2)).unwrap();
            for snapshot in all.iter_mut().take(fast) {
                snapshot.devices[0].responses[ASSOC]["results"][client]["rx"]["rate"] =
                    json!(54_000);
            }
        }
        let report = run(&all, &[], &[]);
        // Fast samples by client: 2, 1, 2, 1, 2, 2, 0, 2.
        assert_eq!(named(&report, LOW_RATE), [6, 1, 3, 0, 2].map(mac));
        fires(
            &report,
            LOW_RATE,
            Severity::Info,
            &["13 of 13 samples", "11 of 13 samples"],
        );
    }

    #[test]
    fn half_of_the_clients_points_at_the_ap() {
        let half = "half or more of the clients: look at the AP, its place and its channel";
        for case in CASES {
            let report = crowded(&mix(&[case.bad; 6], 6), &[]);
            let found = of(&report, case.rule);
            let text = found[0].evidence().join("\n");
            if case.rule == ALTERNATE {
                assert!(text.starts_with("6 clients\n"), "{text}");
                assert!(!text.contains("half or more"), "{text}");
                continue;
            }
            assert!(
                text.starts_with("6 of 12 clients with enough data\n"),
                "{text}"
            );
            assert!(text.contains(half), "{text}");
            // A client with few samples does not count.
            let short = Station { until: 3, ..FINE };
            let report = crowded(&mix(&[case.bad; 6], 7), &[]);
            let text = of(&report, case.rule)[0].evidence().join("\n");
            assert!(
                text.starts_with("6 of 13 clients with enough data\n"),
                "{text}"
            );
            assert!(!text.contains("half or more"), "{text}");
            let report = crowded(&mix(&[case.bad; 6], 0), &[]);
            let text = of(&report, case.rule)[0].evidence().join("\n");
            assert!(text.starts_with("6 of 6 clients"), "{text}");
            assert!(text.contains(half), "{text}");
            let report = crowded(&[[case.bad; 6].to_vec(), vec![short; 9]].concat(), &[]);
            let text = of(&report, case.rule)[0].evidence().join("\n");
            assert!(text.starts_with("6 of 6 clients"), "{text}");
        }
    }

    #[test]
    fn each_device_has_its_own_group() {
        for case in CASES.into_iter().take(3) {
            let report = crowded(&[case.bad; 3], &[case.bad; 3]);
            assert_eq!(of(&report, case.rule).len(), 6, "{report:#?}");
            let report = crowded(&[case.bad; 6], &[case.bad; 2]);
            let found = of(&report, case.rule);
            assert_eq!(found.len(), 3, "{report:#?}");
            assert_eq!(found[0].summary(), case.summary);
            assert!(found[1].summary().starts_with("ap-two 02:"), "{report:#?}");
        }
    }

    #[test]
    fn radio_busy_counts_the_clients_of_the_reads() {
        let counted = |stations: &[Station], unread: &[usize]| {
            let mut all = snapshots(&[ap("ap-one", 7, load(700_000, 600_000, Some(27_000)))]);
            crowd(&mut all, 0, stations);
            for n in unread {
                all[*n].devices[0].records.retain(|r| r.source != ASSOC);
                all[*n].devices[0].responses.remove(ASSOC);
            }
            let report = run(&all, &[], &[]);
            let [finding] = of(&report, BUSY)[..] else {
                panic!("{report:#?}");
            };
            finding.evidence().join("\n")
        };
        let leaving = |until| Station { until, ..FINE };
        // Reads 1 to 6 end an interval. Read 0 does not.
        let text = counted(
            &[leaving(2), leaving(3), leaving(4), leaving(5), leaving(6)],
            &[],
        );
        assert!(text.contains("median clients on this radio: 2.5"), "{text}");
        // Reads without a client count as 0.
        let text = counted(&[leaving(3); 4], &[]);
        assert!(text.contains("median clients on this radio: 0.0"), "{text}");
        // A list that was not read is not 0.
        let text = counted(&[FINE; 4], &[1, 2, 3, 4]);
        assert!(text.contains("median clients on this radio: 4.0"), "{text}");
        let text = counted(&[FINE; 4], &[1, 2, 3, 4, 5, 6]);
        assert!(
            text.contains("median clients on this radio: not known"),
            "{text}"
        );
    }

    #[test]
    fn a_dense_site_gives_few_findings() {
        let names = ["ap-one", "ap-two", "ap-three", "ap-four"];
        let aps = names.map(|name| ap(name, 30, load(700_000, 400_000, Some(100_000))));
        let mut all = snapshots(&aps);
        let stations: Vec<Station> = (0..150)
            .map(|i| match i % 5 {
                0 => Station {
                    signal: -80,
                    other: Some(-60),
                    ..FINE
                },
                1 => Station { rate: 1000, ..FINE },
                2 => Station {
                    retries: 500,
                    ..FINE
                },
                _ => FINE,
            })
            .collect();
        for index in 0..names.len() {
            crowd(&mut all, index, &stations);
        }
        let report = run(&all, &[], &[]);
        for rule in [SIGNAL, LOW_RATE, CLIENT_RETRY, BUSY] {
            assert_eq!(of(&report, rule).len(), names.len(), "{report:#?}");
        }
        // ap-two is the AP that hears the others, so it has no better one.
        assert_eq!(of(&report, ALTERNATE).len(), names.len() - 1, "{report:#?}");
        assert!(report.findings.len() < 40, "{}", report.findings.len());
        for finding in &report.findings {
            let text = format!("{}\n{}", finding.summary(), finding.evidence().join("\n"));
            let clients = text.matches("02:00:00:02:").count();
            assert!(clients <= 5, "{text}");
        }
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        let bad = [
            json!(null),
            json!([]),
            json!(u64::MAX),
            json!(-9_223_372_036_854_775_808_i64),
            json!({"bssid": 1, "uptime": u64::MAX}),
            json!({"results": [null, {"mac": CLIENT, "signal": i64::MIN, "inactive": u64::MAX,
                "connected_time": u64::MAX, "rx": {"rate": u64::MAX},
                "tx": {"packets": u64::MAX, "retries": u64::MAX, "failed": u64::MAX}}]}),
            json!({"results": [{"mhz": 2437, "active_time": u64::MAX, "busy_time": u64::MAX,
                "tx_time": u64::MAX}]}),
            json!({"x": {CLIENT: {"02:00:00:00:00:b1": {"signal": i64::MIN}, "bad": 1}, "y": 2}}),
        ];
        let base = snapshots(&[ap("ap-one", 13, weak(-80)), ap("ap-two", 13, |_, _| {})]);
        let sources: Vec<String> = base[0].devices[0].responses.keys().cloned().collect();
        for value in &bad {
            for source in &sources {
                for step in [1, 2] {
                    let mut all = base.clone();
                    for snapshot in all.iter_mut().step_by(step) {
                        snapshot.devices[0].responses[source] = value.clone();
                    }
                    let _ = run(&all, &[], &[]);
                }
            }
        }
    }

    /// Findings of `rule` with one limit from the config.
    fn with_limit(site: &[Snapshot], rule: &str, key: &str, value: f64) -> Vec<Finding> {
        let limits = Thresholds::new(&BTreeMap::from([(key.to_string(), value)])).unwrap();
        let mut findings = run_with(site, &[], &[], &limits, &Default::default()).findings;
        findings.retain(|f| f.rule() == rule);
        findings
    }

    #[test]
    fn limits_from_the_config_are_used() {
        let one =
            |count, change: &dyn Fn(u64, &mut Read)| snapshots(&[ap("ap-one", count, change)]);
        let retries = one(13, &retrying(900, 100));
        let others = one(7, &air(450_000, Some(45_000)));
        let signal = one(13, &weak(-75));
        // The value of each site, a limit that it reaches, and one that it does not.
        for (site, rule, key, on, off) in [
            (&retries, AP_RETRY, "ap_retry_pct", 9.5, 10.5),
            (&retries, RADIO_RETRY, "radio_retry_pct", 9.5, 10.5),
            (&retries, CLIENT_RETRY, "client_tx_retry_pct", 9.5, 10.5),
            (&others, AIRTIME, "airtime_not_self_pct", 39.5, 40.5),
            (&others, BUSY, "radio_busy_pct", 50.0, 50.5),
            (&signal, SIGNAL, "client_signal_dbm", -74.5, -75.5),
        ] {
            let [finding] = &with_limit(site, rule, key, on)[..] else {
                panic!("{rule} does not use {key}");
            };
            let number = on.to_string();
            assert!(finding.falsifier().contains(&number), "{finding:?}");
            assert!(
                finding.evidence().iter().any(|e| e.contains(&number)),
                "{finding:?}"
            );
            assert!(with_limit(site, rule, key, off).is_empty(), "{rule} {key}");
        }

        // Rule 24 has the same weak end as the rule for one client.
        let idle = ap("ap-two", 3, |_, r| {
            r.client = false;
            r.hearing = Some(json!({}));
        });
        let heard = ap("ap-one", 3, |_, r| {
            r.signal = -75;
            r.hearing = Some(map(&[(1, -60)]));
        });
        let site = snapshots(&[heard, idle]);
        let key = "client_signal_dbm";
        assert_eq!(with_limit(&site, ALTERNATE, key, -75.0).len(), 1);
        assert!(with_limit(&site, ALTERNATE, key, -76.0).is_empty());

        // Our own overlap, and the cause of a full channel, use the limit for others.
        let shared = air(450_000, Some(45_000));
        let site = snapshots(&[ap("ap-one", 7, &shared), ap("ap-two", 7, &shared)]);
        let key = "airtime_not_self_pct";
        let severity =
            |site: &[Snapshot], rule, value| with_limit(site, rule, key, value)[0].severity();
        assert_eq!(severity(&site, SITE, 40.0), Severity::Warn);
        assert_eq!(severity(&site, SITE, 41.0), Severity::Info);
        let full = one(7, &load(630_000, 225_000, Some(45_000)));
        assert_eq!(severity(&full, BUSY, 40.0), Severity::Info);
        assert_eq!(severity(&full, BUSY, 41.0), Severity::Warn);
    }
}
