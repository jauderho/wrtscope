//! Rules 29 to 33 and 35: fire, stay quiet, INDET, boundaries, restarts and outages.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run, run_with};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::thresholds::Thresholds;

    const SPEED: &str = "ap_health.port_speed_renegotiated";
    const PORTS: &str = "ap_health.port_errors_or_flaps_climbing";
    const CPU: &str = "ap_health.cpu_elevated_above_baseline";
    const HEAT: &str = "ap_health.device_temperature_elevated";
    const REBOOT: &str = "ap_health.device_reboot_observed";
    const MESH: &str = "ap_health.mesh_backhaul_degraded";

    const INFO: &str = "system.info";
    const WIRELESS: &str = "network.wireless.status";
    const STATUS: &str = "network.device.status";
    const SWITCH: &str = "luci.getSwconfigPortState";
    const FLAPS: &str = "file:/sys/class/net/lan1/carrier_changes";
    const BRIDGE: &str = "file:/sys/class/net/lan1/brport/state";
    const STAT: &str = "file:/proc/stat";
    const TEMP: &str = "file:/sys/class/thermal/thermal_zone0/temp";
    const TYPE: &str = "file:/sys/class/thermal/thermal_zone0/type";
    const RADIO_TEMP: &str = "file:/sys/class/hwmon/hwmon0/temp1_input";
    const RADIO_NAME: &str = "file:/sys/class/hwmon/hwmon0/name";
    const ASSOC: &str = "iwinfo.assoclist:w1";

    #[derive(Default)]
    struct Read {
        replies: Map<String, Value>,
        failed: Vec<&'static str>,
        down: bool,
    }

    impl Read {
        fn set(&mut self, source: &str, body: Value) {
            self.replies.insert(source.to_string(), body);
        }

        fn text(&mut self, source: &str, text: impl ToString) {
            self.set(source, json!({"data": text.to_string()}));
        }

        fn fail(&mut self, source: &'static str) {
            self.replies.remove(source);
            self.failed.push(source);
        }

        fn lan(&mut self, speed: &str, rx_errors: u64) {
            self.set(
                STATUS,
                json!({"lan1": {"carrier": true, "speed": speed,
                    "link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": rx_errors, "tx_errors": 0}}}),
            );
        }

        /// The link is as old as the device.
        fn uplink(&mut self, signal: i64, noise: i64) {
            let up = self.replies[INFO]["uptime"].clone();
            self.set(
                WIRELESS,
                json!({"radio1": {"interfaces": [{"ifname": "w1", "config": {"mode": "sta"}}]}}),
            );
            self.set(
                ASSOC,
                json!({"results": [{"mac": "02:00:00:00:00:01", "signal": signal,
                    "noise": noise, "connected_time": up}]}),
            );
        }

        /// Peers with the seconds that each link is up.
        fn links(&mut self, mode: &str, peers: &[(&str, u64)]) {
            self.uplink(-50, -94);
            let interfaces = json!([{"ifname": "w1", "config": {"mode": mode}}]);
            self.set(WIRELESS, json!({"radio1": {"interfaces": interfaces}}));
            let row = |(mac, up): &(&str, u64)| json!({"mac": mac, "signal": -50, "noise": -94, "connected_time": up});
            let rows: Vec<Value> = peers.iter().map(row).collect();
            self.set(ASSOC, json!({ "results": rows }));
        }
    }

    /// A healthy device with no switch, no uplink and steady counters.
    fn healthy(n: u64) -> Read {
        let mut read = Read::default();
        read.set(INFO, json!({"uptime": 10_000 + n * 900}));
        read.set(WIRELESS, json!({}));
        read.lan("1000F", 0);
        read.set(SWITCH, json!({"error": "No such switch"}));
        read.text(FLAPS, 1);
        read.text(BRIDGE, "3\n");
        read.text(STAT, format!("cpu  {} 0 0 {} 0 0 0 0", n * 10, n * 90));
        read.text(TEMP, 60_000);
        read.text(TYPE, "cpu-thermal");
        read
    }

    /// `count` snapshots, 15 minutes apart. `change` edits the healthy read number `n`.
    fn make(count: u64, change: impl Fn(u64, &mut Read)) -> Vec<Snapshot> {
        (0..count)
            .map(|n| {
                let mut read = healthy(n);
                change(n, &mut read);
                let record = |source: &str, outcome| FetchRecord {
                    source: source.to_string(),
                    outcome,
                    sent_ms: Some(n * 900_000 + 1),
                    elapsed_ms: 0,
                };
                let mut records: Vec<FetchRecord> = read
                    .replies
                    .keys()
                    .map(|source| record(source, FetchOutcome::Ok))
                    .collect();
                records.extend(read.failed.iter().map(|source| {
                    let reason = "timeout".to_string();
                    record(source, FetchOutcome::Failed { reason })
                }));
                let device = DeviceSnapshot {
                    name: "ap-one".to_string(),
                    id: None,
                    role: "ap".to_string(),
                    connect_error: read.down.then(|| "refused".to_string()),
                    clock_skew_ms: None,
                    planned: Vec::new(),
                    records: if read.down { Vec::new() } else { records },
                    responses: read.replies,
                };
                Snapshot {
                    schema: SCHEMA,
                    collector: "c".to_string(),
                    site: "home".to_string(),
                    taken_ms: n * 900_000,
                    devices: vec![device],
                }
            })
            .collect()
    }

    fn check(count: u64, change: impl Fn(u64, &mut Read)) -> Report {
        run(&make(count, change), &[], &[])
    }

    fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == rule)
            .collect()
    }

    fn unknown<'a>(report: &'a Report, rule: &str) -> Vec<&'a str> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.reason.as_str())
            .collect()
    }

    /// One finding of this severity. Returns its evidence.
    fn one(report: &Report, rule: &str, severity: Severity) -> String {
        let [finding] = of(report, rule)[..] else {
            panic!("{rule}: {report:?}");
        };
        assert_eq!(finding.severity(), severity, "{report:?}");
        finding.evidence().join("\n")
    }

    fn quiet(report: &Report, rule: &str) {
        assert!(of(report, rule).is_empty(), "{report:?}");
        assert!(unknown(report, rule).is_empty(), "{report:?}");
    }

    fn indeterminate(report: &Report, rule: &str, part: &str) {
        assert!(of(report, rule).is_empty(), "{report:?}");
        let reasons = unknown(report, rule);
        assert_eq!(reasons.len(), 1, "{rule}: {reasons:?}");
        assert!(reasons[0].contains(part), "{rule}: {reasons:?}");
    }

    #[test]
    fn a_healthy_device_is_quiet() {
        let report = check(13, |_, _| {});
        for rule in [SPEED, PORTS, CPU, HEAT, REBOOT, MESH] {
            quiet(&report, rule);
        }
    }

    #[test]
    fn no_snapshot_and_no_read() {
        let report = run(&[], &[], &[]);
        for rule in [SPEED, PORTS, CPU, HEAT, REBOOT, MESH] {
            indeterminate(&report, rule, "no snapshot is recorded");
        }
        let report = check(3, |_, r| r.down = true);
        for rule in [SPEED, PORTS, CPU, HEAT, REBOOT, MESH] {
            indeterminate(&report, rule, "ap-one: no good read is recorded");
        }
    }

    #[test]
    fn port_speed() {
        let speeds = |list: &[&str]| {
            check(list.len() as u64, |n, r| {
                match list[usize::try_from(n).unwrap()] {
                    "off" => r.set(
                        STATUS,
                        json!({"lan1": {"carrier": false, "speed": "10F",
                            "link-supported": ["1000baseT-F"]}}),
                    ),
                    "down" => r.down = true,
                    speed => r.lan(speed, 0),
                }
            })
        };
        let text = one(&speeds(&["1000F", "100F", "100F"]), SPEED, Severity::Info);
        assert!(
            text.contains(
                "1000 Mbit/s at 1970-01-01T00:00:00Z, 100 Mbit/s at 1970-01-01T00:15:00Z"
            ),
            "{text}"
        );
        assert!(
            text.contains("3 reads") && text.contains("00:30:00Z"),
            "{text}"
        );
        // Across a link loss and an outage, and also when the device is down now.
        let report = speeds(&["1000F", "off", "down", "100F", "down"]);
        let text = one(&report, SPEED, Severity::Info);
        assert!(
            text.contains("100 Mbit/s at 1970-01-01T00:45:00Z"),
            "{text}"
        );

        quiet(&speeds(&["1000F", "1000F"]), SPEED);
        quiet(&speeds(&["100F", "1000F"]), SPEED);
        quiet(&speeds(&["1000F", "100F", "1000F"]), SPEED);
        indeterminate(
            &speeds(&["1000F", "off"]),
            SPEED,
            "1 reads with a link speed",
        );
        indeterminate(&speeds(&["-1", "-1"]), SPEED, "0 reads with a link speed");
        indeterminate(&speeds(&["1000F"]), SPEED, "1 usable reads, 2 are needed");
        quiet(&speeds(&["off", "off"]), SPEED);
        let report = check(3, |_, r| r.fail(STATUS));
        indeterminate(
            &report,
            SPEED,
            "0 usable reads, 2 are needed: network.device.status",
        );
    }

    #[test]
    fn switch_port_speed() {
        let row =
            |link: bool, speed: u64| json!({"result": [{"port": 1, "link": link, "speed": speed}]});
        let report = check(3, |n, r| {
            r.set(SWITCH, row(true, if n == 2 { 100 } else { 1000 }));
        });
        one(&report, SPEED, Severity::Info);
        assert!(of(&report, SPEED)[0].summary().contains("switch port 1"));
        // A port without a link has speed 0.
        let report = check(3, |n, r| {
            r.set(SWITCH, row(n != 2, u64::from(n != 2) * 1000))
        });
        quiet(&report, SPEED);
        // A link with speed 0 is not a slower link.
        let report = check(3, |n, r| r.set(SWITCH, row(true, u64::from(n != 2) * 1000)));
        quiet(&report, SPEED);
        let report = check(3, |_, r| r.fail(SWITCH));
        indeterminate(&report, SPEED, "getSwconfigPortState");
    }

    #[test]
    fn port_errors() {
        let errors = |totals: &[u64]| {
            check(totals.len() as u64, |n, r| {
                r.lan("1000F", totals[usize::try_from(n).unwrap()]);
            })
        };
        quiet(&errors(&[0, 9, 9]), PORTS);
        let text = one(&errors(&[0, 10, 10]), PORTS, Severity::Warn);
        assert!(text.contains("10 errors in 1 of 2 intervals"), "{text}");
        assert!(text.contains("interval window"), "{text}");
        let text = one(&errors(&[0, 1, 1, 3]), PORTS, Severity::Warn);
        assert!(text.contains("3 errors in 2 of 3 intervals"), "{text}");
        assert!(
            text.contains("the most (2) from 1970-01-01T00:30:00Z to 1970-01-01T00:45:00Z"),
            "{text}"
        );
        // A counter that went down is a reset, not an error.
        quiet(&errors(&[500, 0, 0]), PORTS);
        // A restart between two reads: that interval does not count.
        let report = check(3, |n, r| {
            r.lan("1000F", n * 6);
            if n == 1 {
                r.set(INFO, json!({"uptime": 5}));
            }
            if n == 2 {
                r.set(INFO, json!({"uptime": 905}));
            }
        });
        quiet(&report, PORTS);
        // An outage joins the reads on both sides.
        let report = check(3, |n, r| {
            r.lan("1000F", n * 5);
            r.down = n == 1;
        });
        assert!(one(&report, PORTS, Severity::Warn).contains("10 errors in 1 of 1"));
    }

    #[test]
    fn the_link_to_the_switch_chip_has_no_cable() {
        const DUMP: &str = "network.interface.dump";
        /// `errors` in the last of 3 reads, with 100 000 packets in all.
        fn read(n: u64, r: &mut Read, errors: u64) {
            let port = |kind: &str, errors: u64| {
                json!({"devtype": kind, "carrier": true, "link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": errors * (n / 2), "tx_errors": 0,
                        "rx_packets": n * 40_000, "tx_packets": n * 10_000}})
            };
            r.set(
                STATUS,
                json!({"eth0": port("ethernet", errors), "lan1": port("dsa", 0),
                    "br-lan": {"devtype": "bridge", "bridge-members": ["lan1"]}}),
            );
            r.set(
                DUMP,
                json!({"interface": [{"interface": "lan", "device": "br-lan"}]}),
            );
            r.text("file:/sys/class/net/eth0/carrier_changes", 1);
            r.text("file:/sys/class/net/eth0/brport/state", 3);
        }
        let with = |errors: u64, change: &dyn Fn(&mut Read)| {
            check(3, |n, r| {
                read(n, r, errors);
                change(r);
            })
        };
        // 0.01% of 100 000 packets.
        quiet(&with(9, &|_| {}), PORTS);
        let text = one(&with(10, &|_| {}), PORTS, Severity::Info);
        assert!(text.contains("0.010% of 100000 packets"), "{text}");
        assert!(text.contains("no cable"), "{text}");
        assert!(!text.contains("connector"), "{text}");
        quiet(
            &check(3, |n, r| {
                read(n, r, 50);
                for key in ["rx_packets", "tx_packets"] {
                    r.replies[STATUS]["eth0"]["statistics"][key] = json!(n * 1_000_000);
                }
            }),
            PORTS,
        );
        // A port that something uses has a cable: a bridge, an interface, or a VLAN on it.
        let uses: [&dyn Fn(&mut Read); 5] = [
            &|r| r.replies[STATUS]["br-lan"]["bridge-members"] = json!(["lan1", "eth0"]),
            &|r| r.replies[STATUS]["eth0.2"] = json!({"devtype": "vlan"}),
            &|r| r.replies[DUMP]["interface"][0]["device"] = json!("eth0"),
            &|r| r.replies[DUMP]["interface"][0]["l3_device"] = json!("eth0.7"),
            // No switch chip.
            &|r| r.replies[STATUS]["lan1"]["devtype"] = json!("ethernet"),
        ];
        for change in uses {
            let text = one(&with(10, change), PORTS, Severity::Warn);
            assert!(text.contains("connector"), "{text}");
        }
        // Without the interfaces it is not known, so the strict rule stays.
        one(&with(10, &|r| r.fail(DUMP)), PORTS, Severity::Warn);
        // The cables of the switch stay strict.
        let report = with(0, &|r| {
            let up = r.replies[INFO]["uptime"].as_u64().unwrap() / 1000;
            r.replies[STATUS]["lan1"]["statistics"]["rx_errors"] = json!((up - 10) * 10);
        });
        one(&report, PORTS, Severity::Warn);
    }

    #[test]
    fn a_long_gap_gives_only_a_note() {
        // Reads each 15 minutes, with `missing` of them left out before the read `after`.
        let gap = |missing: u64, after: u64, errors: [u64; 2], flaps: [u64; 2]| {
            check(missing + 8, |n, r| {
                r.down = (after..after + missing).contains(&n);
                let late = usize::from(n >= after);
                r.lan("1000F", if n == 0 { 0 } else { errors[late] });
                r.text(FLAPS, if n == 0 { 1 } else { 1 + flaps[late] });
            })
        };
        // 47 missing reads are 12 hours: not longer than the limit.
        let text = one(&gap(47, 4, [0, 0], [0, 16]), PORTS, Severity::Warn);
        assert!(!text.contains("without a record"), "{text}");
        let text = one(&gap(48, 4, [0, 0], [0, 16]), PORTS, Severity::Info);
        assert!(text.contains("16 link changes in 1 of 7"), "{text}");
        assert!(text.contains("without a record"), "{text}");
        one(&gap(48, 4, [0, 10], [0, 0]), PORTS, Severity::Info);
        // Enough of them outside the gap.
        one(&gap(48, 4, [0, 0], [4, 16]), PORTS, Severity::Warn);
        one(&gap(48, 4, [10, 20], [0, 0]), PORTS, Severity::Warn);
        quiet(&gap(48, 4, [0, 9], [3, 3]), PORTS);
    }

    #[test]
    fn a_full_receive_buffer_is_not_the_cable() {
        // In 3 reads, with 100 000 received packets.
        let with = |counters: Value| {
            check(3, |n, r| {
                r.lan("1000F", 0);
                let all = &mut r.replies[STATUS]["lan1"]["statistics"];
                all["rx_packets"] = json!(n * 50_000);
                all["tx_packets"] = json!(n * 900_000);
                for (name, count) in counters.as_object().unwrap() {
                    all[name] = json!(count.as_u64().unwrap() * (n / 2));
                }
            })
        };
        quiet(&with(json!({"rx_fifo_errors": 9})), PORTS);
        for name in ["rx_fifo_errors", "rx_missed_errors", "rx_over_errors"] {
            let text = one(&with(json!({ name: 10 })), PORTS, Severity::Info);
            assert!(text.contains("10 overflows in 1 of 2"), "{text}");
            assert!(text.contains("0.010% of 100000 received"), "{text}");
        }
        // A driver that counts one event two times.
        let twice = json!({"rx_fifo_errors": 9, "rx_missed_errors": 9});
        quiet(&with(twice), PORTS);
        // Few packets: a high share alone says nothing.
        let few = |full: u64| {
            check(3, |n, r| {
                r.lan("1000F", 0);
                let all = &mut r.replies[STATUS]["lan1"]["statistics"];
                all["rx_packets"] = json!(n * 100);
                all["rx_fifo_errors"] = json!(full * (n / 2));
            })
        };
        quiet(&few(9), PORTS);
        one(&few(10), PORTS, Severity::Info);
        // A restart sets the counters back.
        let report = check(3, |n, r| {
            r.lan("1000F", 0);
            let all = &mut r.replies[STATUS]["lan1"]["statistics"];
            all["rx_packets"] = json!(n * 100);
            all["rx_fifo_errors"] = json!(n * 500);
            r.set(INFO, json!({"uptime": 5 + n}));
        });
        assert!(!report.findings.iter().any(|f| f.rule() == PORTS));
    }

    #[test]
    fn link_changes() {
        let flaps = |last: u64| check(3, |n, r| r.text(FLAPS, if n == 2 { last } else { 1 }));
        quiet(&flaps(4), PORTS);
        let text = one(&flaps(5), PORTS, Severity::Warn);
        assert!(text.contains("4 link changes"), "{text}");
        assert!(text.contains("sleeps or restarts"), "{text}");
        assert!(!text.contains("errors in"), "{text}");
        // Summed over the window.
        one(
            &check(3, |n, r| r.text(FLAPS, n * 2)),
            PORTS,
            Severity::Warn,
        );
    }

    #[test]
    fn port_data_that_is_missing() {
        indeterminate(
            &check(1, |_, _| {}),
            PORTS,
            "0 usable intervals, 1 are needed",
        );
        let report = check(3, |_, r| r.fail(STATUS));
        indeterminate(&report, PORTS, "network.device.status");
        let report = check(3, |n, r| r.set(INFO, json!({"uptime": n})));
        indeterminate(&report, PORTS, "0 usable intervals");
        let report = check(3, |_, r| r.fail(FLAPS));
        indeterminate(&report, PORTS, "lan1: link changes are not collected");
        // One good interval is enough.
        let report = check(3, |n, r| {
            if n == 0 {
                r.fail(FLAPS);
            }
        });
        quiet(&report, PORTS);
        // A port whose link changes cannot be collected is not a gap.
        let report = check(3, |_, r| {
            r.set(
                STATUS,
                json!({"x1": {"link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": 0, "tx_errors": 0}}}),
            );
        });
        quiet(&report, PORTS);
        let report = check(3, |_, r| {
            r.set(STATUS, json!({"x1": {"link-supported": ["1000baseT-F"]}}));
        });
        indeterminate(&report, PORTS, "x1: error counters are not reported");
        let report = check(3, |_, r| {
            r.set(SWITCH, json!({"result": [{"port": 1, "link": false}]}));
        });
        indeterminate(&report, PORTS, "of the switch ports are not available");
        let report = check(3, |_, r| r.fail(SWITCH));
        indeterminate(&report, PORTS, "getSwconfigPortState");
    }

    /// `loads` is the CPU percent of each interval, in hundredths.
    fn loads(loads: &[u64]) -> Report {
        check(loads.len() as u64 + 1, |n, r| {
            let past = &loads[..usize::try_from(n).unwrap()];
            let busy: u64 = past.iter().sum();
            let idle = n * 10_000 - busy;
            r.text(STAT, format!("cpu  {busy} 0 0 {idle} 0 0 0 0"));
        })
    }

    fn step(earlier: u64, recent: u64, old: usize) -> Vec<u64> {
        let mut all = vec![earlier; old];
        all.extend([recent; 3]);
        all
    }

    #[test]
    fn cpu() {
        let text = one(&loads(&step(1001, 3501, 9)), CPU, Severity::Warn);
        assert!(text.contains("35.0%") && text.contains("10.0%"), "{text}");
        assert!(
            text.contains("12 intervals") && text.contains("hides itself"),
            "{text}"
        );
        quiet(&loads(&step(1001, 3500, 9)), CPU);
        quiet(&loads(&step(1000, 1000, 9)), CPU);
        indeterminate(
            &loads(&step(1000, 9000, 8)),
            CPU,
            "11 usable intervals, 12 are needed",
        );
        // Two busy intervals do not move the median of three.
        let mut burst = vec![1000; 10];
        burst.extend([1000, 9000, 1000]);
        quiet(&loads(&burst), CPU);
        // A restart and an outage take intervals away.
        let report = check(13, |n, r| {
            if n >= 6 {
                r.set(INFO, json!({"uptime": (n - 6) * 900 + 5}));
            }
        });
        indeterminate(&report, CPU, "11 usable intervals");
        let report = check(13, |n, r| r.down = n == 6);
        indeterminate(&report, CPU, "11 usable intervals");
    }

    /// The processor and the radio temperature of each read, in thousandths.
    fn heat(cpu: &[u64], radio: Option<&[u64]>) -> Report {
        check(cpu.len() as u64, |n, r| {
            let n = usize::try_from(n).unwrap();
            r.text(TEMP, cpu[n]);
            if let Some(radio) = radio {
                r.text(RADIO_TEMP, radio[n]);
                r.text(RADIO_NAME, "ath10k_hwmon");
            }
        })
    }

    #[test]
    fn processor_limits() {
        for (value, severity) in [
            (75_000, Severity::Info),
            (84_999, Severity::Info),
            (85_000, Severity::Warn),
        ] {
            let report = heat(&[value], None);
            let text = one(&report, HEAT, severity);
            assert!(text.contains("1 reads of this sensor"), "{text}");
            assert!(unknown(&report, HEAT).is_empty(), "{report:?}");
        }
        let report = heat(&[74_999; 3], None);
        indeterminate(&report, HEAT, "3 usable reads, 12 are needed");
        quiet(&heat(&[74_999; 12], None), HEAT);
        // A radio chip has no fixed limit.
        quiet(&heat(&[60_000; 12], Some(&[99_000; 12])), HEAT);
    }

    #[test]
    fn temperature_rise() {
        let rise = |recent: u64, old: usize| step(50_000, recent, old);
        let flat = [50_000; 12];
        let report = heat(&flat, Some(&rise(65_000, 9)));
        let text = one(&report, HEAT, Severity::Warn);
        assert!(text.contains("65.0 C") && text.contains("50.0 C"), "{text}");
        assert!(of(&report, HEAT)[0].summary().contains("ath10k_hwmon"));
        quiet(&heat(&flat, Some(&rise(64_999, 9))), HEAT);
        indeterminate(&heat(&rise(65_000, 8), None), HEAT, "11 usable reads");
        // Both reasons are one finding.
        let text = one(&heat(&rise(76_000, 9), None), HEAT, Severity::Warn);
        assert!(
            text.contains("newest read") && text.contains("median"),
            "{text}"
        );
    }

    #[test]
    fn missing_sensors() {
        let report = check(12, |_, r| {
            r.replies.remove(TEMP);
        });
        indeterminate(&report, HEAT, "no temperature sensor");
        // A value from an earlier read is not the value now.
        let report = check(12, |n, r| {
            r.text(TEMP, 90_000);
            r.text(RADIO_TEMP, 50_000);
            if n == 11 {
                r.replies.remove(TEMP);
            }
        });
        indeterminate(&report, HEAT, "not read in the newest read");
    }

    #[test]
    fn reboots() {
        let restarts = |at: &[u64], count: u64| {
            check(count, |n, r| {
                if let Some(last) = at.iter().rfind(|a| **a <= n) {
                    r.set(INFO, json!({"uptime": (n - last) * 900 + 100}));
                }
            })
        };
        let text = one(&restarts(&[2], 4), REBOOT, Severity::Info);
        assert!(
            text.contains(
                "between 1970-01-01T00:15:00Z and 1970-01-01T00:30:00Z, started at \
                 1970-01-01T00:28:20Z"
            ),
            "{text}"
        );
        assert!(text.contains("planned restart"), "{text}");
        one(&restarts(&[2, 3], 5), REBOOT, Severity::Warn);
        let text = one(&restarts(&[1, 2, 3, 4, 5, 6], 7), REBOOT, Severity::Warn);
        assert!(text.contains("6 restarts in 6 intervals"), "{text}");
        assert_eq!(text.matches("restart between").count(), 5, "{text}");
        assert!(!text.contains("between 1970-01-01T00:00:00Z"), "{text}");
        quiet(&check(3, |_, _| {}), REBOOT);
        quiet(&check(5, |n, r| r.down = n == 2), REBOOT);
        indeterminate(&check(1, |_, _| {}), REBOOT, "0 usable intervals");
    }

    #[test]
    fn mesh_uplink() {
        let link = |count, signal: i64, noise: i64| check(count, |_, r| r.uplink(signal, noise));
        let text = one(&link(6, -75, -94), MESH, Severity::Warn);
        assert!(
            text.contains("19.0 dB") && text.contains("6 reads"),
            "{text}"
        );
        assert!(
            of(&link(6, -75, -94), MESH)[0]
                .summary()
                .contains("02:00:00:00:00:01")
        );
        quiet(&link(6, -74, -94), MESH);
        indeterminate(&link(5, -90, -94), MESH, "5 usable reads, 6 are needed");
        indeterminate(&link(6, -90, 0), MESH, "not reported");
        indeterminate(&link(6, 0, -94), MESH, "not reported");
        quiet(&check(6, |_, _| {}), MESH);
        // The median decides: three weak reads of seven do not.
        let some = |weak: u64| check(7, |n, r| r.uplink(if n < weak { -80 } else { -60 }, -94));
        quiet(&some(3), MESH);
        one(&some(4), MESH, Severity::Warn);
        // Outages and restarts do not stop point samples.
        let report = check(8, |n, r| {
            r.uplink(-80, -94);
            r.down = n == 3;
            if n > 4 {
                r.set(INFO, json!({"uptime": n}));
            }
        });
        one(&report, MESH, Severity::Warn);
        let report = check(6, |_, r| {
            r.uplink(-80, -94);
            r.replies.remove(ASSOC);
        });
        indeterminate(&report, MESH, "no peer is recorded");
        // Reads in which the interface was an AP hold clients, not the uplink.
        let report = check(8, |n, r| {
            r.uplink(if n < 6 { -80 } else { -60 }, -94);
            if n < 6 {
                r.set(
                    WIRELESS,
                    json!({"radio1": {"interfaces": [{"ifname": "w1", "config": {"mode": "ap"}}]}}),
                );
            }
        });
        indeterminate(&report, MESH, "2 usable reads");
        // Not in the newest read: nothing to judge.
        let report = check(8, |n, r| {
            if n < 7 {
                r.uplink(-80, -94);
            }
        });
        quiet(&report, MESH);
        let report = check(8, |_, r| r.fail(WIRELESS));
        indeterminate(&report, MESH, "network.wireless.status");
    }

    #[test]
    fn port_blocked_by_the_spanning_tree() {
        let last = |reads: u64, state: &'static str| {
            check(6, move |n, r| {
                r.text(BRIDGE, if n + reads >= 6 { state } else { "3" })
            })
        };
        let report = last(2, "4\n");
        let text = one(&report, PORTS, Severity::Info);
        assert!(text.contains("newest 2 reads; threshold: 2"), "{text}");
        let window = "1970-01-01T01:00:00Z to 1970-01-01T01:15:00Z";
        assert!(text.contains(window), "{text}");
        assert!(of(&report, PORTS)[0].summary().contains("ap-one lan1"));
        // A new link is blocked for some seconds, and a port without a link is state 0.
        quiet(&last(1, "4"), PORTS);
        for state in ["0", "1", "2", "3"] {
            quiet(&last(6, state), PORTS);
        }
        // It ended.
        quiet(
            &check(6, |n, r| r.text(BRIDGE, if n < 5 { 4 } else { 3 })),
            PORTS,
        );
        indeterminate(&check(6, |_, r| r.fail(BRIDGE)), PORTS, "timeout");
        for bad in ["", "5", "x"] {
            indeterminate(&last(6, bad), PORTS, "unexpected shape");
        }
    }

    const PEER: &str = "02:00:00:00:00:01";
    const OTHER: &str = "02:00:00:00:00:02";

    /// Seconds that a link is up in read `n` when it ended just after each read of `ends`.
    fn up(n: u64, ends: &[u64]) -> u64 {
        let last = ends.iter().filter(|end| **end < n).max();
        last.map_or(50_000 + n * 900, |end| (n - end) * 900 - 1)
    }

    #[test]
    fn uplink_that_loses_its_link() {
        let flap =
            |ends: &'static [u64]| check(10, move |n, r| r.links("sta", &[(PEER, up(n, ends))]));
        let report = flap(&[2, 4, 7]);
        let text = one(&report, MESH, Severity::Warn);
        for part in [
            "ended in 3 of 9 intervals; threshold: 3 in 24 hours",
            "link lost between 1970-01-01T01:45:00Z and 1970-01-01T02:00:00Z",
            "count as one",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert_eq!(
            of(&report, MESH)[0].summary(),
            "ap-one w1: the wireless uplink loses its link again and again"
        );
        quiet(&flap(&[2, 7]), MESH);
        // An uplink that is away in a read has lost its link once, not twice.
        let away = |reads: &'static [u64]| {
            check(10, move |n, r| {
                let peers = [(PEER, up(n, reads))];
                r.links("sta", if reads.contains(&n) { &[] } else { &peers });
            })
        };
        one(&away(&[2, 4, 7]), MESH, Severity::Warn);
        quiet(&away(&[2, 7]), MESH);
        // A client that goes from one AP to the other and back loses its link each time.
        let roam = check(10, |n, r| {
            let peer = if (3..5).contains(&n) || n > 7 {
                OTHER
            } else {
                PEER
            };
            r.links("sta", &[(peer, up(n, &[2, 4, 7]))]);
        });
        one(&roam, MESH, Severity::Warn);
    }

    #[test]
    fn mesh_links_are_judged_one_by_one() {
        // Six losses, but three for one peer only.
        let report = check(10, |n, r| {
            r.links(
                "mesh",
                &[(PEER, up(n, &[1, 3, 5])), (OTHER, up(n, &[2, 6]))],
            );
        });
        one(&report, MESH, Severity::Warn);
        assert!(of(&report, MESH)[0].summary().contains(PEER));
        let one_each = check(10, |n, r| {
            r.links("mesh", &[(PEER, up(n, &[1, 5])), (OTHER, up(n, &[2, 6]))]);
        });
        quiet(&one_each, MESH);
        // A peer that stays in the list without a link. Sourced from rpcd.
        let plink = |down: &'static [u64]| {
            check(10, move |n, r| {
                r.links("mesh", &[(PEER, 50_000 + n * 900)]);
                let state = if down.contains(&n) {
                    "HOLDING"
                } else {
                    "ESTAB"
                };
                let body = r.replies.get_mut(ASSOC).unwrap();
                body["results"][0]["mesh plink"] = json!(state);
            })
        };
        one(&plink(&[1, 3, 5]), MESH, Severity::Warn);
        // Three reads in a row are one loss.
        quiet(&plink(&[1, 2, 3]), MESH);
    }

    #[test]
    fn link_losses_need_proof() {
        // Only the last 24 hours count: 96 intervals.
        let old = |first: u64| {
            check(100, move |n, r| {
                r.links("sta", &[(PEER, up(n, &[first, 50, 60]))]);
            })
        };
        one(&old(3), MESH, Severity::Warn);
        quiet(&old(2), MESH);
        // A restart of this device ends its links.
        let report = check(10, |n, r| {
            let since = n % 3;
            r.set(INFO, json!({"uptime": 10 + since * 900}));
            r.links("sta", &[(PEER, 5 + since * 900)]);
        });
        quiet(&report, MESH);
        // Without the time, a link that is there says nothing.
        for time in [json!(null), json!(0), json!("9")] {
            let report = check(10, |n, r| {
                r.links("sta", &[(PEER, 50_000 + n * 900)]);
                r.replies.get_mut(ASSOC).unwrap()["results"][0]["connected_time"] = time.clone();
            });
            indeterminate(&report, MESH, "how long the link is up");
        }
        // A list that was not read, and an interface that was an AP, are no loss.
        let report = check(10, |n, r| {
            r.links("sta", &[(PEER, 50_000 + n * 900)]);
            if n % 4 == 1 {
                r.fail(ASSOC);
            }
            if n % 4 == 3 {
                r.links("ap", &[]);
            }
        });
        assert!(of(&report, MESH).is_empty(), "{report:?}");
        // Losses count also where the driver gives no noise.
        let report = check(10, |n, r| {
            r.links("sta", &[(PEER, up(n, &[2, 4, 7]))]);
            r.replies.get_mut(ASSOC).unwrap()["results"][0]["noise"] = json!(0);
        });
        one(&report, MESH, Severity::Warn);
        assert_eq!(unknown(&report, MESH).len(), 1);
    }

    #[test]
    fn hostile_replies_do_not_panic() {
        let bad = [
            json!(null),
            json!([]),
            json!({}),
            json!(u64::MAX),
            json!(i64::MIN),
            json!({"uptime": u64::MAX}),
            json!({"data": "99999999999999999999"}),
            json!({"results": [null, {"mac": 1}, {"mac": "02:00:00:00:00:01",
                "signal": i64::MIN, "noise": i64::MIN}]}),
            json!({"result": [{"port": u64::MAX, "link": true, "speed": u64::MAX}]}),
            json!({"lan1": {"carrier": true, "speed": "99999999999999999999F",
                "link-supported": [1], "statistics": {"rx_errors": u64::MAX,
                "tx_errors": u64::MAX}}}),
        ];
        for source in healthy(0).replies.keys().map(String::as_str).chain([ASSOC]) {
            for value in &bad {
                let _ = check(13, |n, r| {
                    r.uplink(-80, -94);
                    if n % 2 == 0 {
                        r.set(source, value.clone());
                    }
                });
                let _ = check(13, |_, r| r.set(source, value.clone()));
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
        let busy = step(1000, 3000, 9);
        let cpu = make(13, |n, r| {
            let past: u64 = busy[..usize::try_from(n).unwrap()].iter().sum();
            r.text(
                STAT,
                format!("cpu  {past} 0 0 {} 0 0 0 0", n * 10_000 - past),
            );
        });
        let key = "cpu_baseline_delta_pct";
        assert_eq!(with_limit(&cpu, CPU, key, 20.0).len(), 1);
        assert!(with_limit(&cpu, CPU, key, 21.0).is_empty());

        let mesh = make(6, |_, r| r.uplink(-70, -94));
        let weak = with_limit(&mesh, MESH, "mesh_min_snr_db", 24.5);
        assert!(weak[0].falsifier().contains("24.5 dB"), "{weak:?}");
        assert!(with_limit(&mesh, MESH, "mesh_min_snr_db", 24.0).is_empty());

        let hot = make(1, |_, r| r.text(TEMP, 80_000));
        for (limit, severity) in [(80.0, Severity::Warn), (90.0, Severity::Info)] {
            let found = with_limit(&hot, HEAT, "device_temp_warn_c", limit);
            assert_eq!(found[0].severity(), severity);
            let text = found[0].evidence().join("\n");
            assert!(text.contains(&format!("{limit} C to warn")), "{text}");
        }
    }
}
