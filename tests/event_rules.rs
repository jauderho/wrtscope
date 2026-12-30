//! Rules 12, 25 and 36, and radar in rule 2: fire, quiet, INDET and exact boundaries.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Map, Value, json};
    use wrtscope::check::{EVENT_WINDOW_MS, Finding, Report, Severity, run, run_with};
    use wrtscope::events::{DeviceLog, LogRead, advance};
    use wrtscope::moving::Owner;
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::thresholds::Thresholds;
    use wrtscope::types::{Mac, utc};

    const DFS: &str = "governance.dfs_radar_recurring";
    const PING_PONG: &str = "roaming.client_ping_pong";
    const WAN: &str = "wan.health_degraded";
    const CHANNEL: &str = "governance.channel_not_in_effect";

    /// 2026-01-08T00:00:00Z, the time of the newest snapshot.
    const NOW: u64 = 1_767_830_400_000;
    const MIN: u64 = 60_000;
    const HOUR: u64 = 60 * MIN;
    const QUARTER: u64 = 15 * MIN;
    const PHONE: &str = "02:00:00:00:00:01";
    const DUMP: &str = "network.interface.dump";
    const MWAN: &str = "mwan3.status";
    const WIRELESS: &str = "network.wireless.status";
    const PING: &str = "file.exec:ping 192.0.2.1";

    fn device(name: &str, role: &str, replies: &[(&str, Value)]) -> DeviceSnapshot {
        let responses: Map<String, Value> = replies
            .iter()
            .map(|(source, body)| ((*source).to_string(), body.clone()))
            .collect();
        let records = responses
            .keys()
            .map(|source| record(source, FetchOutcome::Ok))
            .collect();
        DeviceSnapshot {
            name: name.to_string(),
            id: None,
            role: role.to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records,
            responses,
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

    fn outcome(device: &mut DeviceSnapshot, source: &str, outcome: FetchOutcome) {
        device.records.retain(|r| r.source != source);
        device.records.push(record(source, outcome));
    }

    /// An AP with one radio on `mhz`.
    fn ap(name: &str, mhz: u64, width: u64) -> DeviceSnapshot {
        let channel = if mhz > 5000 {
            (mhz - 5000) / 5
        } else {
            (mhz - 2407) / 5
        };
        device(
            name,
            "ap",
            &[
                (
                    WIRELESS,
                    json!({"radio0": {"interfaces":
                        [{"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}}]}}),
                ),
                (
                    "hostapd.get_status:w0",
                    json!({"status": "ENABLED", "freq": mhz, "channel": channel}),
                ),
                (
                    "iwinfo.info:w0",
                    json!({"htmode": format!("HE{width}"), "center_chan1": channel}),
                ),
            ],
        )
    }

    fn snapshot(taken_ms: u64, devices: Vec<DeviceSnapshot>) -> Snapshot {
        Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "s".to_string(),
            taken_ms,
            devices,
        }
    }

    fn check(devices: Vec<DeviceSnapshot>, logs: &[DeviceLog]) -> Report {
        run(&[snapshot(NOW, devices)], &[], logs)
    }

    fn rows(first_id: u64, entries: &[(u64, &str)]) -> Value {
        let rows: Vec<Value> = entries
            .iter()
            .zip(first_id..)
            .map(|((at, msg), id)| json!({"id": id, "time": at, "priority": 30, "msg": msg}))
            .collect();
        json!({ "log": rows })
    }

    /// One read of a log: first id, entries, read time.
    type Read<'a> = (u64, Vec<(u64, &'a str)>, u64);

    fn reads(name: &str, reads: &[Read]) -> DeviceLog {
        let mut batches = Vec::new();
        for (first_id, entries, at) in reads {
            let read = LogRead::new(&rows(*first_id, entries), *at, None, Some(0)).unwrap();
            batches.push(advance(batches.last(), name, "c", read).unwrap());
        }
        DeviceLog {
            name: name.to_string(),
            batches,
        }
    }

    /// A complete log of the event window with these entries, oldest first.
    fn log(name: &str, entries: &[(u64, &str)]) -> DeviceLog {
        let mut all = vec![(NOW - EVENT_WINDOW_MS, "cron: start")];
        all.extend_from_slice(entries);
        reads(name, &[(1, all, NOW)])
    }

    /// A log of the last 24 hours: `a` percent, a gap, then `b` percent.
    fn gapped(name: &str, a: u64, b: u64) -> DeviceLog {
        let part = 24 * HOUR / 100;
        let start = NOW - 24 * HOUR;
        reads(
            name,
            &[
                (1, vec![(start, "cron: a")], start + a * part),
                (100, vec![(NOW - b * part, "cron: b")], NOW),
            ],
        )
    }

    fn radar(mhz: u64) -> String {
        format!("hostapd: w0: DFS-RADAR-DETECTED freq={mhz} ht_enabled=1")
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

    fn text(finding: &Finding) -> String {
        format!("{}\n{}", finding.summary(), finding.evidence().join("\n"))
    }

    fn fires(report: &Report, rule: &str, severity: Severity, parts: &[&str]) -> String {
        let [finding] = of(report, rule)[..] else {
            panic!("{rule}: {report:#?}");
        };
        assert_eq!(finding.severity(), severity, "{finding:?}");
        let text = text(finding);
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
        text
    }

    fn quiet(report: &Report, rule: &str) {
        assert!(of(report, rule).is_empty(), "{report:#?}");
        assert!(reasons(report, rule).is_empty(), "{report:#?}");
    }

    fn unknown(report: &Report, rule: &str, parts: &[&str]) {
        assert!(of(report, rule).is_empty(), "{report:#?}");
        let all = reasons(report, rule);
        assert_eq!(all.len(), parts.len(), "{rule} {all:?}");
        for (reason, part) in all.iter().zip(parts) {
            assert!(reason.contains(part), "{rule} {all:?}");
        }
    }

    #[test]
    fn no_snapshot_and_no_device() {
        for (report, why) in [
            (run(&[], &[], &[]), "no snapshot is recorded"),
            (check(Vec::new(), &[]), "the newest snapshot has no device"),
        ] {
            for rule in [DFS, PING_PONG, WAN] {
                unknown(&report, rule, &[why]);
            }
        }
    }

    // Rule 12.

    fn radar_report(times: &[(u64, u64)]) -> Report {
        let lines: Vec<(u64, String)> = times.iter().map(|(at, f)| (*at, radar(*f))).collect();
        let entries: Vec<(u64, &str)> = lines.iter().map(|(at, l)| (*at, l.as_str())).collect();
        check(vec![ap("ap-one", 5500, 20)], &[log("ap-one", &entries)])
    }

    #[test]
    fn radar_counts_by_frequency() {
        let (a, b, c) = (NOW - 3 * HOUR, NOW - 2 * HOUR, NOW - HOUR);
        quiet(&radar_report(&[(a, 5500)]), DFS);
        quiet(&radar_report(&[(a, 5500), (b, 5520)]), DFS);
        let text = fires(
            &radar_report(&[(a, 5500), (b, 5500)]),
            DFS,
            Severity::Info,
            &[
                "ap-one: ",
                "2 detections on 5500 MHz",
                "interface: w0",
                "forces a channel change",
            ],
        );
        assert!(
            text.contains(&format!("{} to {}", utc(a), utc(b))),
            "{text}"
        );
        fires(
            &radar_report(&[(a, 5500), (b, 5500), (c, 5500)]),
            DFS,
            Severity::Warn,
            &["3 detections"],
        );
        let two = radar_report(&[(a, 5500), (a + 1, 5520), (b, 5500), (b + 1, 5520)]);
        assert_eq!(of(&two, DFS).len(), 2);
    }

    #[test]
    fn radar_without_a_frequency_or_a_time_counts() {
        let line = "hostapd: w0: DFS-RADAR-DETECTED";
        let report = check(
            vec![ap("ap-one", 2437, 20)],
            &[log("ap-one", &[(NOW - 2, line), (NOW - 1, line)])],
        );
        fires(
            &report,
            DFS,
            Severity::Info,
            &["a frequency that is not known"],
        );

        // No skew, so no entry has a time.
        let entries = rows(1, &[(NOW - 2, &radar(5500)), (NOW - 1, &radar(5500))]);
        let read = LogRead::new(&entries, NOW, None, None).unwrap();
        let untimed = DeviceLog {
            name: "ap-one".to_string(),
            batches: vec![advance(None, "ap-one", "c", read).unwrap()],
        };
        let report = check(vec![ap("ap-one", 5500, 20)], &[untimed]);
        fires(&report, DFS, Severity::Info, &["window: time unknown"]);
    }

    #[test]
    fn old_radar_does_not_count() {
        let old = NOW - EVENT_WINDOW_MS;
        let line = radar(5500);
        let make = |first: u64| {
            let log = reads(
                "ap-one",
                &[(1, vec![(first, line.as_str()), (NOW - 1, &line)], NOW)],
            );
            check(vec![ap("ap-one", 5500, 20)], &[log])
        };
        quiet(&make(old - 1), DFS);
        fires(&make(old), DFS, Severity::Info, &["2 detections"]);
    }

    #[test]
    fn which_radios_need_the_log() {
        let need = |device: DeviceSnapshot| !reasons(&check(vec![device], &[]), DFS).is_empty();
        // Channel 36 at 80 MHz ends at 5250 MHz. Channel 52 starts there.
        assert!(!need(ap("ap-one", 5210, 80)));
        assert!(need(ap("ap-one", 5260, 20)));
        // Ranges around 5350, 5470 and 5725 MHz.
        assert!(need(ap("ap-one", 5340, 20)));
        assert!(!need(ap("ap-one", 5360, 20)));
        assert!(!need(ap("ap-one", 5460, 20)));
        assert!(need(ap("ap-one", 5480, 20)));
        assert!(need(ap("ap-one", 5720, 20)));
        assert!(!need(ap("ap-one", 5735, 20)));
        assert!(!need(ap("ap-one", 2437, 20)));
        unknown(
            &check(vec![ap("ap-one", 5500, 20)], &[]),
            DFS,
            &["ap-one: no log is recorded"],
        );
        // A radar check: the channel is not known yet.
        let mut cac = ap("ap-one", 5500, 20);
        cac.responses["hostapd.get_status:w0"] =
            json!({"status": "ENABLED", "dfs": {"cac_active": true}});
        assert!(need(cac));
        let mut disabled = ap("ap-one", 5500, 20);
        disabled.responses[WIRELESS]["radio0"]["disabled"] = json!(true);
        assert!(!need(disabled));
        // Not on air, so the channel is not known. 2.4 GHz has no radar check.
        let mut off = ap("ap-one", 2437, 20);
        off.responses["hostapd.get_status:w0"] = json!({"status": "DISABLED"});
        assert!(need(off.clone()), "the band is not known");
        off.records.push(record("uci.wireless", FetchOutcome::Ok));
        off.responses.insert(
            "uci.wireless".to_string(),
            json!({"values": {"radio0": {".type": "wifi-device", ".anonymous": false,
                "band": "2g"}}}),
        );
        assert!(!need(off));
    }

    #[test]
    fn radar_events_need_the_log_on_each_radio() {
        let line = radar(5500);
        let mut one = gapped("ap-one", 1, 1);
        one.batches[1].entries[0].msg.clone_from(&line);
        let report = check(vec![ap("ap-one", 2437, 20)], &[one.clone()]);
        unknown(&report, DFS, &["ap-one: the log is complete for 2%"]);
        // A finding replaces the doubt.
        one.batches[0].entries[0].msg.clone_from(&line);
        let report = check(vec![ap("ap-one", 5500, 20)], &[one]);
        assert_eq!(of(&report, DFS).len(), 1);
        assert!(reasons(&report, DFS).is_empty(), "{report:#?}");
    }

    #[test]
    fn radios_that_are_not_known() {
        for outcome_of in [
            FetchOutcome::Denied,
            FetchOutcome::Failed {
                reason: "timed out".to_string(),
            },
        ] {
            let mut dev = ap("ap-one", 5500, 20);
            outcome(&mut dev, WIRELESS, outcome_of);
            let report = check(vec![dev], &[log("ap-one", &[])]);
            unknown(&report, DFS, &["ap-one: network.wireless.status"]);
        }
    }

    #[test]
    fn coverage_below_90_percent() {
        let report = |log| check(vec![ap("ap-one", 5500, 20)], &[log]);
        quiet(&report(gapped("ap-one", 50, 40)), DFS);
        unknown(
            &report(gapped("ap-one", 50, 39)),
            DFS,
            &["ap-one: the log is complete for 89% of the last 24 hours, 1 gaps"],
        );
        // A read without an entry proves no time.
        unknown(
            &report(reads("ap-one", &[(1, Vec::new(), NOW)])),
            DFS,
            &["for 0% of the last 24 hours, 0 gaps"],
        );
        // A read before the window.
        let old = reads("ap-one", &[(1, Vec::new(), NOW - EVENT_WINDOW_MS - 1)]);
        unknown(&report(old), DFS, &["no log is recorded"]);
        // Time before the window does not count.
        let start = NOW - EVENT_WINDOW_MS;
        let early = reads(
            "ap-one",
            &[
                (1, vec![(start - 100 * HOUR, "cron: a")], start + HOUR),
                (100, vec![(NOW - HOUR, "cron: b")], NOW),
            ],
        );
        unknown(&report(early), DFS, &["for 4% of the last 24 hours"]);
        // A log that is no longer read, and one that has just begun, prove little.
        let stale = |at| reads("ap-one", &[(1, vec![(start, "cron: a")], at)]);
        quiet(&report(stale(NOW - 2 * HOUR)), DFS);
        unknown(
            &report(stale(NOW - 3 * HOUR)),
            DFS,
            &["for 87% of the last 24 hours"],
        );
        let young = reads("ap-one", &[(1, vec![(NOW - HOUR, "cron: a")], NOW)]);
        unknown(&report(young), DFS, &["for 4% of the last 24 hours"]);
    }

    // Rule 2.

    #[test]
    fn radar_explains_a_channel() {
        let mut dev = ap("ap-one", 5180, 20);
        dev.records.push(record("uci.wireless", FetchOutcome::Ok));
        dev.responses.insert(
            "uci.wireless".to_string(),
            json!({"values": {"radio0": {".type": "wifi-device", ".anonymous": false,
                "channel": "100"}}}),
        );
        let line = radar(5500);
        let logs = [log("ap-one", &[(NOW - HOUR, &line), (NOW - MIN, &line)])];
        let want = format!("radar was detected 2 times, last at {}", utc(NOW - MIN));
        fires(
            &check(vec![dev.clone()], &logs),
            CHANNEL,
            Severity::Warn,
            &[&want],
        );
        let without = fires(&check(vec![dev.clone()], &[]), CHANNEL, Severity::Warn, &[]);
        assert!(!without.contains("detected"), "{without}");
        let other = [log("ap-two", &[(NOW - MIN, &line)])];
        let text = fires(
            &check(vec![dev.clone()], &other),
            CHANNEL,
            Severity::Warn,
            &[],
        );
        assert!(!text.contains("detected"), "{text}");

        // Not on air.
        dev.responses.remove("hostapd.get_status:w0");
        outcome(&mut dev, "hostapd.get_status:w0", FetchOutcome::Absent);
        let report = check(vec![dev], &logs);
        fires(&report, CHANNEL, Severity::Warn, &["not on air", &want]);

        // Radar does not explain a 2.4 GHz radio.
        let mut low = ap("ap-one", 2437, 20);
        low.records.push(record("uci.wireless", FetchOutcome::Ok));
        low.responses.insert(
            "uci.wireless".to_string(),
            json!({"values": {"radio0": {".type": "wifi-device", ".anonymous": false,
                "channel": "11"}}}),
        );
        let text = fires(&check(vec![low], &logs), CHANNEL, Severity::Warn, &[]);
        assert!(!text.contains("detected"), "{text}");
    }

    // Rule 25.

    const CONNECT: &str = "hostapd: w0: AP-STA-CONNECTED 02:00:00:00:00:01";

    /// Logs of two APs. The client connects to them in turn, at these times.
    fn turns(times: &[u64]) -> Vec<DeviceLog> {
        let side = |name: &str, first: usize| {
            let entries: Vec<(u64, &str)> = times
                .iter()
                .skip(first)
                .step_by(2)
                .map(|at| (*at, CONNECT))
                .collect();
            log(name, &entries)
        };
        vec![side("ap-one", 0), side("ap-two", 1)]
    }

    fn every(count: u64, step: u64) -> Vec<u64> {
        (0..count).map(|n| NOW - 3 * HOUR + n * step).collect()
    }

    fn two_aps(logs: &[DeviceLog]) -> Report {
        check(vec![ap("ap-one", 2437, 20), ap("ap-two", 2462, 20)], logs)
    }

    #[test]
    fn four_reversals_in_one_hour() {
        // Five roams are four reversals.
        let report = two_aps(&turns(&every(6, QUARTER)));
        let text = fires(
            &report,
            PING_PONG,
            Severity::Warn,
            &[
                &format!("{PHONE}: "),
                "ap-one and ap-two",
                "4 reversals in one hour; threshold: 4",
                "5 roams in that hour",
                "5 roams of this client between these devices in total",
                "look the same",
            ],
        );
        let peak = format!(
            "peak window: {} to {}",
            utc(NOW - 3 * HOUR + QUARTER),
            utc(NOW - 3 * HOUR + 5 * QUARTER)
        );
        assert!(text.contains(&peak), "{text}");
        assert!(reasons(&report, PING_PONG).is_empty(), "{report:#?}");
        quiet(&two_aps(&turns(&every(5, MIN))), PING_PONG);
        // The same roams over more than one hour.
        quiet(&two_aps(&turns(&every(6, QUARTER + 1))), PING_PONG);
    }

    #[test]
    fn a_kick_is_named_only_if_a_daemon_can_do_it() {
        let site = |change: &dyn Fn(&mut DeviceSnapshot)| {
            let mut devices = vec![ap("ap-one", 2437, 20), ap("ap-two", 2462, 20)];
            for device in &mut devices {
                for source in ["uci.dawn", "uci.usteer"] {
                    outcome(device, source, FetchOutcome::Absent);
                }
            }
            change(&mut devices[1]);
            let report = check(devices, &turns(&every(6, QUARTER)));
            let [finding] = of(&report, PING_PONG)[..] else {
                panic!("{report:#?}");
            };
            let text = text(finding);
            let (kick, none) = (
                text.contains("a kick by a steering daemon look the same"),
                text.contains("a kick is not likely"),
            );
            assert_ne!(kick, none, "{text}");
            none
        };
        let set = |device: &mut DeviceSnapshot, source: &str, body: Value| {
            outcome(device, source, FetchOutcome::Ok);
            device.responses.insert(source.to_string(), body);
        };
        let dawn = |device: &mut DeviceSnapshot, kicking: &str| {
            let metric = json!({".type": "metric", ".name": "global", ".anonymous": false,
                "kicking": kicking});
            set(device, "uci.dawn", json!({"values": {"global": metric}}));
            set(device, "dawn.get_network", json!({}));
        };
        assert!(site(&|_| {}));
        assert!(site(&|d| dawn(d, "0")));
        // One of the two devices is enough for a kick.
        assert!(!site(&|d| dawn(d, "3")));
        assert!(!site(&|d| {
            let main = json!({".type": "usteer", ".name": "main", ".anonymous": false});
            set(d, "uci.usteer", json!({"values": {"main": main}}));
            set(d, "usteer.get_clients", json!({}));
        }));
        // Not known.
        assert!(!site(&|d| outcome(d, "uci.dawn", FetchOutcome::Denied)));
    }

    #[test]
    fn a_tour_of_three_aps_is_not_ping_pong() {
        let side = |name: &str, first: u64| {
            let entries: Vec<(u64, &str)> = (first..12)
                .step_by(3)
                .map(|n| (NOW - HOUR + n * MIN, CONNECT))
                .collect();
            log(name, &entries)
        };
        let logs = [side("ap-one", 0), side("ap-two", 1), side("ap-three", 2)];
        let devices = vec![
            ap("ap-one", 2437, 20),
            ap("ap-two", 2462, 20),
            ap("ap-three", 2412, 20),
        ];
        quiet(&check(devices, &logs), PING_PONG);
    }

    #[test]
    fn a_finding_replaces_the_doubt_about_its_logs() {
        let mut logs = turns(&every(6, MIN));
        // A read long before, then a gap.
        let start = NOW - EVENT_WINDOW_MS;
        let old = LogRead::new(&rows(1, &[(start, "cron: a")]), start + MIN, None, Some(0));
        let mut first = advance(None, "ap-one", "c", old.unwrap()).unwrap();
        first.last = None;
        logs[0].batches[0].covers_from_ms = NOW - 3 * HOUR;
        logs[0].batches.insert(0, first);
        let report = two_aps(&logs);
        // The gap is not in the hour of the roams.
        let text = fires(&report, PING_PONG, Severity::Warn, &["4 reversals"]);
        assert!(!text.contains("gap"), "{text}");
        assert!(reasons(&report, PING_PONG).is_empty(), "{report:#?}");
    }

    #[test]
    fn the_peak_hour_is_used() {
        let mut times = every(6, MIN);
        times.extend((0..8).map(|n| NOW - HOUR + n * MIN));
        let report = two_aps(&turns(&times));
        let [finding] = of(&report, PING_PONG)[..] else {
            panic!("{report:#?}");
        };
        let text = text(finding);
        // The return to the first AP at the start of the later run is a roam too.
        assert!(text.contains("\n7 reversals in one hour"), "{text}");
        assert!(text.contains("13 roams of this client"), "{text}");
        assert!(text.contains("8 roams in that hour"), "{text}");
    }

    #[test]
    fn a_gap_makes_it_a_note() {
        // The roams that count are from 1 to 5 minutes after this.
        let start = NOW - 3 * HOUR;
        let third = |from: u64, to: u64| {
            let mut logs = turns(&every(6, MIN));
            logs.push(reads(
                "ap-three",
                &[
                    (1, vec![(NOW - 24 * HOUR, "cron: a")], from),
                    (100, vec![(to, "cron: b")], NOW),
                ],
            ));
            two_aps(&logs)
        };
        for (from, to) in [(0, 6), (2, 3), (0, 2), (4, 9)] {
            let report = third(start + from * MIN, start + to * MIN);
            fires(
                &report,
                PING_PONG,
                Severity::Info,
                &["a log has a gap in the peak window"],
            );
        }
        // Up to the first roam, or from the last one.
        for (from, to) in [(0, 1), (5, 9)] {
            let report = third(start + from * MIN, start + to * MIN);
            let text = fires(&report, PING_PONG, Severity::Warn, &["4 reversals"]);
            assert!(!text.contains("gap"), "{text}");
        }
    }

    #[test]
    fn roams_before_the_window_do_not_count() {
        let start = NOW - EVENT_WINDOW_MS;
        let logs: Vec<DeviceLog> = turns(&every(6, MIN))
            .iter()
            .enumerate()
            .map(|(side, _)| {
                let entries: Vec<(u64, &str)> = (0..6)
                    .skip(side)
                    .step_by(2)
                    .map(|n| (start - 10 * MIN + n * MIN, CONNECT))
                    .collect();
                reads(["ap-one", "ap-two"][side], &[(1, entries, NOW)])
            })
            .collect();
        assert!(of(&two_aps(&logs), PING_PONG).is_empty());
    }

    #[test]
    fn connections_without_an_order() {
        // Two pairs that are 1 s apart.
        let t = NOW - 3 * HOUR;
        let logs = turns(&[t, t + 1000, t + HOUR, t + HOUR + 1000]);
        let report = two_aps(&logs);
        unknown(&report, PING_PONG, &[PHONE]);
        // One pair and one reversal is not enough.
        let one = turns(&[t, t + 1000, t + HOUR, t + HOUR + MIN, t + HOUR + 2 * MIN]);
        let report = two_aps(&one);
        quiet(&report, PING_PONG);
        // One pair and two reversals is.
        let two = turns(&[
            t,
            t + 1000,
            t + HOUR,
            t + HOUR + MIN,
            t + HOUR + 2 * MIN,
            t + HOUR + 3 * MIN,
        ]);
        let report = two_aps(&two);
        unknown(&report, PING_PONG, &[PHONE]);
        // A finding replaces the doubt.
        let mut times = vec![t, t + 1000];
        times.extend((0..8).map(|n| t + HOUR + n * MIN));
        let report = two_aps(&turns(&times));
        assert_eq!(of(&report, PING_PONG).len(), 1);
        assert!(reasons(&report, PING_PONG).is_empty(), "{report:#?}");
    }

    #[test]
    fn ping_pong_needs_two_aps() {
        let logs = turns(&every(6, MIN));
        quiet(&check(vec![ap("ap-one", 2437, 20)], &logs), PING_PONG);
        let router = device("ap-two", "router", &[(WIRELESS, json!({}))]);
        quiet(
            &check(vec![ap("ap-one", 2437, 20), router], &logs),
            PING_PONG,
        );
        // A device with unknown radios can be an AP.
        let mut lone = ap("ap-two", 2462, 20);
        outcome(&mut lone, WIRELESS, FetchOutcome::Denied);
        let report = check(vec![lone], &logs);
        unknown(&report, PING_PONG, &["ap-two: network.wireless.status"]);
        let mut hidden = ap("ap-two", 2462, 20);
        outcome(&mut hidden, WIRELESS, FetchOutcome::Denied);
        let report = check(vec![ap("ap-one", 2437, 20), hidden.clone()], &logs);
        unknown(&report, PING_PONG, &["ap-two: network.wireless.status"]);
        // With two known APs, its log is needed too.
        let report = check(
            vec![ap("ap-one", 2437, 20), ap("ap-three", 2412, 20), hidden],
            &turns(&[]),
        );
        unknown(&report, PING_PONG, &["ap-three: no log"]);
    }

    #[test]
    fn ping_pong_needs_the_logs() {
        unknown(
            &two_aps(&[]),
            PING_PONG,
            &["ap-one: no log is recorded", "ap-two: no log is recorded"],
        );
        // One log: connections without a time are not judged.
        let entries = rows(1, &[(NOW - 2, CONNECT), (NOW - 1, CONNECT)]);
        let read = LogRead::new(&entries, NOW, None, None).unwrap();
        let untimed = DeviceLog {
            name: "ap-one".to_string(),
            batches: vec![advance(None, "ap-one", "c", read).unwrap()],
        };
        let report = two_aps(&[untimed]);
        assert!(
            !reasons(&report, PING_PONG)
                .iter()
                .any(|r| r.contains(PHONE)),
            "{report:#?}"
        );
        unknown(
            &two_aps(&[log("ap-one", &[]), gapped("ap-two", 1, 1)]),
            PING_PONG,
            &["ap-two: the log is complete for 2%"],
        );
    }

    // Rule 36.

    fn link(name: &str, uptime: u64) -> Value {
        json!({"interface": name, "up": true, "uptime": uptime,
            "route": [{"target": "0.0.0.0", "mask": 0}]})
    }

    fn down(name: &str) -> Value {
        json!({"interface": name, "up": false,
            "errors": [{"subsystem": "dhcp", "code": "NO_LEASE"}]})
    }

    /// Reads of a router, 15 minutes apart. Each is the list of its interfaces.
    fn router(lists: &[Value]) -> Vec<Snapshot> {
        let count = lists.len() as u64;
        lists
            .iter()
            .zip(0..count)
            .map(|(list, n)| {
                let mut device = device(
                    "gw",
                    "router",
                    &[
                        (DUMP, json!({ "interface": list })),
                        ("system.info", json!({"uptime": 100_000 + n * 900})),
                        (
                            PING,
                            json!({"code": 0, "stdout":
                                "5 packets transmitted, 5 packets received, 0% packet loss\n\
                                 round-trip min/avg/max = 3.151/3.374/3.601 ms\n"}),
                        ),
                    ],
                );
                device.planned.push(PING.to_string());
                outcome(&mut device, MWAN, FetchOutcome::Absent);
                snapshot(NOW - (count - 1 - n) * QUARTER, vec![device])
            })
            .collect()
    }

    /// Interface `wan` with each uptime in turn. `None`: it is down.
    fn uptimes(values: &[Option<u64>]) -> Vec<Snapshot> {
        let lists: Vec<Value> = values
            .iter()
            .map(|u| json!([u.map_or_else(|| down("wan"), |u| link("wan", u))]))
            .collect();
        router(&lists)
    }

    fn wan(snapshots: &[Snapshot], logs: &[DeviceLog]) -> Report {
        run(snapshots, &[], logs)
    }

    fn healthy() -> Vec<Snapshot> {
        uptimes(&[Some(1000), Some(1900)])
    }

    fn newest_mut(snapshots: &mut [Snapshot]) -> &mut DeviceSnapshot {
        &mut snapshots.last_mut().unwrap().devices[0]
    }

    #[test]
    fn a_healthy_wan_is_quiet() {
        quiet(&wan(&healthy(), &[log("gw", &[])]), WAN);
        unknown(&wan(&healthy(), &[]), WAN, &["gw: no log is recorded"]);
        unknown(
            &wan(&healthy(), &[gapped("gw", 1, 1)]),
            WAN,
            &["gw: the log is complete for 2%"],
        );
    }

    #[test]
    fn only_routers_are_judged() {
        let report = check(vec![ap("ap-one", 2437, 20)], &[]);
        unknown(
            &report,
            WAN,
            &["no device with the role router is recorded"],
        );
    }

    fn unknown_reasons(report: &Report, parts: &[&str]) {
        let all = reasons(report, WAN);
        assert_eq!(all.len(), parts.len(), "{all:?}");
        for (reason, part) in all.iter().zip(parts) {
            assert!(reason.contains(part), "{all:?}");
        }
    }

    #[test]
    fn down_now() {
        let mut unmeasured = uptimes(&[Some(1000), None]);
        for shot in &mut unmeasured {
            shot.devices[0].planned.clear();
        }
        let report = wan(&unmeasured, &[log("gw", &[])]);
        fires(
            &report,
            WAN,
            Severity::Warn,
            &[
                "gw: the WAN interface wan is down",
                "error: dhcp NO_LEASE",
                "1 interruptions",
                "latency and loss are not measured",
            ],
        );
        unknown_reasons(
            &report,
            &["gw: latency and loss are not measured: set ping"],
        );

        let gone = router(&[json!([link("wan", 1000)]), json!([])]);
        fires(
            &wan(&gone, &[]),
            WAN,
            Severity::Warn,
            &["wan is down", "not listed now", "1 reads down"],
        );
        let unrouted = router(&[
            json!([link("wan", 1000)]),
            json!([{"interface": "wan", "up": true, "uptime": 1900,
                "route": [{"target": "0.0.0.0", "mask": 24}]}]),
        ]);
        fires(
            &wan(&unrouted, &[]),
            WAN,
            Severity::Warn,
            &["wan is down", "default route is gone"],
        );
    }

    #[test]
    fn which_interfaces_are_wan() {
        let lan = json!({"interface": "lan", "up": true, "uptime": 5,
            "route": [{"target": "192.0.2.0", "mask": 0}]});
        let report = wan(&router(&[json!([lan])]), &[]);
        unknown(
            &report,
            WAN,
            &["gw: no interface had a default route", "no log"],
        );
        // An IPv6 default route counts.
        let v6 = |up: bool| {
            json!([{"interface": "wan6", "up": up, "uptime": 5,
                "route": [{"target": "::", "mask": 0}]}])
        };
        let report = wan(&router(&[v6(true), v6(false)]), &[]);
        fires(&report, WAN, Severity::Warn, &["wan6 is down"]);
    }

    #[test]
    fn a_finding_replaces_the_doubt_about_the_wan_log() {
        let report = wan(&uptimes(&[Some(1000), None]), &[]);
        assert_eq!(of(&report, WAN).len(), 1);
        assert!(reasons(&report, WAN).is_empty(), "{report:#?}");
    }

    #[test]
    fn the_uptime_of_a_link_that_is_down_is_not_used() {
        let all = router(&[
            json!([link("wan", 1000)]),
            json!([{"interface": "wan", "up": false, "uptime": 5}]),
        ]);
        let logs = [log("gw", &[])];
        fires(
            &wan(&all, &logs),
            WAN,
            Severity::Warn,
            &["0 uptime resets and 1 reads down"],
        );
    }

    #[test]
    fn uptime_resets() {
        let logs = [log("gw", &[])];
        // 900 s later, the uptime must be 1900 s. 120 s less is permitted.
        quiet(&wan(&uptimes(&[Some(1000), Some(1780)]), &logs), WAN);
        fires(
            &wan(&uptimes(&[Some(1000), Some(1779)]), &logs),
            WAN,
            Severity::Info,
            &[
                "wan was interrupted",
                "1 interruptions; threshold: 1 to note, 2 to warn",
                "1 uptime resets and 0 reads down; 0 link losses",
            ],
        );
        fires(
            &wan(&uptimes(&[Some(1000), Some(5), Some(6)]), &logs),
            WAN,
            Severity::Warn,
            &["2 uptime resets"],
        );
        // A reset and a down read add up.
        fires(
            &wan(&uptimes(&[None, Some(1000), Some(5)]), &logs),
            WAN,
            Severity::Warn,
            &["1 uptime resets and 1 reads down"],
        );
        // The device restarted.
        let mut restarted = uptimes(&[Some(1000), Some(5)]);
        newest_mut(&mut restarted).responses["system.info"] = json!({"uptime": 60});
        quiet(&wan(&restarted, &logs), WAN);
    }

    fn lost(times: &[u64]) -> [DeviceLog; 1] {
        let entries: Vec<(u64, &str)> = times
            .iter()
            .map(|at| (*at, "netifd: Interface 'wan' has lost the connection"))
            .collect();
        [log("gw", &entries)]
    }

    #[test]
    fn link_losses() {
        let t = NOW - HOUR;
        let report = wan(&healthy(), &lost(&[t, t + MIN - 1]));
        fires(&report, WAN, Severity::Info, &["1 link losses"]);
        let report = wan(&healthy(), &lost(&[t, t + MIN]));
        fires(&report, WAN, Severity::Warn, &["2 link losses"]);
        // Each line is compared with the line before.
        let report = wan(&healthy(), &lost(&[t, t + MIN - 1, t + 2 * MIN - 2]));
        fires(&report, WAN, Severity::Info, &["1 link losses"]);
        let other = [log("gw", &[(t, "netifd: Interface 'lan' is now down")])];
        quiet(&wan(&healthy(), &other), WAN);
        // The larger count is used, not the sum.
        let report = wan(&uptimes(&[Some(1000), Some(5)]), &lost(&[t]));
        fires(&report, WAN, Severity::Info, &["1 interruptions"]);
        // Lines without a time show one loss at least.
        let line = "netifd: Interface 'wan' is now down";
        let entries = rows(1, &[(t, line), (t + 2 * MIN, line)]);
        let read = LogRead::new(&entries, NOW, None, None).unwrap();
        let untimed = DeviceLog {
            name: "gw".to_string(),
            batches: vec![advance(None, "gw", "c", read).unwrap()],
        };
        fires(
            &wan(&healthy(), &[untimed]),
            WAN,
            Severity::Info,
            &["1 link losses"],
        );
    }

    fn with_mwan(body: Value) -> Vec<Snapshot> {
        let mut all = healthy();
        let device = newest_mut(&mut all);
        device.responses.insert(MWAN.to_string(), body);
        outcome(device, MWAN, FetchOutcome::Ok);
        all
    }

    #[test]
    fn mwan3_status() {
        let logs = [log("gw", &[])];
        let status = |s: &str| with_mwan(json!({"interfaces": {"wan": {"status": s}}}));
        for bad in ["offline", "error"] {
            fires(
                &wan(&status(bad), &logs),
                WAN,
                Severity::Warn,
                &["not online for mwan3", &format!("mwan3 status: {bad}")],
            );
        }
        quiet(&wan(&status("online"), &logs), WAN);
        let other = with_mwan(json!({"interfaces": {"lan": {"status": "offline"}}}));
        quiet(&wan(&other, &logs), WAN);
        for body in [json!({}), json!({"interfaces": []}), json!(7)] {
            unknown(
                &wan(&with_mwan(body), &logs),
                WAN,
                &["mwan3.status: unexpected"],
            );
        }
        let body = json!({"interfaces": {"wan": {}}});
        unknown(
            &wan(&with_mwan(body), &logs),
            WAN,
            &["mwan3 gives no status"],
        );
        for failed in [
            FetchOutcome::Denied,
            FetchOutcome::Failed {
                reason: "timed out".to_string(),
            },
        ] {
            let mut all = healthy();
            outcome(newest_mut(&mut all), MWAN, failed);
            unknown(&wan(&all, &logs), WAN, &["gw: mwan3.status"]);
        }
        let mut all = healthy();
        outcome(newest_mut(&mut all), MWAN, FetchOutcome::Absent);
        quiet(&wan(&all, &logs), WAN);
    }

    #[test]
    fn a_dump_that_is_not_known_is_never_down() {
        let logs = [log("gw", &[])];
        for failed in [
            FetchOutcome::Denied,
            FetchOutcome::Absent,
            FetchOutcome::Failed {
                reason: "timed out".to_string(),
            },
        ] {
            let mut all = healthy();
            outcome(newest_mut(&mut all), DUMP, failed);
            unknown(&wan(&all, &logs), WAN, &[DUMP]);
        }
        for body in [
            json!(null),
            json!({}),
            json!({"interface": 7}),
            json!({"interface": [null]}),
            json!({"interface": [{"up": true}]}),
        ] {
            let mut all = healthy();
            newest_mut(&mut all).responses[DUMP] = body;
            unknown(&wan(&all, &logs), WAN, &["unexpected shape"]);
        }
        for (entry, why) in [
            (json!({"interface": "wan"}), "the state is not reported"),
            (
                json!({"interface": "wan", "up": true, "uptime": 1900}),
                "the state is not reported",
            ),
            (
                json!({"interface": "wan", "up": true,
                    "route": [{"target": "0.0.0.0", "mask": 0}]}),
                "the uptime is not reported",
            ),
        ] {
            let all = router(&[json!([link("wan", 1000)]), json!([entry])]);
            unknown(&wan(&all, &logs), WAN, &[why]);
        }
        // No connection: one reason, and the older reads still count.
        let mut all = uptimes(&[Some(1000), Some(5), Some(6)]);
        let device = newest_mut(&mut all);
        device.connect_error = Some("refused".to_string());
        device.records.clear();
        device.responses.clear();
        let report = wan(&all, &logs);
        fires(&report, WAN, Severity::Info, &["1 uptime resets"]);
        assert_eq!(reasons(&report, WAN), ["gw: no connection: refused"]);
    }

    #[test]
    fn hostile_input_does_not_panic() {
        let bodies = [
            json!(null),
            json!([1]),
            json!(u64::MAX),
            json!({"interface": [{"interface": "wan", "up": true, "uptime": u64::MAX,
                "route": [{"target": "::", "mask": 0}, null], "errors": [null, 1]}]}),
            json!({"interface": [{"interface": "wan", "up": "yes", "uptime": -1,
                "route": {}, "errors": {}}]}),
            json!({"interfaces": {"wan": null}}),
        ];
        let lines = [
            "hostapd: w0: DFS-RADAR-DETECTED freq=18446744073709551615",
            "hostapd: ",
            "netifd: Interface '",
        ];
        for body in bodies {
            let mut all = healthy();
            newest_mut(&mut all).responses[DUMP] = body.clone();
            let device = newest_mut(&mut all);
            for source in [WIRELESS, MWAN] {
                device.responses.insert(source.to_string(), body.clone());
                outcome(device, source, FetchOutcome::Ok);
            }
            let entries: Vec<(u64, &str)> = lines.iter().map(|l| (u64::MAX, *l)).collect();
            let read = LogRead::new(
                &rows(u64::MAX - 3, &entries),
                u64::MAX,
                None,
                Some(i64::MIN),
            );
            let hostile = DeviceLog {
                name: "gw".to_string(),
                batches: vec![advance(None, "gw", "c", read.unwrap()).unwrap()],
            };
            let _ = wan(&all, &[hostile]);
        }
    }

    /// As `router`, but a long uptime grows with each read, so it is not a reset.
    fn uplinks(lists: &[Value]) -> Vec<Snapshot> {
        let mut lists = lists.to_vec();
        for (list, n) in lists.iter_mut().zip(0u64..) {
            for link in list.as_array_mut().unwrap() {
                if let Some(uptime) = link["uptime"].as_u64().filter(|u| *u >= 100_000) {
                    link["uptime"] = json!(uptime + n * 900);
                }
            }
        }
        router(&lists)
    }

    /// An interface on `l3` with a default route to `target`.
    fn uplink(name: &str, l3: &str, target: &str) -> Value {
        json!({"interface": name, "up": true, "uptime": 100_000, "l3_device": l3,
            "route": [{"target": target, "mask": 0}]})
    }

    fn lost_on(name: &str, device: &str) -> Value {
        json!({"interface": name, "up": false, "device": device})
    }

    /// The severity of the finding about `name`, after a read in which all were up.
    fn severity_of(name: &str, before: &Value, now: &Value) -> Severity {
        let report = wan(&uplinks(&[before.clone(), now.clone()]), &[]);
        let start = format!("gw: the WAN interface {name} ");
        let found = of(&report, WAN);
        let finding = found.iter().find(|f| f.summary().starts_with(&start));
        finding.unwrap_or_else(|| panic!("{report:#?}")).severity()
    }

    fn two() -> Value {
        json!([
            uplink("wan", "eth1", "0.0.0.0"),
            uplink("wwan", "wlan0", "0.0.0.0")
        ])
    }

    #[test]
    fn a_backup_that_takes_over_makes_it_a_note() {
        let backup = uplink("wwan", "wlan0", "0.0.0.0");
        for lost in [
            json!([lost_on("wan", "eth1"), backup]),
            json!([backup]),
            // The device of `wan` is known from the read before.
            json!([{"interface": "wan", "up": false}, backup]),
            json!([{"interface": "wan", "up": true, "uptime": 100_000, "l3_device": "eth1",
                "route": []}, backup]),
        ] {
            let report = wan(&uplinks(&[two(), lost]), &[]);
            fires(
                &report,
                WAN,
                Severity::Info,
                &["wan is down", "wwan is up and has the default route"],
            );
        }
        // Both are down.
        let both = json!([lost_on("wan", "eth1"), lost_on("wwan", "wlan0")]);
        assert_eq!(severity_of("wan", &two(), &both), Severity::Warn);
        assert_eq!(severity_of("wwan", &two(), &both), Severity::Warn);
        // The backup is not up, or its state is not known.
        let mut unsure = uplink("wwan", "wlan0", "0.0.0.0");
        unsure["up"] = Value::Null;
        let now = json!([lost_on("wan", "eth1"), unsure]);
        assert_eq!(severity_of("wan", &two(), &now), Severity::Warn);
    }

    #[test]
    fn the_same_device_is_the_same_uplink() {
        let before = json!([
            uplink("wan", "eth1", "0.0.0.0"),
            uplink("wan6", "eth1", "::")
        ]);
        let wan6 = uplink("wan6", "eth1", "0.0.0.0");
        let now = json!([lost_on("wan", "eth1"), wan6]);
        assert_eq!(severity_of("wan", &before, &now), Severity::Warn);
        // Not listed now: the device of the last read that had it.
        assert_eq!(severity_of("wan", &before, &json!([wan6])), Severity::Warn);
        // `device` is used when `l3_device` is not reported.
        let mut other = uplink("wwan", "eth1", "0.0.0.0");
        other.as_object_mut().unwrap().remove("l3_device");
        other["device"] = json!("eth1");
        let now = json!([lost_on("wan", "eth1"), other]);
        assert_eq!(severity_of("wan", &two(), &now), Severity::Warn);
        // `l3_device` goes before `device`.
        let mut other = uplink("wwan", "eth1", "0.0.0.0");
        other["device"] = json!("wlan0");
        let now = json!([lost_on("wan", "eth1"), other]);
        assert_eq!(severity_of("wan", &two(), &now), Severity::Warn);
    }

    #[test]
    fn an_uplink_without_a_device_name_does_not_excuse() {
        let nameless = |mut link: Value| {
            link.as_object_mut().unwrap().remove("l3_device");
            link
        };
        let backup = uplink("wwan", "wlan0", "0.0.0.0");
        let before = json!([nameless(uplink("wan", "eth1", "0.0.0.0")), backup]);
        let now = json!([{"interface": "wan", "up": false}, backup]);
        assert_eq!(severity_of("wan", &before, &now), Severity::Warn);
        let now = json!([lost_on("wan", "eth1"), nameless(backup)]);
        assert_eq!(severity_of("wan", &two(), &now), Severity::Warn);
    }

    #[test]
    fn an_ipv6_route_does_not_replace_an_ipv4_route() {
        let v6 = uplink("wwan", "wlan0", "::");
        let before = json!([uplink("wan", "eth1", "0.0.0.0"), v6]);
        let now = json!([lost_on("wan", "eth1"), v6]);
        assert_eq!(severity_of("wan", &before, &now), Severity::Warn);
        // A lost IPv6 route can be replaced by an IPv6 route.
        let before = json!([uplink("wan6", "eth1", "::"), v6]);
        let now = json!([lost_on("wan6", "eth1"), v6]);
        assert_eq!(severity_of("wan6", &before, &now), Severity::Info);
    }

    #[test]
    fn interruptions_are_a_note_only_with_another_route() {
        let up = |uptime: u64| {
            let mut link = uplink("wan", "eth1", "0.0.0.0");
            link["uptime"] = json!(uptime);
            link
        };
        let backup = uplink("wwan", "wlan0", "0.0.0.0");
        let report = wan(
            &uplinks(&[
                json!([up(1000), backup]),
                json!([up(5), backup]),
                json!([up(6), backup]),
            ]),
            &[],
        );
        fires(
            &report,
            WAN,
            Severity::Info,
            &["2 uptime resets", "wwan is up and has the default route"],
        );
        // A note that was a note before needs no more evidence.
        let report = wan(
            &uplinks(&[json!([up(1000), backup]), json!([up(5), backup])]),
            &[],
        );
        let text = fires(&report, WAN, Severity::Info, &["1 uptime resets"]);
        assert!(!text.contains("wwan"), "{text}");
    }

    #[test]
    fn mwan3_decides_which_backup_counts() {
        let status = |wan_status: &str, other: &str, now: Value| {
            let mut all = uplinks(&[two(), now]);
            let device = newest_mut(&mut all);
            device.responses.insert(
                MWAN.to_string(),
                json!({"interfaces":
                    {"wan": {"status": wan_status}, "wwan": {"status": other}}}),
            );
            outcome(device, MWAN, FetchOutcome::Ok);
            wan(&all, &[])
        };
        fires(
            &status("offline", "online", two()),
            WAN,
            Severity::Info,
            &[
                "not online for mwan3",
                "wwan is up and has the default route",
            ],
        );
        for bad in ["offline", "error"] {
            let report = status("offline", bad, two());
            let found = of(&report, WAN);
            assert_eq!(found.len(), 2, "{report:#?}");
            assert!(
                found.iter().all(|f| f.severity() == Severity::Warn),
                "{report:#?}"
            );
            // The backup is offline for mwan3, so it does not excuse a lost link.
            let now = json!([lost_on("wan", "eth1"), uplink("wwan", "wlan0", "0.0.0.0")]);
            let report = status("online", bad, now);
            assert!(
                of(&report, WAN)
                    .iter()
                    .all(|f| f.severity() == Severity::Warn),
                "{report:#?}"
            );
        }
    }

    /// Findings of `rule` with one limit from the config.
    fn with_limit(
        site: &[Snapshot],
        logs: &[DeviceLog],
        rule: &str,
        key: &str,
        value: f64,
    ) -> Vec<Finding> {
        let limits = Thresholds::new(&BTreeMap::from([(key.to_string(), value)])).unwrap();
        let mut findings = run_with(site, &[], logs, &limits, &Default::default()).findings;
        findings.retain(|f| f.rule() == rule);
        findings
    }

    #[test]
    fn the_ping_pong_limit_from_the_config_is_used() {
        let site = [snapshot(
            NOW,
            vec![ap("ap-one", 2437, 20), ap("ap-two", 2462, 20)],
        )];
        // Five reversals.
        let logs = turns(&every(7, MIN));
        let found = |limit| with_limit(&site, &logs, PING_PONG, "roam_ping_pong_count", limit);
        let five = found(5.0);
        assert!(
            five[0].falsifier().contains("fewer than 5 reversals"),
            "{five:?}"
        );
        assert!(found(6.0).is_empty());
    }

    const APPLE: &str = "wifi4|probe:0,1,45,htcap:006f|assoc:0,1,48,45,127,191,221(0017f2,10),\
                         221(0050f2,2),htcap:006f,htagg:1b,htmcs:0000ffff,vhtcap:0f817076";
    const ONE_STREAM: &str = "wifi4|probe:0,1,45,htcap:812c|assoc:0,1,48,45,127,221(0017f2,10),\
                              221(0050f2,2),htcap:812c,htagg:1e,htmcs:000000ff,txpow:1100";
    const STILL: [i64; 2] = [-60, -62];
    const WALKING: [i64; 2] = [-45, -75];

    fn owner(moving: &[&str], settled: &[&str]) -> Owner {
        let macs = |list: &[&str]| list.iter().map(|m| Mac::parse(m).unwrap()).collect();
        Owner {
            moving: macs(moving),
            settled: macs(settled),
        }
    }

    /// A read each quarter of an hour, one for each signal in `levels`.
    fn with_signals(
        mac: &str,
        signature: Option<&str>,
        levels: &[i64],
        logs: &[DeviceLog],
        owner: &Owner,
    ) -> Report {
        let site: Vec<Snapshot> = (0u64..)
            .zip(levels)
            .map(|(n, level)| {
                let mut one = ap("ap-one", 2437, 20);
                for (source, body) in [
                    (
                        "iwinfo.assoclist:w0",
                        json!({"results": [{"mac": mac, "signal": level}]}),
                    ),
                    (
                        "hostapd.get_clients:w0",
                        json!({"clients": {mac: {"signature": signature}}}),
                    ),
                ] {
                    one.responses.insert(source.to_string(), body);
                    one.records.push(record(source, FetchOutcome::Ok));
                }
                snapshot(
                    NOW - (levels.len() as u64 - 1 - n) * QUARTER,
                    vec![one, ap("ap-two", 2462, 20)],
                )
            })
            .collect();
        run_with(&site, &[], logs, &Thresholds::default(), owner)
    }

    /// The logs of `turns` with another client.
    fn turns_of(mac: &str, times: &[u64]) -> Vec<DeviceLog> {
        let mut logs = turns(times);
        for entry in logs.iter_mut().flat_map(|l| &mut l.batches[0].entries) {
            entry.msg = entry.msg.replace(PHONE, mac);
        }
        logs
    }

    #[test]
    fn a_client_that_moves_is_expected_to_roam() {
        // Visits of 10 minutes, and visits of one minute.
        let (long, short) = (turns(&every(6, 10 * MIN)), turns(&every(6, MIN)));
        let hint = "changed by 30 dB (p10 to p90), so it probably moves";
        let none = Owner::default();
        let check = |levels: &[i64], logs: &[DeviceLog], owner: &Owner| {
            with_signals(PHONE, None, &levels.repeat(6), logs, owner)
        };

        // Not listed, and it stays in its place.
        for (logs, count) in [(&long, "at most 0"), (&short, "at most 4")] {
            let report = check(&STILL, logs, &none);
            let text = fires(&report, PING_PONG, Severity::Warn, &[count]);
            assert!(!text.contains("probably moves"), "{text}");
            assert!(report.moving.is_empty());
        }
        // Its signal shows that it moves. That explains only the long visits.
        let report = check(&WALKING, &long, &none);
        fires(
            &report,
            PING_PONG,
            Severity::Info,
            &[hint, "moving_clients"],
        );
        let report = check(&WALKING, &short, &none);
        fires(&report, PING_PONG, Severity::Warn, &[hint, "at most 4"]);
        // The owner knows better.
        let report = check(&WALKING, &long, &owner(&[], &[PHONE]));
        let text = fires(&report, PING_PONG, Severity::Warn, &["4 reversals"]);
        assert!(!text.contains("probably"), "{text}");

        // Listed.
        for levels in [STILL, WALKING] {
            let report = check(&levels, &long, &owner(&[PHONE], &[]));
            quiet(&report, PING_PONG);
            let why = report.moving.values().next().expect("the reason");
            assert_eq!(why, "moving_clients in the config has it");
            let report = check(&levels, &short, &owner(&[PHONE], &[]));
            let text = fires(
                &report,
                PING_PONG,
                Severity::Info,
                &["expected to move: moving_clients", "4 reversals"],
            );
            assert!(!text.contains("probably"), "{text}");
        }
        // Another client in the list changes nothing.
        let report = check(&STILL, &long, &owner(&["02:00:00:00:00:77"], &[]));
        fires(&report, PING_PONG, Severity::Warn, &["4 reversals"]);
        // A client that does not go back and forth is not named.
        let calm = check(&STILL, &turns(&every(2, HOUR)), &owner(&[PHONE], &[]));
        assert!(calm.moving.is_empty());
    }

    #[test]
    fn apple_devices_that_move_are_found() {
        // The second one has a vendor in its MAC, so it is not private.
        let vendor = "00:11:22:33:44:55";
        let why = |mac: &str, signature: Option<&str>, levels: &[i64], owner: &Owner| {
            let logs = turns_of(mac, &every(6, 10 * MIN));
            let report = with_signals(mac, signature, &levels.repeat(6), &logs, owner);
            let expected = !report.moving.is_empty();
            assert_eq!(of(&report, PING_PONG).is_empty(), expected, "{report:#?}");
            report.moving.into_values().next()
        };
        let none = Owner::default();
        let moved =
            "an Apple device, and its signal at ap-one radio0 changed by 30 dB (p10 to p90)";
        // A phone, a tablet or a laptop that moves, and one that stays.
        for mac in [PHONE, vendor] {
            assert_eq!(
                why(mac, Some(APPLE), &WALKING, &none).as_deref(),
                Some(moved)
            );
            assert_eq!(why(mac, Some(APPLE), &STILL, &none), None);
        }
        // One read fewer than needed.
        let few = &WALKING.repeat(6)[1..];
        let logs = turns(&every(6, 10 * MIN));
        let report = with_signals(PHONE, Some(APPLE), few, &logs, &none);
        fires(&report, PING_PONG, Severity::Warn, &["4 reversals"]);
        assert!(report.moving.is_empty());
        // A watch, also when it is not moved now. A speaker has the same signature.
        let watch = why(PHONE, Some(ONE_STREAM), &STILL, &none).expect("a watch");
        assert!(watch.contains("Apple Watch"), "{watch}");
        assert_eq!(why(vendor, Some(ONE_STREAM), &STILL, &none), None);
        // Another vendor, a probe of Apple only, and no signature.
        let other = APPLE.replace("0017f2", "00904c");
        let probe = "wifi4|probe:0,221(0017f2,10),htmcs:000000ff|assoc:0,1,htmcs:000000ff";
        for signature in [Some(other.as_str()), Some(probe), Some(""), None] {
            assert_eq!(
                why(PHONE, signature, &WALKING, &none),
                None,
                "{signature:?}"
            );
        }
        // The owner knows better.
        let settled = owner(&[], &[PHONE]);
        assert_eq!(why(PHONE, Some(APPLE), &WALKING, &settled), None);
        assert_eq!(why(PHONE, Some(ONE_STREAM), &STILL, &settled), None);
    }
}
