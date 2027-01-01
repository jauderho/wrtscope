//! Rule 26: fire, quiet, INDET, exact boundaries, and the two lines that give a signal level.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::check::{Report, Severity, run};
    use wrtscope::events::{DeviceLog, Event, LogRead, View, advance, parse, roams};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::types::{IfName, Mac};

    const RULE: &str = "roaming.client_roam_sticky_or_degraded";
    /// 2026-01-08T00:00:00Z.
    const NOW: u64 = 1_767_830_400_000;
    const DAY: u64 = 86_400_000;
    const PHONE: &str = "02:00:00:00:00:01";
    const BSSIDS: [&str; 2] = ["020000000010", "020000000020"];
    const NAMES: [&str; 2] = ["ap-one", "ap-two"];
    const CLIENT: &str = "as the client hears the APs";
    const AP: &str = "as the APs hear the client";

    fn mac(text: &str) -> Mac {
        Mac::parse(text).unwrap()
    }

    /// A report of 26 bytes. The level is `rcpi / 2 - 110` dBm.
    fn report_hex(rcpi: u8, bssid: &str) -> String {
        format!("7c95{}2e0008{rcpi:02x}ff{bssid}0000000000", "0".repeat(16))
    }

    fn beacon(mode: &str, hex: &str) -> String {
        format!("hostapd: w0: BEACON-RESP-RX {PHONE} 52 {mode} {hex}")
    }

    fn usteer(node: &str, signal: &str) -> String {
        format!(
            "usteer: usteer event=assoc_req_accept node={node} sta={PHONE} signal={signal} load=1"
        )
    }

    fn heard(msg: &str) -> Option<(String, f64, View)> {
        match parse(msg)? {
            Event::Heard {
                ifname,
                mac: client,
                dbm,
                view,
            } => {
                assert_eq!(client, mac(PHONE));
                Some((ifname.to_string(), dbm, view))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn beacon_reports() {
        let client = View::Client {
            bssid: mac("02:00:00:00:00:10"),
        };
        let real = beacon("00", "7c95ffd9040b000000002e000850ff0200000000100000000000");
        assert_eq!(heard(&real), Some(("w0".to_string(), -70.0, client)));
        let level = |rcpi| heard(&beacon("00", &report_hex(rcpi, BSSIDS[0]))).map(|h| h.1);
        assert_eq!(level(0), Some(-110.0));
        assert_eq!(level(63), Some(-78.5));
        assert_eq!(level(219), Some(-0.5));
        assert_eq!(level(220), None);
        assert_eq!(level(255), None);
        let good = report_hex(80, BSSIDS[0]);
        assert_eq!(good.len(), 52);
        assert!(heard(&beacon("00", &format!("{good}0102"))).is_some());
        for bad in [
            beacon("00", &good[..51]),
            beacon("04", &good),
            beacon("00", ""),
            beacon("00", &format!("{}g", &good[..51])),
            beacon("00", &format!("{}é", &good[..50])),
            beacon("00", &format!("{good}zz")),
            format!("hostapd: w0: BEACON-RESP-RX nobody 52 00 {good}"),
            format!("hostapd: w/0: BEACON-RESP-RX {PHONE} 52 00 {good}"),
            "hostapd: w0: BEACON-RESP-RX".to_string(),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
    }

    #[test]
    fn usteer_lines() {
        let at = |signal| heard(&usteer("hostapd.wl1-ap0", signal));
        assert_eq!(at("-71"), Some(("wl1-ap0".to_string(), -71.0, View::Ap)));
        assert_eq!(at("-110").map(|h| h.1), Some(-110.0));
        assert_eq!(at("-1").map(|h| h.1), Some(-1.0));
        // A line of the real daemon on 25.12.7.
        let real = "usteer: usteer event=probe_req_accept node=hostapd.w0 \
                    sta=02:00:00:00:00:01 signal=-60";
        assert_eq!(heard(real), Some(("w0".to_string(), -60.0, View::Ap)));
        for signal in ["-111", "0", "255", "", "x", "-99999999999"] {
            assert_eq!(at(signal), None, "{signal}");
        }
        for bad in [
            usteer("192.0.2.3#hostapd.wl1-ap0", "-71"),
            usteer("hostapd.", "-71"),
            format!("usteer: usteer event=x node=hostapd.w0 sta={PHONE} remote_signal=-71"),
            "usteer: usteer event=x node=hostapd.w0 sta=nobody signal=-71".to_string(),
            format!("usteer: usteer event=x sta={PHONE} signal=-71"),
            format!("other: usteer event=x node=hostapd.w0 sta={PHONE} signal=-71"),
            "usteer: ".to_string(),
        ] {
            assert_eq!(parse(&bad), None, "{bad}");
        }
    }

    fn log(name: &str, mut entries: Vec<(u64, String)>, from: u64) -> DeviceLog {
        entries.push((from, "cron: start".to_string()));
        entries.sort_by_key(|e| e.0);
        let rows: Vec<Value> = entries
            .iter()
            .zip(1u64..)
            .map(|((at, msg), id)| json!({"id": id, "time": at, "priority": 30, "msg": msg}))
            .collect();
        let read = LogRead::new(&json!({ "log": rows }), NOW, None, Some(0)).unwrap();
        DeviceLog {
            name: name.to_string(),
            batches: vec![advance(None, name, "c", read).unwrap()],
        }
    }

    fn device(name: &str, replies: &[(&str, Value)]) -> DeviceSnapshot {
        let responses: Map<String, Value> = replies
            .iter()
            .map(|(source, body)| ((*source).to_string(), body.clone()))
            .collect();
        let records = responses
            .keys()
            .map(|source| FetchRecord {
                source: source.clone(),
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            })
            .collect();
        DeviceSnapshot {
            name: name.to_string(),
            id: None,
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records,
            responses,
        }
    }

    fn ap(index: usize) -> DeviceSnapshot {
        device(
            NAMES[index],
            &[
                (
                    "network.wireless.status",
                    json!({"radio0": {"interfaces":
                        [{"ifname": "w0", "config": {"mode": "ap", "ssid": "net-a"}}]}}),
                ),
                (
                    "hostapd.get_status:w0",
                    json!({"status": "ENABLED", "freq": 2437, "channel": 6}),
                ),
                ("iwinfo.info:w0", json!({"bssid": BSSIDS[index]})),
            ],
        )
    }

    fn check_with(devices: Vec<DeviceSnapshot>, logs: &[DeviceLog]) -> Report {
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "s".to_string(),
            taken_ms: NOW,
            devices,
        };
        run(&[snapshot], &[], logs)
    }

    fn check(logs: &[DeviceLog]) -> Report {
        check_with(vec![ap(0), ap(1)], logs)
    }

    fn roam_at(index: usize) -> u64 {
        NOW - DAY / 2 + index as u64 * 600_000
    }

    /// A level: milliseconds from the roam, and dBm.
    type Level = (i64, f64);

    #[derive(Default, Clone)]
    struct Roam {
        client: (Vec<Level>, Vec<Level>),
        ap: (Vec<Level>, Vec<Level>),
    }

    fn client(before: f64, after: f64) -> Roam {
        Roam {
            client: (vec![(-5000, before)], vec![(5000, after)]),
            ..Roam::default()
        }
    }

    fn by_ap(before: f64, after: f64) -> Roam {
        Roam {
            ap: (vec![(-5000, before)], vec![(5000, after)]),
            ..Roam::default()
        }
    }

    /// The phone goes from one AP to the other and back, one time for each item. Client
    /// reports are all in the log of the first AP. An AP logs the level that it hears.
    fn site(list: &[Roam]) -> [DeviceLog; 2] {
        let connect = format!("hostapd: w0: AP-STA-CONNECTED {PHONE}");
        let mut lines: [Vec<(u64, String)>; 2] = Default::default();
        lines[0].push((roam_at(0) - 600_000, connect.clone()));
        for (index, roam) in list.iter().enumerate() {
            let at = roam_at(index);
            let (from, to) = (index % 2, (index + 1) % 2);
            lines[to].push((at, connect.clone()));
            for (device, levels) in [(from, &roam.client.0), (to, &roam.client.1)] {
                for (offset, dbm) in levels {
                    let rcpi = ((dbm + 110.0) * 2.0) as u8;
                    let line = beacon("00", &report_hex(rcpi, BSSIDS[device]));
                    lines[0].push((at.checked_add_signed(*offset).unwrap(), line));
                }
            }
            for (device, levels) in [(from, &roam.ap.0), (to, &roam.ap.1)] {
                for (offset, dbm) in levels {
                    let line = usteer("hostapd.w0", &dbm.to_string());
                    lines[device].push((at.checked_add_signed(*offset).unwrap(), line));
                }
            }
        }
        let [one, two] = lines;
        [
            log(NAMES[0], one, NOW - 2 * DAY),
            log(NAMES[1], two, NOW - 2 * DAY),
        ]
    }

    fn of(list: &[Roam]) -> Report {
        check(&site(list))
    }

    fn reasons(report: &Report) -> Vec<&str> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == RULE)
            .map(|i| i.reason.as_str())
            .collect()
    }

    fn found(report: &Report) -> Vec<String> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == RULE)
            .map(|f| {
                assert_eq!(f.severity(), Severity::Info);
                format!("{}\n{}", f.summary(), f.evidence().join("\n"))
            })
            .collect()
    }

    fn fires(report: &Report, parts: &[&str]) {
        let [text] = &found(report)[..] else {
            panic!("{report:#?}");
        };
        for part in parts {
            assert!(text.contains(part), "{part:?} not in {text}");
        }
        assert!(reasons(report).is_empty(), "{report:#?}");
    }

    fn quiet(report: &Report) {
        assert!(found(report).is_empty(), "{report:#?}");
        assert!(reasons(report).is_empty(), "{report:#?}");
    }

    fn unknown(report: &Report, parts: &[&str]) {
        assert!(found(report).is_empty(), "{report:#?}");
        let all = reasons(report);
        assert_eq!(all.len(), 1, "{all:?}");
        for part in parts {
            assert!(all[0].contains(part), "{part:?} not in {all:?}");
        }
    }

    #[test]
    fn the_signal_says_why_a_client_goes_back_and_forth() {
        // Six roams in one hour.
        let text = |list: &[Roam]| {
            let report = of(list);
            let mut found = report
                .findings
                .iter()
                .filter(|f| f.rule() == "roaming.client_ping_pong");
            let finding = found.next().expect("a finding");
            assert!(found.next().is_none());
            assert_eq!(finding.severity(), Severity::Warn);
            finding.evidence().join("\n")
        };
        let has = |list: &[Roam], parts: &[&str]| {
            let text = text(list);
            for part in parts {
                assert!(text.contains(part), "{part:?} not in {text}");
            }
            assert!(!text.contains("is not known"), "{text}");
        };
        let (weak, strong, mixed) = (
            client(-70.0, -74.0),
            client(-69.5, -60.0),
            client(-60.0, -75.0),
        );
        has(
            &vec![weak.clone(); 6],
            &[
                "-70 dBm from the AP it left, -74 dBm from the AP it joined, as the client hears",
                "in 6 of 6 roams with a signal, and both are higher in 0",
                "a hole in the coverage between them is likely",
                "a kick by a steering daemon is not excluded",
            ],
        );
        has(
            &vec![strong.clone(); 6],
            &["higher in 6", "too much overlap is likely"],
        );
        has(
            &vec![mixed.clone(); 6],
            &["in 0 of 6", "higher in 0", "does not show one cause"],
        );
        // Half is not most.
        let half = [&weak, &weak, &weak, &strong, &strong, &strong].map(Clone::clone);
        has(
            &half,
            &["in 3 of 6", "higher in 3", "does not show one cause"],
        );
        let most = [&weak, &weak, &weak, &weak, &strong, &strong].map(Clone::clone);
        has(&most, &["in 4 of 6", "a hole in the coverage"]);
        // The view of the client is used first.
        has(
            &vec![by_ap(-75.0, -75.0); 6],
            &["as the APs hear the client", "a hole"],
        );
        let both = Roam {
            ap: by_ap(-50.0, -50.0).ap,
            ..weak.clone()
        };
        has(&vec![both; 6], &["as the client hears the APs", "a hole"]);
        // Two roams with a signal are too few.
        let none = Roam::default();
        let few = [&weak, &weak, &none, &none, &none, &none].map(Clone::clone);
        for list in [&few[..], &vec![none.clone(); 6]] {
            let text = text(list);
            assert!(text.contains("the signal at a roam is not known"), "{text}");
            assert!(!text.contains("median"), "{text}");
        }
    }

    #[test]
    fn a_roam_names_both_interfaces() {
        let join = |ifname: &str| format!("hostapd: {ifname}: AP-STA-CONNECTED {PHONE}");
        let logs = [
            log(
                "a",
                vec![(NOW - 30_000, join("a0")), (NOW - 20_000, join("a1"))],
                NOW - DAY,
            ),
            log("b", vec![(NOW - 10_000, join("b0"))], NOW - DAY),
        ];
        let all = roams(&logs.map(|log| log.parsed(0)));
        let [chain] = &all[&mac(PHONE)].chains[..] else {
            panic!("{all:?}");
        };
        let [roam] = &chain[..] else {
            panic!("{chain:?}");
        };
        let name = |n| IfName::parse(n).unwrap();
        assert_eq!(
            (&roam.from_ifname, &roam.to_ifname),
            (&name("a1"), &name("b0"))
        );
    }

    #[test]
    fn sticky_at_the_limit() {
        for (build, view) in [(client as fn(f64, f64) -> Roam, CLIENT), (by_ap, AP)] {
            fires(
                &of(&vec![build(-78.0, -60.0); 3]),
                &[
                    PHONE,
                    "condition: sticky\n",
                    "median signal before a roam: -78 dBm",
                    "0 of 3 roams (0%)",
                    "3 of 3 roams have a signal",
                    view,
                    "roam window: ",
                    "look the same",
                ],
            );
            quiet(&of(&vec![build(-77.0, -60.0); 3]));
        }
        quiet(&of(&vec![client(-77.5, -60.0); 3]));
        // The median, not the worst.
        quiet(&of(&[
            client(-90.0, -60.0),
            client(-70.0, -60.0),
            client(-70.0, -60.0),
        ]));
    }

    #[test]
    fn degraded_at_the_limits() {
        let (bad, good) = (client(-60.0, -65.0), client(-60.0, -64.5));
        let list = |b: usize, g: usize| [vec![bad.clone(); b], vec![good.clone(); g]].concat();
        fires(
            &of(&list(3, 2)),
            &["condition: degraded\n", "3 of 5 roams (60%) are 5 dB"],
        );
        quiet(&of(&list(3, 3)));
        quiet(&of(&list(2, 1)));
        quiet(&of(&list(0, 3)));
        fires(
            &of(&vec![client(-80.0, -90.0); 3]),
            &["condition: sticky and degraded"],
        );
    }

    #[test]
    fn three_pairs_are_needed() {
        unknown(
            &of(&vec![client(-90.0, -60.0); 2]),
            &[
                "2 roams, but no client has 3",
                "2 as the client hears the APs, 0 as the APs hear it",
            ],
        );
        // A roam without a level counts as a roam, not as a pair.
        let mut list = vec![client(-90.0, -60.0); 3];
        list.push(Roam::default());
        fires(&of(&list), &["3 of 4 roams have a signal"]);
    }

    /// Three roams that are sticky when both given levels count.
    fn timed(before: &[Level], after: &[Level]) -> Report {
        let roam = Roam {
            client: (before.to_vec(), after.to_vec()),
            ..Roam::default()
        };
        of(&vec![roam; 3])
    }

    #[test]
    fn how_near_a_level_must_be() {
        let none = "no client has 3";
        fires(&timed(&[(-30_000, -80.0)], &[(30_000, -60.0)]), &[]);
        fires(&timed(&[(0, -80.0)], &[(-30_000, -60.0)]), &[]);
        unknown(&timed(&[(-30_001, -80.0)], &[(0, -60.0)]), &[none]);
        unknown(&timed(&[(1, -80.0)], &[(0, -60.0)]), &[none]);
        unknown(&timed(&[(0, -80.0)], &[(30_001, -60.0)]), &[none]);
        unknown(&timed(&[(0, -80.0)], &[(-30_001, -60.0)]), &[none]);
        // The newest before the roam.
        fires(
            &timed(&[(-20_000, -60.0), (-1000, -80.0)], &[(0, -60.0)]),
            &[],
        );
        quiet(&timed(&[(-20_000, -80.0), (-1000, -60.0)], &[(0, -60.0)]));
        // The nearest after it, and at the same distance the later one.
        fires(
            &timed(&[(-1000, -60.0)], &[(-2000, -70.0), (10_000, -60.0)]),
            &["condition: degraded"],
        );
        fires(
            &timed(&[(-1000, -60.0)], &[(-2000, -60.0), (2000, -70.0)]),
            &["condition: degraded"],
        );
    }

    #[test]
    fn the_views_are_not_mixed() {
        let both = |c: (f64, f64), a: (f64, f64)| Roam {
            ap: by_ap(a.0, a.1).ap,
            ..client(c.0, c.1)
        };
        // Three client pairs: the AP view is not used.
        quiet(&of(&vec![both((-60.0, -60.0), (-90.0, -99.0)); 3]));
        fires(
            &of(&vec![both((-80.0, -60.0), (-60.0, -60.0)); 3]),
            &[CLIENT, "-80 dBm"],
        );
        // Two client pairs: the AP view decides.
        let mut list = vec![both((-90.0, -99.0), (-80.0, -60.0)); 2];
        list.push(by_ap(-80.0, -60.0));
        fires(&of(&list), &[AP, "-80 dBm", "0 of 3 roams"]);
        // Half of each pair in each view gives no pair.
        let half = Roam {
            client: (vec![(-5000, -90.0)], Vec::new()),
            ap: (Vec::new(), vec![(5000, -99.0)]),
        };
        unknown(&of(&vec![half; 3]), &["0 as the client", "0 as the APs"]);
    }

    #[test]
    fn a_bssid_that_is_not_known_has_no_client_pair() {
        let logs = site(&vec![client(-80.0, -60.0); 3]);
        let mut second = ap(1);
        second.responses.shift_remove("iwinfo.info:w0");
        second.records.retain(|r| r.source != "iwinfo.info:w0");
        unknown(
            &check_with(vec![ap(0), second], &logs),
            &["no client has 3", "0 as the client"],
        );
    }

    #[test]
    fn one_ap_is_silent() {
        let logs = site(&vec![client(-80.0, -60.0); 3]);
        quiet(&check_with(vec![ap(0)], &logs));
        quiet(&check_with(vec![ap(0)], &[]));
        let report = check_with(vec![ap(0), device(NAMES[1], &[])], &logs);
        unknown(&report, &["ap-two: network.wireless.status"]);
    }

    #[test]
    fn no_level_in_any_log() {
        for report in [check(&[]), of(&vec![Roam::default(); 3])] {
            unknown(
                &report,
                &[
                    "DAWN with 802.11k beacon reports",
                    "usteer with event_log_types",
                    "Do not install one only for this",
                ],
            );
        }
    }

    #[test]
    fn levels_without_a_roam_need_complete_logs() {
        let line = vec![(NOW - 1000, usteer("hostapd.w0", "-80"))];
        let complete = |name, lines| log(name, lines, NOW - 2 * DAY);
        quiet(&check(&[
            complete(NAMES[0], line.clone()),
            complete(NAMES[1], Vec::new()),
        ]));
        unknown(
            &check(&[complete(NAMES[0], line.clone())]),
            &["ap-two: no log is recorded"],
        );
        unknown(
            &check(&[
                complete(NAMES[0], line),
                log(NAMES[1], Vec::new(), NOW - DAY / 2),
            ]),
            &["ap-two: the log is complete for 50%"],
        );
    }

    #[test]
    fn no_snapshot_and_no_device() {
        unknown(&run(&[], &[], &[]), &["no snapshot is recorded"]);
        unknown(&check_with(Vec::new(), &[]), &["has no device"]);
    }
}
