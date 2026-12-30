//! Rule `capacity.neighbor_cci_strong`: it fires, it stays quiet, each INDET, and each boundary.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use wrtscope::check::{Finding, Report, Severity, run, run_with};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::thresholds::Thresholds;
    use wrtscope::types::Mac;

    const RULE: &str = "capacity.neighbor_cci_strong";
    const T0: u64 = 1_768_046_400_000;
    const QUARTER: u64 = 900_000;
    const DAY: u64 = 24 * 3_600_000;
    /// Parts of 900 000 ms that are 1% of an interval.
    const PERCENT: u64 = 9000;
    const HOSTAPD: &str = "hostapd.get_status:w0";
    const INFO: &str = "iwinfo.info:w0";
    const SCAN: &str = "iwinfo.scan:w0";
    const FREQLIST: &str = "iwinfo.freqlist:w0";
    const STATUS: &str = "network.wireless.status";

    fn mac(number: u64) -> String {
        // Octets 2 to 5 differ, so two numbers are never one transmitter.
        format!("02:00:00:{number:02x}:00:{number:02x}")
    }

    fn put(device: &mut DeviceSnapshot, source: &str, body: Value) {
        if !device.records.iter().any(|r| r.source == source) {
            device.records.push(FetchRecord {
                source: source.to_string(),
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            });
        }
        device.responses.insert(source.to_string(), body);
    }

    fn info(number: u64, center: u64) -> Value {
        json!({"htmode": "HE80", "center_chan1": center, "bssid": mac(0x10 + number)})
    }

    fn hostapd(mhz: u64) -> Value {
        json!({"status": "ENABLED", "freq": mhz, "channel": (mhz - 5000) / 5})
    }

    fn status(mode: &str) -> Value {
        json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"mode": mode}}]}})
    }

    /// Read `n`: one radio on 5170-5250 MHz. Each interval has `busy` ms of others and 1 ms
    /// of our client.
    fn device(number: u64, n: u64, busy: u64) -> DeviceSnapshot {
        let mut out = DeviceSnapshot {
            name: format!("ap-{number}"),
            id: Some(Mac::parse(&mac(number)).unwrap()),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: Vec::new(),
            responses: serde_json::Map::new(),
        };
        let d = &mut out;
        put(d, "system.info", json!({"uptime": 1000 + n * 900}));
        put(d, STATUS, status("ap"));
        put(d, HOSTAPD, hostapd(5180));
        put(d, INFO, info(number, 42));
        put(
            d,
            "iwinfo.assoclist:w0",
            json!({"results": [{"mac": mac(0x20), "signal": -60}]}),
        );
        put(
            d,
            "iwinfo.survey:w0",
            json!({"results": [{"mhz": 5180, "active_time": 1 + n * 900_000,
                "busy_time": 1 + n * (busy + 1), "tx_time": 0}]}),
        );
        put(
            d,
            FREQLIST,
            json!({"results": [{"mhz": 2412}, {"mhz": 5180}]}),
        );
        put(
            d,
            "hostapd.get_clients:w0",
            json!({"clients": {mac(0x20): {"packets": {"rx": 1 + n}, "airtime": {"rx": n * 1000}}}}),
        );
        out
    }

    /// `reads` snapshots of `aps` APs, numbers from 1.
    fn site_of(aps: u64, reads: u64, busy: u64) -> Vec<Snapshot> {
        (0..reads)
            .map(|n| Snapshot {
                schema: SCHEMA,
                collector: "c".to_string(),
                site: "home".to_string(),
                taken_ms: T0 + n * QUARTER,
                devices: (1..=aps).map(|a| device(a, n, busy)).collect(),
            })
            .collect()
    }

    fn row(number: u64, mhz: u64, signal: i64) -> Value {
        json!({"bssid": mac(number), "mhz": mhz, "signal": signal})
    }

    fn scan(site: &mut [Snapshot], at: usize, rows: Vec<Value>) {
        put(&mut site[at].devices[0], SCAN, json!({ "results": rows }));
    }

    /// One AP, one read, with this scan.
    fn one(rows: Vec<Value>) -> Vec<Snapshot> {
        let mut site = site_of(1, 1, 0);
        scan(&mut site, 0, rows);
        site
    }

    fn check(site: &[Snapshot]) -> Report {
        run(site, &[], &[])
    }

    fn found(report: &Report) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == RULE)
            .collect()
    }

    fn unknown(report: &Report) -> Vec<&str> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == RULE)
            .map(|i| i.reason.as_str())
            .collect()
    }

    fn only(report: &Report) -> &Finding {
        let all = found(report);
        assert_eq!(all.len(), 1, "{all:?}");
        all[0]
    }

    /// `collect --device` reads one AP. The other APs are still ours.
    #[test]
    fn an_own_ap_that_is_not_in_the_newest_snapshot_is_not_a_neighbor() {
        let mut site = site_of(2, 2, 0);
        site[1].devices.truncate(1);
        scan(&mut site, 1, vec![row(0x12, 5180, -40)]);
        let report = check(&site);
        assert!(found(&report).is_empty(), "{:?}", found(&report));
    }

    fn says(finding: &Finding, part: &str) -> bool {
        finding.evidence().iter().any(|e| e.contains(part))
    }

    fn quiet(site: &[Snapshot]) {
        let report = check(site);
        assert!(found(&report).is_empty(), "{report:?}");
        assert!(unknown(&report).is_empty(), "{report:?}");
    }

    #[test]
    fn a_strong_neighbor_is_a_finding() {
        let report = check(&one(vec![row(0x31, 5180, -60)]));
        assert!(unknown(&report).is_empty());
        let finding = only(&report);
        assert_eq!(finding.severity(), Severity::Info);
        assert_eq!(
            finding.summary(),
            "ap-1 radio0: strong networks of others use the same frequencies"
        );
        assert_eq!(
            finding.evidence(),
            [
                "1 transmitters of others with 1 networks on these frequencies, the strongest at \
                 -60 dBm, threshold -72 dBm or more",
                "02:00:00:31:00:31: -60 dBm, 5170-5190 MHz",
                "scan of 2026-01-10T12:00:00Z: it shows levels and not load",
                "airtime is not measured on this channel",
            ]
        );
        assert!(finding.falsifier().contains("-72 dBm"));
    }

    #[test]
    fn three_strongest_are_named() {
        let rows =
            [(0x31, -70), (0x32, -50), (0x33, -65), (0x34, -55)].map(|(n, s)| row(n, 5180, s));
        let report = check(&one(rows.to_vec()));
        let finding = only(&report);
        assert!(finding.evidence()[0].starts_with("4 transmitters of others with 4 networks"));
        assert!(finding.evidence()[0].contains("strongest at -50 dBm"));
        let named: Vec<&str> = finding.evidence()[1..4].iter().map(|e| &e[..17]).collect();
        assert_eq!(named, [mac(0x32), mac(0x34), mac(0x33)]);
        assert!(!says(finding, &mac(0x31)));
    }

    /// The same channel numbers are other frequencies at 5 and 6 GHz.
    #[test]
    fn the_center_of_a_wide_network_depends_on_the_band() {
        let wide = |mhz: u64| {
            let mut row = row(0x31, mhz, -60);
            row["he_operation"] = json!({"channel_width": 80, "center_freq_1": 39});
            row
        };
        // 6105-6185 MHz is far from our 5170-5250 MHz.
        quiet(&one(vec![wide(6135)]));
        let report = check(&one(vec![wide(5180)]));
        assert!(says(only(&report), "5155-5235 MHz"));
    }

    #[test]
    fn signal_and_frequency_boundaries() {
        only(&check(&one(vec![row(0x31, 5180, -72)])));
        quiet(&one(vec![row(0x31, 5180, -73)]));
        // Our radio is on 5170 to 5250. Touching edges do not overlap.
        for mhz in [5160, 5260] {
            quiet(&one(vec![row(0x31, mhz, -60)]));
        }
        for mhz in [5161, 5259] {
            only(&check(&one(vec![row(0x31, mhz, -60)])));
        }
    }

    #[test]
    fn our_own_bssids_on_any_device_do_not_count() {
        let mut site = site_of(2, 1, 0);
        let rows = vec![row(0x11, 5180, -40), row(0x12, 5180, -40)];
        scan(&mut site, 0, rows.clone());
        put(&mut site[0].devices[1], SCAN, json!({ "results": rows }));
        quiet(&site);
    }

    #[test]
    fn an_unknown_own_bssid_caps_at_info() {
        let mut site = site_of(2, 13, 60 * PERCENT);
        for n in [0, 1] {
            put(
                &mut site[12].devices[n],
                SCAN,
                json!({"results": [row(0x31, 5180, -60)]}),
            );
        }
        let warned = check(&site);
        assert!(
            found(&warned)
                .iter()
                .all(|f| f.severity() == Severity::Warn)
        );
        put(
            &mut site[12].devices[1],
            INFO,
            json!({"htmode": "HE80", "center_chan1": 42}),
        );
        let report = check(&site);
        assert_eq!(found(&report).len(), 2);
        for finding in found(&report) {
            assert_eq!(finding.severity(), Severity::Info);
            assert!(says(finding, "can be ours"));
        }
    }

    #[test]
    fn warn_needs_measured_airtime_of_40_percent() {
        let judged = |busy: u64| {
            let mut site = site_of(1, 13, busy);
            scan(&mut site, 0, vec![row(0x31, 5180, -60)]);
            site
        };
        let report = check(&judged(40 * PERCENT));
        let finding = only(&report);
        assert_eq!(finding.severity(), Severity::Warn);
        assert!(says(finding, "used by others 40.0% in 12 intervals"));
        assert!(says(finding, "threshold for a warning: 40.0%"));

        let report = check(&judged(40 * PERCENT - 90));
        assert_eq!(only(&report).severity(), Severity::Info);

        // Without the airtime of the clients, the number is an upper bound.
        let mut site = judged(60 * PERCENT);
        for snapshot in &mut site {
            put(
                &mut snapshot.devices[0],
                "hostapd.get_clients:w0",
                json!({"clients": {mac(0x20): {"packets": {"rx": 1}}}}),
            );
        }
        let report = check(&site);
        let finding = only(&report);
        assert_eq!(finding.severity(), Severity::Info);
        assert!(says(finding, "upper bound"));
    }

    #[test]
    fn airtime_of_another_channel_does_not_warn() {
        let mut site = site_of(1, 13, 60 * PERCENT);
        put(&mut site[12].devices[0], HOSTAPD, hostapd(5500));
        put(&mut site[12].devices[0], INFO, info(1, 106));
        scan(&mut site, 0, vec![row(0x31, 5500, -60)]);
        let report = check(&site);
        // The scan is older than the change of channel. It covers all channels.
        let finding = only(&report);
        assert_eq!(finding.severity(), Severity::Info);
        assert!(says(finding, "not measured"));
    }

    #[test]
    fn the_newest_scan_of_24_hours_counts() {
        let mut site = site_of(1, 2, 0);
        scan(&mut site, 0, vec![row(0x31, 5180, -60)]);
        site[1].taken_ms = T0 + DAY;
        only(&check(&site));
        site[1].taken_ms += 1;
        let report = check(&site);
        assert!(found(&report).is_empty());
        assert_eq!(
            unknown(&report),
            [
                "ap-1 radio0: no scan of the last 24 hours at this place: ask the owner, then run \
              `wrtscope collect --neighbors`"
            ]
        );

        let mut site = site_of(1, 2, 0);
        scan(&mut site, 0, vec![row(0x31, 5180, -60)]);
        scan(&mut site, 1, vec![row(0x31, 5180, -90)]);
        quiet(&site);
    }

    #[test]
    fn one_line_for_the_radios_of_a_device_without_a_scan() {
        let mut site = site_of(1, 1, 0);
        let d = &mut site[0].devices[0];
        let mut both = status("ap");
        both["radio1"] = json!({"interfaces": [{"ifname": "w1", "config": {"mode": "ap"}}]});
        put(d, STATUS, both);
        put(d, "hostapd.get_status:w1", hostapd(5500));
        put(d, "iwinfo.info:w1", info(2, 106));
        let report = check(&site);
        let lines = unknown(&report);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].starts_with("ap-1 radio0, radio1: no scan"));
    }

    #[test]
    fn devices_without_a_mac_do_not_share_a_scan() {
        let mut site = site_of(2, 1, 0);
        for d in &mut site[0].devices {
            d.id = None;
        }
        scan(&mut site, 0, vec![row(0x31, 5180, -60)]);
        let report = check(&site);
        assert!(only(&report).summary().starts_with("ap-1 "));
        assert!(unknown(&report)[0].starts_with("ap-2 radio0: no scan"));
    }

    #[test]
    fn a_bad_scan_is_indeterminate() {
        let report = check(&one(Vec::new()));
        assert!(found(&report).is_empty());
        assert_eq!(unknown(&report), ["ap-1 radio0: the scan shows no network"]);

        let bad = json!({"bssid": mac(0x39), "mhz": 5180});
        let unread = ["ap-1 radio0: a row of the scan cannot be read"];
        let report = check(&one(vec![row(0x31, 5180, -60), bad.clone()]));
        only(&report);
        assert_eq!(unknown(&report), unread);
        let report = check(&one(vec![row(0x31, 5180, -80), bad]));
        assert!(found(&report).is_empty());
        assert_eq!(unknown(&report), unread);
    }

    #[test]
    fn a_radio_that_cannot_be_judged_is_indeterminate() {
        let judged = |source: &str, body: Value| {
            let mut site = one(vec![row(0x31, 5180, -60)]);
            put(&mut site[0].devices[0], source, body);
            let report = check(&site);
            assert!(found(&report).is_empty(), "{report:?}");
            unknown(&report).join("|")
        };
        for mode in ["sta", "mesh"] {
            assert_eq!(
                judged(STATUS, status(mode)),
                "ap-1 radio0: not scanned, because a scan breaks its uplink"
            );
        }
        assert_eq!(
            judged(HOSTAPD, json!({"status": "DISABLED"})),
            "ap-1 radio0: the radio is not on air"
        );
        assert_eq!(
            judged(HOSTAPD, json!({})),
            "ap-1 radio0: the on-air state is not known"
        );
        assert_eq!(
            judged(INFO, json!({"bssid": mac(0x11)})),
            "ap-1 radio0: the occupied frequencies are not known"
        );
        let mut disabled = status("ap");
        disabled["radio0"]["disabled"] = json!(true);
        assert_eq!(judged(STATUS, disabled), "");
    }

    #[test]
    fn unknown_radios_and_no_snapshot_are_indeterminate() {
        let mut site = site_of(1, 1, 0);
        site[0].devices[0].connect_error = Some("refused".to_string());
        assert!(unknown(&check(&site))[0].starts_with("ap-1: "));
        assert_eq!(unknown(&check(&[])), ["no snapshot is recorded"]);
    }

    // --- Networks of one transmitter ---

    fn at(bssid: &str, mhz: u64, signal: i64) -> Value {
        json!({"bssid": bssid, "mhz": mhz, "signal": signal})
    }

    /// The evidence of the finding, without the lines about the scan and the airtime.
    fn transmitters(rows: Vec<Value>) -> Vec<String> {
        let report = check(&one(rows));
        let evidence = only(&report).evidence();
        evidence[..evidence.len() - 2].to_vec()
    }

    fn count(rows: Vec<Value>) -> String {
        transmitters(rows)[0]
            .split(" on these")
            .next()
            .unwrap()
            .to_string()
    }

    const BASE: &str = "02:aa:bb:cc:dd:01";

    #[test]
    fn one_transmitter_sends_several_networks() {
        let rows = vec![
            at(BASE, 5180, -44),
            // The first octet differs.
            at("06:aa:bb:cc:dd:01", 5180, -43),
            // The last octet differs.
            at("02:aa:bb:cc:dd:02", 5180, -45),
        ];
        let text = transmitters(rows.clone());
        assert_eq!(
            text,
            [
                "1 transmitters of others with 3 networks on these frequencies, the strongest \
                 at -43 dBm, threshold -72 dBm or more",
                "06:aa:bb:cc:dd:01: -43 dBm, 5170-5190 MHz, 3 networks",
            ]
        );
        let mut reversed = rows;
        reversed.reverse();
        assert_eq!(transmitters(reversed), text);
        // Equal signals: the lowest address names it.
        let tie = vec![at("06:aa:bb:cc:dd:01", 5180, -50), at(BASE, 5180, -50)];
        assert!(transmitters(tie)[1].starts_with(BASE));
    }

    #[test]
    fn another_address_frequency_or_level_is_another_transmitter() {
        let two = "2 transmitters of others with 2 networks";
        let same = "1 transmitters of others with 2 networks";
        for other in [
            "02:ab:bb:cc:dd:01",
            "02:aa:bc:cc:dd:01",
            "02:aa:bb:cd:dd:01",
            "02:aa:bb:cc:de:01",
        ] {
            assert_eq!(
                count(vec![at(BASE, 5180, -50), at(other, 5180, -50)]),
                two,
                "{other}"
            );
        }
        let sibling = "06:aa:bb:cc:dd:01";
        assert_eq!(
            count(vec![at(BASE, 5180, -50), at(sibling, 5200, -50)]),
            two
        );
        assert_eq!(
            count(vec![at(BASE, 5180, -50), at(sibling, 5180, -56)]),
            same
        );
        assert_eq!(
            count(vec![at(BASE, 5180, -50), at(sibling, 5180, -57)]),
            two
        );
        // The gap is to the next signal, not to the strongest one.
        let chain = |last| {
            count(vec![
                at(BASE, 5180, -40),
                at(sibling, 5180, -46),
                at("02:aa:bb:cc:dd:02", 5180, last),
            ])
        };
        assert_eq!(chain(-52), "1 transmitters of others with 3 networks");
        assert_eq!(chain(-53), "2 transmitters of others with 3 networks");
    }

    #[test]
    fn threshold_and_overlap_are_for_the_transmitter() {
        // The weak network belongs to a strong transmitter.
        let both = vec![at(BASE, 5180, -72), at("06:aa:bb:cc:dd:01", 5180, -76)];
        assert_eq!(count(both), "1 transmitters of others with 2 networks");
        // 5150-5170 MHz only touches ours. A second network of it is 40 MHz wide.
        let mut wide = at("06:aa:bb:cc:dd:01", 5160, -64);
        wide["ht_operation"] = json!({"secondary_channel_offset": "above"});
        assert_eq!(
            transmitters(vec![at(BASE, 5160, -60), wide])[1],
            "02:aa:bb:cc:dd:01: -60 dBm, 5150-5190 MHz, 2 networks"
        );
    }

    #[test]
    fn an_apartment_with_40_networks_of_12_transmitters() {
        let rows: Vec<Value> = (0..40_u64)
            .map(|i| {
                let (unit, network) = (i % 12, i / 12);
                let bssid = format!("02:00:00:00:{unit:02x}:{network:02x}");
                at(&bssid, 5180, -40 - i64::try_from(unit).unwrap())
            })
            .collect();
        let text = transmitters(rows);
        assert!(
            text[0].starts_with(
                "12 transmitters of others with 40 networks on these frequencies, the \
                 strongest at -40 dBm"
            ),
            "{text:?}"
        );
        assert_eq!(text.len(), 4);
        assert_eq!(
            text[1],
            "02:00:00:00:00:00: -40 dBm, 5170-5190 MHz, 4 networks"
        );
    }

    // --- How well our own radios hear each other ---

    const SITE: &str = "capacity.own_site_channel_overlap";
    const UNKNOWN: &str = "how well they hear each other is not known: no scan of both";

    fn put_scan(site: &mut [Snapshot], at: usize, device: usize, rows: Vec<Value>) {
        put(
            &mut site[at].devices[device],
            SCAN,
            json!({ "results": rows }),
        );
    }

    /// The scan of AP `number`: one network of others, and the other AP at `level`.
    fn hears(number: u64, level: Option<i64>) -> Vec<Value> {
        let other = 3 - number;
        let mut rows = vec![row(0x31, 5180, -90)];
        rows.extend(level.map(|l| row(0x10 + other, 5180, l)));
        rows
    }

    /// Two APs on one channel with a scan of each.
    fn two(first: Option<i64>, second: Option<i64>) -> Vec<Snapshot> {
        let mut site = site_of(2, 1, 0);
        put_scan(&mut site, 0, 0, hears(1, first));
        put_scan(&mut site, 0, 1, hears(2, second));
        site
    }

    /// The last evidence line about the two APs, or `None` without a finding.
    fn overlap(site: &[Snapshot]) -> Option<String> {
        let report = check(site);
        let found: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.rule() == SITE)
            .collect();
        assert!(found.len() <= 1, "{found:?}");
        found.first().map(|f| f.evidence().last().unwrap().clone())
    }

    fn level(dbm: i64) -> Option<String> {
        Some(format!("one hears the other at {dbm} dBm"))
    }

    #[test]
    fn own_radios_that_hear_each_other() {
        assert_eq!(overlap(&two(Some(-60), Some(-65))), level(-60));
        assert_eq!(overlap(&two(Some(-65), Some(-60))), level(-60));
        // One direction is enough to be heard.
        assert_eq!(overlap(&two(Some(-75), None)), level(-75));
        assert_eq!(overlap(&two(None, Some(-75))), level(-75));
        assert_eq!(overlap(&two(Some(-82), Some(-82))), level(-82));
        assert_eq!(overlap(&two(Some(-83), Some(-82))), level(-82));
    }

    #[test]
    fn own_radios_apart() {
        for (first, second) in [
            (None, None),
            (Some(-83), Some(-83)),
            (Some(-83), None),
            (None, Some(-83)),
        ] {
            assert_eq!(overlap(&two(first, second)), None, "{first:?} {second:?}");
        }
    }

    /// Measured contention is stronger evidence than a scan.
    #[test]
    fn apart_radios_with_measured_contention_stay_a_finding() {
        let mut site = site_of(2, 13, 60 * PERCENT);
        put_scan(&mut site, 12, 0, hears(1, None));
        put_scan(&mut site, 12, 1, hears(2, None));
        assert_eq!(
            overlap(&site),
            Some("neither hears the other, but the airtime shows contention".to_string())
        );
        let report = check(&site);
        let finding = report.findings.iter().find(|f| f.rule() == SITE).unwrap();
        assert_eq!(finding.severity(), Severity::Warn);
    }

    #[test]
    fn hearing_is_unknown_without_a_full_proof() {
        let unknown = Some(UNKNOWN.to_string());
        for missing in [0, 1] {
            let mut site = two(None, None);
            site[0].devices[missing].responses.remove(SCAN);
            assert_eq!(overlap(&site), unknown);
            let mut site = two(None, None);
            put_scan(&mut site, 0, missing, Vec::new());
            assert_eq!(overlap(&site), unknown);
            // A row that cannot be read can be the other AP.
            let mut site = two(None, None);
            let mut rows = hears(1, None);
            rows.push(json!({"bssid": mac(0x39), "mhz": 5180}));
            put_scan(&mut site, 0, missing, rows);
            assert_eq!(overlap(&site), unknown);
            let mut site = two(None, None);
            put(
                &mut site[0].devices[missing],
                INFO,
                json!({"htmode": "HE80", "center_chan1": 42}),
            );
            assert_eq!(overlap(&site), unknown);
        }
        // This radio cannot be on the channel of the other one, or that is not known.
        for list in [json!({"results": [{"mhz": 5745}]}), json!({})] {
            let mut site = two(None, None);
            put(&mut site[0].devices[0], FREQLIST, list);
            assert_eq!(overlap(&site), unknown);
        }
        // A weak level in one direction with no scan in the other is not Apart.
        let mut site = two(Some(-83), None);
        site[0].devices[1].responses.remove(SCAN);
        assert_eq!(overlap(&site), level(-83));
    }

    #[test]
    fn a_scan_of_own_radios_is_used_for_24_hours() {
        let mut site = site_of(2, 2, 0);
        put_scan(&mut site, 0, 0, hears(1, None));
        put_scan(&mut site, 0, 1, hears(2, None));
        site[1].taken_ms = T0 + DAY;
        assert_eq!(overlap(&site), None);
        site[1].taken_ms += 1;
        assert_eq!(overlap(&site), Some(UNKNOWN.to_string()));
    }

    #[test]
    fn a_scan_from_before_a_channel_change_does_not_count() {
        let moved = |first: Option<i64>| {
            let mut site = site_of(2, 2, 0);
            put_scan(&mut site, 0, 0, hears(1, first));
            put_scan(&mut site, 0, 1, hears(2, None));
            // The second AP was on channel 149 when the first one scanned.
            put(&mut site[0].devices[1], HOSTAPD, hostapd(5745));
            put(&mut site[0].devices[1], INFO, info(2, 155));
            overlap(&site)
        };
        assert_eq!(moved(None), Some(UNKNOWN.to_string()));
        assert_eq!(moved(Some(-60)), Some(UNKNOWN.to_string()));
        // It was off air, or it is not in the snapshot of the scan.
        let mut site = site_of(2, 2, 0);
        put_scan(&mut site, 0, 0, hears(1, None));
        put_scan(&mut site, 1, 1, hears(2, None));
        put(
            &mut site[0].devices[1],
            HOSTAPD,
            json!({"status": "DISABLED", "freq": 5180, "channel": 36}),
        );
        assert_eq!(overlap(&site), Some(UNKNOWN.to_string()));
        site[0].devices.truncate(1);
        assert_eq!(overlap(&site), Some(UNKNOWN.to_string()));
    }

    /// A second radio of the first AP is a client of the network `bssid` in read `at`.
    fn uplink(site: &mut [Snapshot], at: usize, bssid: &str) {
        let device = &mut site[at].devices[0];
        let mut wireless = status("ap");
        wireless["radio1"] = json!({"interfaces": [{"ifname": "s0", "config": {"mode": "sta"}}]});
        put(device, STATUS, wireless);
        put(device, "iwinfo.info:s0", json!({ "bssid": bssid }));
    }

    #[test]
    fn a_scan_from_before_the_site_moved_does_not_count() {
        // A strong neighbor in the first of two reads.
        let site = |first: Option<&str>, then: Option<&str>| {
            let mut site = site_of(2, 2, 0);
            scan(&mut site, 0, vec![row(0x31, 5180, -50)]);
            for (at, bssid) in [first, then].into_iter().enumerate() {
                if let Some(bssid) = bssid {
                    uplink(&mut site, at, bssid);
                }
            }
            let report = check(&site);
            let of_radio0 = |r: &&&str| r.starts_with("ap-1 radio0") && r.contains("at this place");
            (
                found(&report).len(),
                unknown(&report).iter().filter(of_radio0).count(),
            )
        };
        let (camp, next) = (mac(0x51), mac(0x52));
        assert_eq!(site(Some(&camp), Some(&next)), (0, 1));
        // The same place, or nothing that shows a move.
        for (first, then) in [
            (Some(camp.as_str()), Some(camp.as_str())),
            (None, Some(next.as_str())),
            (Some(camp.as_str()), None),
            (Some(camp.as_str()), Some("00:00:00:00:00:00")),
            (None, None),
        ] {
            assert_eq!(site(first, then), (1, 0), "{first:?} {then:?}");
        }
        // The client went to another AP of ours.
        assert_eq!(site(Some(&mac(0x12)), Some(&camp)), (1, 0));
        assert_eq!(site(Some(&camp), Some(&mac(0x12))), (1, 0));
    }

    #[test]
    fn the_ap_that_our_client_uses_is_not_ours() {
        let mut site = one(vec![row(0x51, 5180, -50)]);
        uplink(&mut site, 0, &mac(0x51));
        assert_eq!(found(&check(&site)).len(), 1);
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
        let site = one(vec![row(0x31, 5180, -75)]);
        let found = with_limit(&site, RULE, "neighbor_cci_dbm", -75.0);
        assert!(found[0].falsifier().contains("-75 dBm"), "{found:?}");
        assert!(with_limit(&site, RULE, "neighbor_cci_dbm", -74.0).is_empty());

        let mut site = site_of(1, 13, 30 * PERCENT);
        scan(&mut site, 0, vec![row(0x31, 5180, -60)]);
        for (limit, severity) in [(30.0, Severity::Warn), (31.0, Severity::Info)] {
            let found = with_limit(&site, RULE, "airtime_not_self_pct", limit);
            assert_eq!(found[0].severity(), severity);
        }
    }
}
