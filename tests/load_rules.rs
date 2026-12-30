//! Rules `capacity.client_load_uneven`, `capacity.wide_channel_in_crowded_air` and
//! `ap_health.memory_or_storage_low`: fire, quiet, INDET and each boundary.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;

    use serde_json::{Value, json};
    use wrtscope::check::{Finding, Report, Severity, run, run_with};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::thresholds::Thresholds;
    use wrtscope::types::Mac;

    const UNEVEN: &str = "capacity.client_load_uneven";
    const WIDE: &str = "capacity.wide_channel_in_crowded_air";
    const MEMORY: &str = "ap_health.memory_or_storage_low";

    const T0: u64 = 1_768_046_400_000;
    const QUARTER: u64 = 900_000;
    const DAY: u64 = 24 * 3_600_000;
    /// Reads that give 6 intervals.
    const READS: u64 = 7;
    /// Busy ms of one interval that are 1% of it.
    const PERCENT: u64 = 9000;
    const HOSTAPD: &str = "hostapd.get_status:w0";
    const INFO: &str = "iwinfo.info:w0";
    const ASSOC: &str = "iwinfo.assoclist:w0";
    const SCAN: &str = "iwinfo.scan:w0";
    const STATUS: &str = "network.wireless.status";
    const CLIENTS: &str = "hostapd.get_clients:w0";
    const SYSTEM: &str = "system.info";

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

    fn empty(number: u64) -> DeviceSnapshot {
        DeviceSnapshot {
            name: format!("ap-{number}"),
            id: Some(Mac::parse(&mac(number)).unwrap()),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: Vec::new(),
            responses: serde_json::Map::new(),
        }
    }

    fn snapshot(taken_ms: u64, devices: Vec<DeviceSnapshot>) -> Snapshot {
        Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms,
            devices,
        }
    }

    /// One AP with one radio.
    #[derive(Clone)]
    struct Ap {
        number: u64,
        mhz: u64,
        channel: u64,
        htmode: &'static str,
        center: u64,
        /// Busy time of others, in ms of each interval.
        busy: u64,
        clients: u64,
        ssid: &'static str,
    }

    /// 2.4 GHz, 20 MHz.
    fn ap(number: u64, busy_percent: u64, clients: u64) -> Ap {
        Ap {
            number,
            mhz: 2437,
            channel: 6,
            htmode: "HT20",
            center: 6,
            busy: busy_percent * PERCENT,
            clients,
            ssid: "net",
        }
    }

    fn device(ap: &Ap, n: u64) -> DeviceSnapshot {
        let mut d = empty(ap.number);
        put(&mut d, SYSTEM, json!({"uptime": 10_000 + n * 900}));
        put(
            &mut d,
            STATUS,
            json!({"radio0": {"interfaces": [
                {"ifname": "w0", "config": {"mode": "ap", "ssid": ap.ssid}}]}}),
        );
        put(
            &mut d,
            HOSTAPD,
            json!({"status": "ENABLED", "freq": ap.mhz, "channel": ap.channel}),
        );
        put(
            &mut d,
            INFO,
            json!({"htmode": ap.htmode, "center_chan1": ap.center,
                "bssid": mac(0x10 + ap.number)}),
        );
        let rows: Vec<Value> = (0..ap.clients)
            .map(|i| json!({"mac": format!("02:00:01:{:02x}:00:{i:02x}", ap.number)}))
            .collect();
        put(&mut d, ASSOC, json!({ "results": rows }));
        put(
            &mut d,
            "iwinfo.survey:w0",
            json!({"results": [{"mhz": ap.mhz, "active_time": 1 + n * 900_000,
                "busy_time": 1 + n * ap.busy, "tx_time": 0}]}),
        );
        put(&mut d, CLIENTS, json!({"clients": {}}));
        put(
            &mut d,
            "iwinfo.freqlist:w0",
            json!({"results": [{"mhz": 2437}, {"mhz": ap.mhz}]}),
        );
        d
    }

    fn site(aps: &[Ap], reads: u64) -> Vec<Snapshot> {
        (0..reads)
            .map(|n| snapshot(T0 + n * QUARTER, aps.iter().map(|a| device(a, n)).collect()))
            .collect()
    }

    fn check(site: &[Snapshot]) -> Report {
        run(site, &[], &[])
    }

    fn found<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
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

    fn only<'a>(report: &'a Report, rule: &str) -> &'a Finding {
        let all = found(report, rule);
        assert_eq!(all.len(), 1, "{report:#?}");
        all[0]
    }

    fn quiet(report: &Report, rule: &str) {
        assert!(found(report, rule).is_empty(), "{report:#?}");
        assert!(unknown(report, rule).is_empty(), "{report:#?}");
    }

    fn indet(report: &Report, rule: &str, part: &str) {
        assert!(found(report, rule).is_empty(), "{report:#?}");
        let all = unknown(report, rule);
        assert!(all.len() == 1 && all[0].contains(part), "{rule} {all:?}");
    }

    fn says(finding: &Finding, part: &str) -> bool {
        finding.evidence().iter().any(|e| e.contains(part))
    }

    // --- Uneven load of clients ---

    fn uneven(full: Ap, free: Ap) -> Report {
        check(&site(&[full, free], READS))
    }

    #[test]
    fn a_full_and_a_free_radio_is_one_finding() {
        let report = uneven(ap(1, 80, 12), ap(2, 10, 4));
        assert!(unknown(&report, UNEVEN).is_empty(), "{report:#?}");
        let finding = only(&report, UNEVEN);
        assert_eq!(finding.severity(), Severity::Info);
        assert_eq!(
            finding.summary(),
            "ap-1 radio0: this radio is full and another AP has room"
        );
        assert_eq!(
            finding.evidence()[..2],
            [
                "ap-1 radio0: median busy 80.0% of 6 intervals, median clients 12.0",
                "ap-2 radio0: median busy 10.0% of 6 intervals, median clients 4.0; how well they \
                 hear each other is not known",
            ]
        );
        assert!(says(finding, "not calibrated"));
        assert!(says(finding, "a person's choice"));
    }

    #[test]
    fn each_free_radio_and_each_full_radio() {
        let aps = [ap(1, 80, 12), ap(2, 10, 0), ap(3, 20, 4)];
        let report = check(&site(&aps, READS));
        let finding = only(&report, UNEVEN);
        assert!(finding.evidence()[1].starts_with("ap-2 radio0: "));
        assert!(finding.evidence()[2].starts_with("ap-3 radio0: "));

        let aps = [ap(1, 80, 12), ap(2, 10, 0), ap(3, 75, 30)];
        let report = check(&site(&aps, READS));
        assert_eq!(found(&report, UNEVEN).len(), 2);
    }

    #[test]
    fn the_order_of_the_devices_does_not_matter() {
        let aps = [ap(1, 80, 12), ap(2, 10, 0), ap(3, 20, 4)];
        let turned = [aps[2].clone(), aps[1].clone(), aps[0].clone()];
        let first = check(&site(&aps, READS));
        let second = check(&site(&turned, READS));
        assert_eq!(found(&first, UNEVEN), found(&second, UNEVEN));
    }

    #[test]
    fn load_boundaries() {
        only(&uneven(ap(1, 70, 12), ap(2, 10, 4)), UNEVEN);
        let mut full = ap(1, 70, 12);
        full.busy -= 90;
        quiet(&uneven(full, ap(2, 10, 4)), UNEVEN);

        only(&uneven(ap(1, 80, 10), ap(2, 10, 3)), UNEVEN);
        quiet(&uneven(ap(1, 80, 9), ap(2, 10, 3)), UNEVEN);

        let mut free = ap(2, 40, 4);
        quiet(&uneven(ap(1, 80, 12), free.clone()), UNEVEN);
        free.busy -= 90;
        only(&uneven(ap(1, 80, 12), free), UNEVEN);

        // 12 is 3 times 4, and less than 3 times 5.
        quiet(&uneven(ap(1, 80, 12), ap(2, 10, 5)), UNEVEN);
    }

    #[test]
    fn six_intervals_on_the_present_channel() {
        let aps = [ap(1, 80, 12), ap(2, 10, 4)];
        quiet(&check(&site(&aps, READS - 1)), UNEVEN);
        for index in [0, 1] {
            // Enough intervals on the old channel, and none yet on the present one.
            let mut all = site(&aps, READS + 1);
            let d = &mut all[7].devices[index];
            put(
                d,
                HOSTAPD,
                json!({"status": "ENABLED", "freq": 2412, "channel": 1}),
            );
            put(d, INFO, json!({"htmode": "HT20", "center_chan1": 1}));
            quiet(&check(&all), UNEVEN);
        }
    }

    #[test]
    fn another_band_another_ssid_or_one_device_is_quiet() {
        let mut free = ap(2, 10, 4);
        free.ssid = "guest";
        quiet(&uneven(ap(1, 80, 12), free), UNEVEN);

        let mut free = ap(2, 10, 4);
        (free.mhz, free.channel, free.center) = (5180, 36, 36);
        quiet(&uneven(ap(1, 80, 12), free), UNEVEN);

        // Both radios on one device.
        let mut all = site(&[ap(1, 80, 12)], READS);
        for (n, snapshot) in all.iter_mut().enumerate() {
            let other = device(&ap(1, 10, 4), n as u64);
            let d = &mut snapshot.devices[0];
            let mut status = d.responses[STATUS].clone();
            status["radio1"] = json!({"interfaces": [
                {"ifname": "w1", "config": {"mode": "ap", "ssid": "net"}}]});
            put(d, STATUS, status);
            for source in [HOSTAPD, INFO, ASSOC, "iwinfo.survey:w0", CLIENTS] {
                put(
                    d,
                    &source.replace("w0", "w1"),
                    other.responses[source].clone(),
                );
            }
        }
        quiet(&check(&all), UNEVEN);
    }

    fn scans(all: &mut [Snapshot], level: Option<i64>) {
        let newest = all.len() - 1;
        for (index, other) in [(0, 2), (1, 1)] {
            let number = if level.is_some() {
                0x10 + other
            } else {
                0x30 + other
            };
            put(
                &mut all[newest].devices[index],
                SCAN,
                json!({"results": [{"bssid": mac(number), "mhz": 2437,
                    "signal": level.unwrap_or(-60)}]}),
            );
        }
    }

    #[test]
    fn radios_that_are_apart_are_quiet() {
        let mut all = site(&[ap(1, 80, 12), ap(2, 10, 4)], READS);
        scans(&mut all, None);
        quiet(&check(&all), UNEVEN);
        scans(&mut all, Some(-70));
        let report = check(&all);
        assert!(says(
            only(&report, UNEVEN),
            "one hears the other at -70 dBm"
        ));
    }

    #[test]
    fn a_client_list_that_is_not_read_is_indeterminate() {
        let aps = [ap(1, 80, 12), ap(2, 10, 4)];
        for (index, name) in [(0, "ap-1 radio0"), (1, "ap-2 radio0")] {
            let mut all = site(&aps, READS);
            all[3].devices[index].records.retain(|r| r.source != ASSOC);
            indet(&check(&all), UNEVEN, name);
            // The first read ends no interval.
            let mut all = site(&aps, READS);
            all[0].devices[index].records.retain(|r| r.source != ASSOC);
            only(&check(&all), UNEVEN);
        }
        // With no other radio that could take clients, the list does not matter.
        let mut all = site(&[ap(1, 80, 12), ap(2, 60, 4)], READS);
        all[3].devices[0].records.retain(|r| r.source != ASSOC);
        quiet(&check(&all), UNEVEN);
    }

    #[test]
    fn unknown_radios_and_no_snapshot() {
        let mut all = site(&[ap(1, 80, 12)], 1);
        all[0].devices[0].records.retain(|r| r.source != STATUS);
        let report = check(&all);
        for rule in [UNEVEN, WIDE] {
            indet(
                &report,
                rule,
                "ap-1: network.wireless.status: not collected",
            );
        }
        let report = check(&[]);
        for rule in [UNEVEN, WIDE, MEMORY] {
            assert_eq!(unknown(&report, rule), ["no snapshot is recorded"]);
        }
    }

    // --- A wide channel in crowded air ---

    fn row(number: u64, mhz: u64, signal: i64) -> Value {
        json!({"bssid": mac(number), "mhz": mhz, "signal": signal})
    }

    /// Transmitters at these frequencies, each at -60 dBm.
    fn rows(frequencies: &[u64]) -> Vec<Value> {
        (0x40..)
            .zip(frequencies)
            .map(|(n, f)| row(n, *f, -60))
            .collect()
    }

    fn wide_ap(htmode: &'static str, channel: u64, center: u64) -> Ap {
        let mut ap = ap(1, 50, 1);
        let base = if channel <= 14 { 2407 } else { 5000 };
        ap.mhz = base + 5 * channel;
        (ap.channel, ap.htmode, ap.center) = (channel, htmode, center);
        ap
    }

    fn crowded(ap: &Ap, rows: Vec<Value>) -> Vec<Snapshot> {
        let mut all = site(std::slice::from_ref(ap), READS);
        put(&mut all[6].devices[0], SCAN, json!({ "results": rows }));
        all
    }

    fn wide(ap: &Ap, frequencies: &[u64]) -> Report {
        check(&crowded(ap, rows(frequencies)))
    }

    /// Channel 36, 80 MHz: 5170-5250, with 40 MHz at 5170-5210.
    fn at_36() -> Ap {
        wide_ap("HE80", 36, 42)
    }

    #[test]
    fn a_narrower_block_with_fewer_transmitters_is_a_finding() {
        let report = wide(&at_36(), &[5220, 5240]);
        assert!(unknown(&report, WIDE).is_empty(), "{report:#?}");
        let finding = only(&report, WIDE);
        assert_eq!(finding.severity(), Severity::Info);
        assert_eq!(
            finding.summary(),
            "ap-1 radio0: a narrower channel meets fewer networks of others"
        );
        assert_eq!(
            finding.evidence(),
            [
                "present: 80 MHz wide (5170-5250 MHz), 2 transmitters of others at -82 dBm or \
                 more, the strongest at -60 dBm",
                "the 40 MHz block 5170-5210 MHz with the primary channel: 0 of these transmitters",
                "ap-1 radio0: median air time used by others 50.0% in 6 intervals",
                "scan of 2026-01-10T13:30:00Z",
                "a narrower channel has a lower top speed",
            ]
        );
    }

    #[test]
    fn the_blocks_hold_the_primary_channel() {
        // htmode, primary, center, present, frequencies, block that is named.
        let cases: [(&str, u64, u64, &[u64], &str); 17] = [
            ("HE80", 36, 42, &[5220, 5240], "40 MHz block 5170-5210"),
            ("HE80", 36, 42, &[5200, 5200], "20 MHz block 5170-5190"),
            ("HE80", 44, 42, &[5180, 5200], "40 MHz block 5210-5250"),
            ("HE80", 44, 42, &[5240, 5240], "20 MHz block 5210-5230"),
            ("HE80", 48, 42, &[5180, 5200], "40 MHz block 5210-5250"),
            ("HE80", 48, 42, &[5220, 5220], "20 MHz block 5230-5250"),
            ("HE80", 149, 155, &[5785, 5805], "40 MHz block 5735-5775"),
            ("HE80", 149, 155, &[5765, 5765], "20 MHz block 5735-5755"),
            ("HE80", 161, 155, &[5745, 5765], "40 MHz block 5775-5815"),
            ("HE80", 161, 155, &[5785, 5785], "20 MHz block 5795-5815"),
            ("HE40", 36, 38, &[5200, 5200], "20 MHz block 5170-5190"),
            ("HE40", 48, 46, &[5220, 5220], "20 MHz block 5230-5250"),
            ("HE40", 161, 159, &[5785, 5785], "20 MHz block 5795-5815"),
            ("HE160", 100, 114, &[5580, 5600], "80 MHz block 5490-5570"),
            ("HE160", 100, 114, &[5540, 5560], "40 MHz block 5490-5530"),
            ("HT40", 6, 8, &[2462, 2462], "20 MHz block 2427-2447"),
            ("HT40", 6, 4, &[2412, 2412], "20 MHz block 2427-2447"),
        ];
        for (htmode, channel, center, frequencies, block) in cases {
            let report = wide(&wide_ap(htmode, channel, center), frequencies);
            let finding = only(&report, WIDE);
            assert!(says(finding, block), "{htmode} {channel}: {finding:?}");
        }
    }

    #[test]
    fn two_fewer_and_at_most_half() {
        // Present and in the 40 MHz block, and whether it is a finding.
        let cases: [(&[u64], bool); 5] = [
            (&[5180, 5180, 5240, 5240], true),
            (&[5180, 5180, 5180, 5240, 5240], false),
            (&[5180, 5180, 5240], false),
            (&[5240], false),
            (&[5240, 5240], true),
        ];
        for (frequencies, fires) in cases {
            // The 20 MHz block is at the same place as the frequencies in the 40 MHz block.
            let report = wide(&at_36(), frequencies);
            assert_eq!(
                found(&report, WIDE).len(),
                usize::from(fires),
                "{report:#?}"
            );
        }
        // Outside the present channel.
        quiet(&wide(&at_36(), &[5260, 5280]), WIDE);
    }

    #[test]
    fn level_and_own_networks() {
        let at = |signal| {
            let all = vec![row(0x40, 5240, signal), row(0x41, 5240, signal)];
            check(&crowded(&at_36(), all))
        };
        only(&at(-82), WIDE);
        quiet(&at(-83), WIDE);
        // Our own BSSID is not a network of others.
        let all = vec![row(0x11, 5240, -40), row(0x41, 5240, -60)];
        quiet(&check(&crowded(&at_36(), all)), WIDE);
    }

    #[test]
    fn width_and_air_time_are_needed() {
        let mut busy = at_36();
        busy.busy = 40 * PERCENT;
        only(&wide(&busy, &[5240, 5240]), WIDE);
        busy.busy -= 90;
        // Without a scan too: it could not fire.
        quiet(&check(&site(std::slice::from_ref(&busy), READS)), WIDE);
        quiet(&wide(&busy, &[5240, 5240]), WIDE);

        quiet(&check(&site(&[at_36()], READS - 1)), WIDE);
        quiet(&check(&site(&[wide_ap("HE20", 36, 36)], READS)), WIDE);

        // An upper bound can be our own traffic.
        let mut all = crowded(&at_36(), rows(&[5240, 5240]));
        for snapshot in &mut all {
            snapshot.devices[0].records.retain(|r| r.source != CLIENTS);
        }
        quiet(&check(&all), WIDE);

        // An uplink radio follows the channel of another device.
        let mut all = crowded(&at_36(), rows(&[5240, 5240]));
        for snapshot in &mut all {
            let d = &mut snapshot.devices[0];
            let mut status = d.responses[STATUS].clone();
            status["radio0"]["interfaces"]
                .as_array_mut()
                .unwrap()
                .push(json!({"ifname": "w1", "config": {"mode": "sta"}}));
            put(d, STATUS, status);
        }
        quiet(&check(&all), WIDE);
    }

    #[test]
    fn scan_that_is_missing_old_empty_or_bad() {
        indet(
            &check(&site(&[at_36()], READS)),
            WIDE,
            "ap-1 radio0: no scan of the last 24 hours",
        );
        let mut all = crowded(&at_36(), rows(&[5240, 5240]));
        let mut later = all[6].clone();
        later.devices[0].records.retain(|r| r.source != SCAN);
        later.taken_ms += DAY;
        all.push(later);
        only(&check(&all), WIDE);
        all[7].taken_ms += 1;
        indet(&check(&all), WIDE, "no scan of the last 24 hours");

        indet(
            &check(&crowded(&at_36(), Vec::new())),
            WIDE,
            "the scan shows no network",
        );
        let mut bad = rows(&[5240, 5240]);
        bad.push(json!({"bssid": mac(0x50), "mhz": 5180}));
        indet(
            &check(&crowded(&at_36(), bad)),
            WIDE,
            "a row of the scan cannot be read",
        );
    }

    #[test]
    fn blocks_that_are_not_computed_are_indeterminate() {
        let reason = |ap: &Ap| {
            let report = wide(ap, &[5240, 5240]);
            assert!(found(&report, WIDE).is_empty(), "{report:#?}");
            unknown(&report, WIDE).join("|")
        };
        assert_eq!(
            reason(&wide_ap("EHT320", 36, 63)),
            "ap-1 radio0: the blocks of this 320 MHz channel are not computed"
        );
        let mut six = wide_ap("HE80", 1, 7);
        six.mhz = 5955;
        assert_eq!(
            reason(&six),
            "ap-1 radio0: the blocks of this 80 MHz channel are not computed"
        );
        // The primary channel is not in the occupied frequencies.
        let mut outside = at_36();
        outside.channel = 100;
        assert!(reason(&outside).contains("does not fit"));
        let mut huge = at_36();
        huge.channel = u64::MAX;
        assert!(reason(&huge).contains("primary channel is not known"));

        let mut all = crowded(&at_36(), rows(&[5240, 5240]));
        for snapshot in &mut all {
            put(
                &mut snapshot.devices[0],
                INFO,
                json!({"htmode": "VHT80+80", "center_chan1": 42, "center_chan2": 155}),
            );
        }
        indet(&check(&all), WIDE, "two blocks");
    }

    // --- Low memory or storage ---

    const UNIT: u64 = 1 << 20;
    const TOTAL: u64 = 1000 * UNIT;

    fn info(uptime: u64, available: u64) -> Value {
        json!({"uptime": uptime,
            "memory": {"total": TOTAL, "available": available},
            "root": {"total": 1000, "used": 100, "free": 900, "avail": 900},
            "tmp": {"total": 1000, "avail": 900}})
    }

    /// One device, one read each `step` ms.
    fn reads_at(step: u64, all: Vec<Value>) -> Vec<Snapshot> {
        (0..)
            .zip(all)
            .map(|(n, body)| {
                let mut d = empty(1);
                put(&mut d, SYSTEM, body);
                snapshot(T0 + n * step, vec![d])
            })
            .collect()
    }

    /// One read gives no trend, and the rule says so.
    fn one(body: Value) -> Report {
        check(&reads_at(QUARTER, vec![body]))
    }

    /// The lines of the parts, without the one of the trend.
    fn parts(report: &Report) -> Vec<&str> {
        let mut all = unknown(report, MEMORY);
        all.retain(|r| !r.contains("memory trend"));
        all
    }

    fn with(part: &str, field: &str, value: Value) -> Value {
        let mut body = info(10_000, 500 * UNIT);
        body[part][field] = value;
        body
    }

    #[test]
    fn a_healthy_read_has_only_the_trend_line() {
        let report = one(info(10_000, 500 * UNIT));
        assert!(found(&report, MEMORY).is_empty(), "{report:#?}");
        assert_eq!(
            unknown(&report, MEMORY),
            [
                "ap-1: memory trend: 1 reads over 0 minutes since the last restart and its first \
                 hour, 24 reads over 360 minutes are needed"
            ]
        );
    }

    #[test]
    fn each_part_and_its_boundaries() {
        let judged = |part: &str, field: &str, value: u64| {
            let report = one(with(part, field, json!(value)));
            assert!(parts(&report).is_empty(), "{report:#?}");
            let all = found(&report, MEMORY);
            all.first().map(|f| f.severity())
        };
        let tenth = TOTAL / 10;
        assert_eq!(judged("memory", "available", tenth), None);
        assert_eq!(
            judged("memory", "available", tenth - 1),
            Some(Severity::Warn)
        );
        assert_eq!(judged("root", "avail", 100), None);
        assert_eq!(judged("root", "avail", 99), Some(Severity::Info));
        assert_eq!(judged("root", "avail", 50), Some(Severity::Info));
        assert_eq!(judged("root", "avail", 49), Some(Severity::Warn));
        assert_eq!(judged("tmp", "avail", 100), None);
        assert_eq!(judged("tmp", "avail", 99), Some(Severity::Warn));
    }

    #[test]
    fn one_finding_with_the_highest_severity() {
        let mut body = with("root", "avail", json!(60));
        let report = one(body.clone());
        let finding = only(&report, MEMORY);
        assert!(says(finding, "root: 60 of 1000 KiB available (6.0%)"));
        assert!(says(finding, "packages cannot be installed"));
        assert!(!says(finding, "no writable storage"));
        assert!(says(finding, "newest read window: 2026-01-10T12:00:00Z"));
        body["tmp"]["avail"] = json!(10);
        body["memory"]["available"] = json!(UNIT);
        let report = one(body);
        let finding = only(&report, MEMORY);
        assert_eq!(finding.severity(), Severity::Warn);
        for part in ["memory: ", "root: ", "tmp: "] {
            assert!(says(finding, part), "{part}: {finding:?}");
        }
    }

    #[test]
    fn a_root_without_writable_storage() {
        let body = |used: u64, free: u64| {
            let mut body = info(10_000, 500 * UNIT);
            body["root"] = json!({"total": 1000, "used": used, "free": free, "avail": 0});
            body
        };
        let line = "or the device has no writable storage";
        assert!(says(only(&one(body(1000, 0)), MEMORY), line));
        assert!(!says(only(&one(body(999, 0)), MEMORY), line));
        assert!(!says(only(&one(body(1000, 1)), MEMORY), line));
    }

    #[test]
    fn a_part_that_is_not_reported_is_indeterminate() {
        let named = |body: Value| {
            let report = one(body);
            assert!(found(&report, MEMORY).is_empty(), "{report:#?}");
            parts(&report).join("|")
        };
        let line = |names: &str| format!("ap-1: not reported, or a total of 0: {names}");
        assert_eq!(named(with("memory", "total", json!(0))), line("memory"));
        assert_eq!(
            named(with("memory", "available", Value::Null)),
            line("memory")
        );
        assert_eq!(named(with("root", "total", json!(0))), line("root"));
        assert_eq!(named(with("tmp", "avail", json!(-1))), line("tmp"));
        assert_eq!(named(json!({})), line("memory, root, tmp"));
        for hostile in [json!(null), json!([1]), json!("x"), json!(-5)] {
            let body = json!({"uptime": hostile, "memory": hostile, "root": hostile,
                "tmp": hostile});
            assert_eq!(named(body), line("memory, root, tmp"));
            assert_eq!(
                named(with("memory", "total", hostile.clone())),
                line("memory")
            );
        }
        let mut all = reads_at(QUARTER, vec![info(10_000, 500 * UNIT)]);
        all[0].devices[0].connect_error = Some("refused".to_string());
        indet(&check(&all), MEMORY, "ap-1: no good read is recorded");
    }

    #[test]
    fn the_largest_numbers_do_not_panic() {
        let max = u64::MAX;
        let huge = |free: u64| {
            json!({"uptime": max,
                "memory": {"total": max, "available": free},
                "root": {"total": max, "used": max, "free": 0, "avail": free},
                "tmp": {"total": 1, "avail": free}})
        };
        check(&reads_at(QUARTER, vec![huge(max); 30]));
        check(&reads_at(max / 64, vec![huge(0); 30]));
        let mut all = vec![huge(max); 15];
        all.extend(vec![huge(0); 15]);
        only(&check(&reads_at(QUARTER, all)), MEMORY);
    }

    /// `count` reads: the first half has `early` available, the rest `late`. The uptime grows
    /// faster than each step that is used, so no restart is seen.
    fn stepped(count: u64, early: u64, late: u64) -> Vec<Value> {
        (0..count)
            .map(|n| info(10_000 + n * 4800, if n < count / 2 { early } else { late }))
            .collect()
    }

    /// The middle times of the quarters are one day apart.
    const DAY_STEP: u64 = 4_800_000;

    #[test]
    fn a_fall_of_5_percent_that_ends_within_14_days() {
        let judged = |early: u64, late: u64| check(&reads_at(DAY_STEP, stepped(24, early, late)));
        let report = judged(400 * UNIT, 350 * UNIT);
        let finding = only(&report, MEMORY);
        assert_eq!(finding.severity(), Severity::Info);
        assert!(says(
            finding,
            "median 409600 KiB in the first quarter and 358400 KiB in the last quarter of 24 reads"
        ));
        assert!(says(
            finding,
            "51200 KiB less each day, so none is left in 7.0 days"
        ));
        assert!(unknown(&report, MEMORY).is_empty(), "{report:#?}");
        quiet(&judged(400 * UNIT - 1024, 350 * UNIT), MEMORY);
        // 700 is left and 50 goes each day: 14 days.
        quiet(&judged(750 * UNIT, 700 * UNIT), MEMORY);
        only(&judged(750 * UNIT, 700 * UNIT - 1024), MEMORY);
        // Memory that grows.
        quiet(&judged(300 * UNIT, 400 * UNIT), MEMORY);
    }

    #[test]
    fn a_healthy_device_over_14_hours_is_quiet() {
        let all = (0..57)
            .map(|n| {
                let mut body = info(30_000 + n * 900, 0);
                body["memory"] =
                    json!({"total": 514_560_000, "available": 387_800_000 - n * 43_000});
                body
            })
            .collect();
        quiet(&check(&reads_at(QUARTER, all)), MEMORY);
    }

    #[test]
    fn the_trend_needs_24_reads_over_6_hours() {
        let fall = |count| stepped(count, 600 * UNIT, 300 * UNIT);
        indet(
            &check(&reads_at(DAY_STEP, fall(23))),
            MEMORY,
            "memory trend: 23 reads",
        );
        only(&check(&reads_at(939_131, fall(24))), MEMORY);
        indet(
            &check(&reads_at(939_130, fall(24))),
            MEMORY,
            "24 reads over 359 minutes",
        );
    }

    #[test]
    fn only_reads_since_the_last_restart_and_after_an_hour() {
        // Much memory before a restart is not a fall.
        let mut all = stepped(30, 800 * UNIT, 800 * UNIT);
        all.extend((0..30).map(|n| info(4000 + n * 900, 300 * UNIT)));
        quiet(&check(&reads_at(QUARTER, all.clone())), MEMORY);
        all.truncate(40);
        indet(&check(&reads_at(QUARTER, all)), MEMORY, "10 reads");

        // A fall after the restart is one.
        let mut all = stepped(30, 300 * UNIT, 300 * UNIT);
        all.extend((0..30).map(|n| info(4000 + n * 900, if n < 15 { 800 } else { 400 } * UNIT)));
        only(&check(&reads_at(QUARTER, all)), MEMORY);

        // The first hour has more memory than later.
        let body = |uptime: u64| {
            let late = if uptime < 3600 { 800 } else { 400 };
            info(uptime, late * UNIT)
        };
        let all: Vec<Value> = (0..32).map(|n| body(900 + n * 900)).collect();
        quiet(&check(&reads_at(QUARTER, all)), MEMORY);
        let from = |uptime: u64| {
            let all = (0..24).map(|n| body(uptime + n * 900)).collect();
            check(&reads_at(QUARTER, all))
        };
        indet(&from(3600), MEMORY, "24 reads over 345 minutes");
        indet(&from(3599), MEMORY, "23 reads over");
    }

    #[test]
    fn the_newest_good_read_is_judged() {
        let mut all = reads_at(QUARTER, vec![info(10_000, UNIT), info(10_900, 500 * UNIT)]);
        assert!(found(&check(&all), MEMORY).is_empty());
        all[1].devices[0].connect_error = Some("refused".to_string());
        let report = check(&all);
        assert!(says(only(&report, MEMORY), "2026-01-10T12:00:00Z"));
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
        let full = site(&[ap(1, 60, 12), ap(2, 10, 4)], READS);
        let found = with_limit(&full, UNEVEN, "radio_busy_pct", 60.0);
        assert!(found[0].falsifier().contains("below 60%"), "{found:?}");
        assert!(with_limit(&full, UNEVEN, "radio_busy_pct", 61.0).is_empty());

        let air = crowded(&at_36(), rows(&[5220, 5240]));
        assert_eq!(
            with_limit(&air, WIDE, "airtime_not_self_pct", 50.0).len(),
            1
        );
        assert!(with_limit(&air, WIDE, "airtime_not_self_pct", 51.0).is_empty());
    }
}
