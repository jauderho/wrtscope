//! Proposals: each reason for none, and the one that is made. Also the commands around them,
//! and a guard on who can use the login that writes.

#[cfg(test)]
mod t {
    use std::collections::BTreeSet;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use serde_json::{Value, json};
    use wrtscope::action::{Channel, HtMode, OldRates, Power, RadioName, Refuse, Setting};
    use wrtscope::apply::{CHANGE_SCHEMA, Change, State};
    use wrtscope::inventory::Inventory;
    use wrtscope::metrics::Metric;
    use wrtscope::propose::{Bound, Guard, Limits, MAX_SCAN_AGE_MS, Outcome, Week};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::store::Store;
    use wrtscope::types::{Mac, Site, now_unix_millis, utc};

    const T0: u64 = 1_768_046_400_000;
    const QUARTER: u64 = 900_000;
    fn propose(snapshots: &[Snapshot], limits: Limits) -> Outcome {
        wrtscope::propose::propose(snapshots, limits, &Week::default())
    }

    const LIMIT: Limits = Limits {
        airtime: Some(40.0),
        retry: None,
        signal: None,
        refuse: None,
        busy: None,
    };

    /// How an AP is, for all of its reads.
    #[derive(Clone)]
    struct Ap {
        name: &'static str,
        number: u64,
        mhz: u64,
        channel: u64,
        center: u64,
        htmode: &'static str,
        /// Percent of the time that others use.
        others: u64,
        client_airtime: bool,
    }

    const ONE: Ap = Ap {
        name: "ap-one",
        number: 1,
        mhz: 5180,
        channel: 36,
        center: 42,
        htmode: "HE80",
        others: 60,
        client_airtime: true,
    };
    const TWO: Ap = Ap {
        name: "ap-two",
        number: 2,
        mhz: 5500,
        channel: 100,
        center: 106,
        htmode: "HE80",
        others: 10,
        client_airtime: true,
    };

    fn mac(number: u64) -> String {
        // Octets 2 to 5 differ, so two numbers are never one transmitter.
        format!("02:00:00:{number:02x}:00:{number:02x}")
    }

    fn read(ap: &Ap, start: u64, n: u64) -> DeviceSnapshot {
        let list: Vec<Value> = [36, 40, 44, 48, 52, 100, 149, 153, 157, 161, 165]
            .iter()
            .map(|c| json!({"channel": c, "mhz": 5000 + 5 * c, "restricted": false}))
            .collect();
        let mut bodies = vec![
            ("system.info", json!({"uptime": 1000 + n * 900})),
            (
                "uci.wireless",
                json!({"values": {
                    "radio0": {".type": "wifi-device", ".anonymous": false, ".index": 0,
                        "channel": ap.channel.to_string(), "htmode": ap.htmode},
                    "main": {".type": "wifi-iface", ".anonymous": false, ".index": 1,
                        "device": "radio0"}}}),
            ),
            (
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"mode": "ap"}}]}}),
            ),
            (
                "hostapd.get_status:w0",
                json!({"status": "ENABLED", "freq": ap.mhz, "channel": ap.channel}),
            ),
            (
                "iwinfo.info:w0",
                json!({"htmode": ap.htmode, "center_chan1": ap.center,
                    "bssid": mac(0x10 + ap.number)}),
            ),
            (
                "iwinfo.assoclist:w0",
                // A retry index of 40% in each interval.
                json!({"results": [{"mac": mac(0x20 + ap.number), "signal": -60,
                    "connected_time": 1000 + n * 900,
                    "tx": {"packets": n * 600, "retries": n * 400, "failed": 0}}]}),
            ),
            ("iwinfo.freqlist:w0", json!({"results": list})),
            (
                "iwinfo.survey:w0",
                json!({"results": [{"mhz": ap.mhz, "active_time": 1 + n * 900_000,
                    "busy_time": n * 9000 * (ap.others + 5) + n, "tx_time": n * 9000 * 5}]}),
            ),
        ];
        let mut client = json!({"packets": {"rx": 1 + n}});
        if ap.client_airtime {
            client["airtime"] = json!({"rx": n * 1000});
        }
        bodies.push((
            "hostapd.get_clients:w0",
            json!({"clients": {mac(0x20 + ap.number): client}}),
        ));
        DeviceSnapshot {
            name: ap.name.to_string(),
            id: Some(Mac::parse(&mac(ap.number)).unwrap()),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: bodies
                .iter()
                .map(|(source, _)| FetchRecord {
                    source: (*source).to_string(),
                    outcome: FetchOutcome::Ok,
                    sent_ms: Some(start + n * QUARTER),
                    elapsed_ms: 0,
                })
                .collect(),
            responses: bodies
                .into_iter()
                .map(|(source, body)| (source.to_string(), body))
                .collect(),
        }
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

    fn heard(number: u64, channel: u64, signal: i64) -> Value {
        json!({"bssid": mac(number), "mhz": 5000 + 5 * channel, "channel": channel,
            "signal": signal})
    }

    /// Three networks on our channel, one of them ours, and one far away on 149.
    fn rows() -> Vec<Value> {
        vec![
            heard(0x31, 36, -60),
            heard(0x32, 44, -70),
            heard(0x12, 36, -40),
            heard(0x33, 149, -80),
        ]
    }

    /// 13 reads, the scan of ap-one in the first one.
    fn site(aps: &[Ap], start: u64) -> Vec<Snapshot> {
        site_of(aps, start, 13)
    }

    fn site_of(aps: &[Ap], start: u64, reads: u64) -> Vec<Snapshot> {
        let mut out: Vec<Snapshot> = (0..reads)
            .map(|n| Snapshot {
                schema: SCHEMA,
                collector: "c".to_string(),
                site: "home".to_string(),
                taken_ms: start + n * QUARTER,
                devices: aps.iter().map(|ap| read(ap, start, n)).collect(),
            })
            .collect();
        scan(&mut out, rows());
        out
    }

    fn scan(site: &mut [Snapshot], rows: Vec<Value>) {
        put(
            &mut site[0].devices[0],
            "iwinfo.scan:w0",
            json!({"results": rows}),
        );
    }

    fn reason(found: &Outcome, subject: &str) -> String {
        assert!(!found.proposals.iter().any(|p| p.subject() == subject));
        let skipped = found.skipped.iter().find(|s| s.subject == subject);
        skipped.expect(subject).reason.clone()
    }

    #[test]
    fn the_better_channel_is_proposed() {
        let found = propose(&site(&[ONE, TWO], T0), LIMIT);
        assert_eq!(found.proposals.len(), 1, "{found:?}");
        let p = &found.proposals[0];
        assert_eq!(p.address(), "wireless.radio0.channel");
        assert_eq!(
            (p.from, p.to),
            (Channel::Fixed(36).into(), Channel::Fixed(149).into())
        );
        assert_eq!(p.clients, [Mac::parse(&mac(0x21)).unwrap()]);
        assert_eq!(p.graded, "ap-one/radio0");
        assert_eq!(p.bound, Bound::Below(40.0));
        let json = serde_json::to_value(p).unwrap();
        assert_eq!(
            (&json["below"], &json["bound"]),
            (&json!(40.0), &Value::Null)
        );
        assert_eq!(json["guards"][0]["below"], json!(40.0));
        assert!((p.baseline.median - 60.0).abs() < 1e-9);
        // The other AP on this band must not get worse.
        let guard = Guard {
            metric: Metric::AirtimeNotSelf,
            subject: "ap-two/radio0".to_string(),
            bound: Bound::Below(40.0),
        };
        assert_eq!(
            (p.metric, &p.guards[..]),
            (Metric::AirtimeNotSelf, &[guard][..])
        );
        let text = p.evidence.join("\n");
        for part in [
            "60.0% of the airtime (median of 12 intervals",
            "present channel: 2 transmitters of others, the strongest at -60 dBm and 0 of our",
            "channel 149: 1 transmitters of others, the strongest at -80 dBm and none",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
        assert!(reason(&found, "ap-two/radio0").contains("no measured problem"));

        // The same evidence gives the same id. New counters do not change it, an edit does.
        let mut later = site(&[ONE, TWO], T0 + 5 * QUARTER);
        assert_eq!(propose(&later, LIMIT).proposals[0].id, p.id);
        let uci = &mut later[12].devices[0].responses["uci.wireless"];
        uci["values"]["main"]["isolate"] = json!("1");
        assert_ne!(propose(&later, LIMIT).proposals[0].id, p.id);
    }

    fn airtime(limit: f64) -> Limits {
        Limits {
            airtime: Some(limit),
            ..Limits::default()
        }
    }

    #[test]
    fn no_limit_no_proposal() {
        let found = propose(&site(&[ONE, TWO], T0), Limits::default());
        assert!(reason(&found, "site").contains(
            "airtime_not_self_pct, client_signal_dbm, refuse_weaker_than_dbm, radio_busy_pct or radio_retry_pct"
        ));
        assert!(reason(&propose(&[], LIMIT), "site").contains("no snapshot"));
        assert!(
            reason(&propose(&site(&[ONE], T0), airtime(60.1)), "ap-one/radio0")
                .contains("no measured problem")
        );
        assert_eq!(propose(&site(&[ONE], T0), airtime(60.0)).proposals.len(), 1);
    }

    #[test]
    fn each_gap_is_a_reason_for_none() {
        type Edit = fn(&mut Vec<Snapshot>);
        fn last(s: &mut [Snapshot]) -> &mut DeviceSnapshot {
            &mut s[12].devices[0]
        }
        let cases: [(&str, Edit); 17] = [
            ("intervals", |s| {
                s.remove(1);
            }),
            ("no scan", |s| {
                s[0].devices[0].responses.remove("iwinfo.scan:w0");
            }),
            ("no scan", |s| {
                s[0].taken_ms = s[12].taken_ms - MAX_SCAN_AGE_MS - 1
            }),
            ("no other network", |s| scan(s, Vec::new())),
            ("no other network", |s| scan(s, vec![heard(0x31, 36, -83)])),
            ("cannot be read", |s| {
                scan(s, vec![heard(0x31, 36, -60), json!({})])
            }),
            ("has fewer", |s| {
                scan(s, vec![heard(0x31, 36, -60), heard(0x32, 149, -60)]);
            }),
            ("permitted channels", |s| {
                last(s).responses.remove("iwinfo.freqlist:w0");
            }),
            ("has fewer", |s| {
                // One part of the 80 MHz block is not permitted.
                last(s).responses["iwinfo.freqlist:w0"]["results"][8]["restricted"] = json!(true);
            }),
            ("has fewer", |s| {
                last(s).responses["iwinfo.freqlist:w0"]["results"]
                    .as_array_mut()
                    .unwrap()
                    .remove(9);
            }),
            ("has fewer", |s| {
                // No statement is not a permission.
                last(s).responses["iwinfo.freqlist:w0"]["results"][8]
                    .as_object_mut()
                    .unwrap()
                    .remove("restricted");
            }),
            ("channel option", |s| {
                last(s).responses["uci.wireless"]["values"]["radio0"]["channel"] = json!("x");
            }),
            ("width in the config", |s| {
                last(s).responses["uci.wireless"]["values"]["radio0"]["htmode"] = json!("HE40");
            }),
            ("client or mesh", |s| {
                last(s).responses["network.wireless.status"]["radio0"]["interfaces"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"ifname": "w1", "config": {"mode": "mesh"}}));
            }),
            ("not known to be on air", |s| {
                last(s).responses["hostapd.get_status:w0"]["status"] = json!("DISABLED");
            }),
            ("MAC address", |s| last(s).id = None),
            ("frequencies of ap-two/radio0", |s| {
                s[12].devices[1].responses.remove("iwinfo.info:w0");
            }),
        ];
        for (part, edit) in cases {
            let mut all = site(&[ONE, TWO], T0);
            edit(&mut all);
            let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
            assert!(why.contains(part), "{part}: {why}");
        }
        let bound = Ap {
            client_airtime: false,
            ..ONE
        };
        let why = reason(&propose(&site(&[bound], T0), LIMIT), "ap-one/radio0");
        assert!(why.contains("upper bound"), "{why}");
        // At the edge of the age, a scan still counts.
        let mut all = site(&[ONE, TWO], T0);
        all[0].taken_ms = all[12].taken_ms - MAX_SCAN_AGE_MS;
        assert_eq!(propose(&all, LIMIT).proposals.len(), 1);
    }

    #[test]
    fn our_own_radios_and_wide_networks_count() {
        // Our second AP is on 149, so there is no free block.
        let near = Ap {
            mhz: 5745,
            channel: 149,
            center: 155,
            ..TWO
        };
        let why = reason(&propose(&site(&[ONE, near], T0), LIMIT), "ap-one/radio0");
        assert!(why.contains("none of ours"), "{why}");
        // With 20 MHz: an 80 MHz network covers 36 to 48, an HT40 one covers 157 and 161.
        let narrow = Ap {
            center: 36,
            htmode: "HE20",
            ..ONE
        };
        let mut all = site(&[narrow], T0);
        let mut wide = heard(0x31, 36, -60);
        wide["vht_operation"] = json!({"channel_width": 80, "center_freq_1": 42});
        let mut pair = heard(0x32, 161, -60);
        pair["ht_operation"] = json!({"secondary_channel_offset": "below"});
        scan(&mut all, vec![wide, pair, heard(0x33, 149, -70)]);
        assert_eq!(
            propose(&all, LIMIT).proposals[0].to,
            Channel::Fixed(153).into()
        );
    }

    /// `collect --device` reads one AP. The channel of the other one is then not known.
    #[test]
    fn an_ap_that_is_not_in_the_newest_snapshot_stops_all() {
        let mut all = site(&[ONE, TWO], T0);
        all[12].devices.truncate(1);
        let found = propose(&all, LIMIT);
        assert!(found.proposals.is_empty(), "{:?}", found.proposals);
        assert!(reason(&found, "site").contains("ap-two"));
        // An AP that was not read for more than a day is gone.
        for (n, snapshot) in all.iter_mut().enumerate().take(12) {
            if n > 0 {
                snapshot.devices.truncate(1);
            }
        }
        all[0].taken_ms = all[12].taken_ms - 24 * 3_600_000 - 1;
        assert!(
            !propose(&all, LIMIT)
                .skipped
                .iter()
                .any(|s| s.subject == "site")
        );
        all[0].taken_ms += 1;
        assert!(reason(&propose(&all, LIMIT), "site").contains("ap-two"));
    }

    #[test]
    fn at_24_only_1_6_and_11() {
        let two = Ap {
            mhz: 2412,
            channel: 1,
            center: 1,
            htmode: "HT20",
            ..ONE
        };
        let mut all = site(&[two], T0);
        let row = |number, channel: u64| json!({"bssid": mac(number), "mhz": 2407 + 5 * channel, "signal": -60});
        scan(
            &mut all,
            vec![row(0x31, 1), row(0x32, 1), row(0x33, 3), row(0x34, 8)],
        );
        let list: Vec<Value> = (1..=13u64)
            .map(|c| json!({"mhz": 2407 + 5 * c, "restricted": false}))
            .collect();
        put(
            &mut all[12].devices[0],
            "iwinfo.freqlist:w0",
            json!({"results": list}),
        );
        // 3 and 8 touch 6. 8 touches 11 too, so 11 has one and 6 has two.
        assert_eq!(
            propose(&all, LIMIT).proposals[0].to,
            Channel::Fixed(11).into()
        );
    }

    // --- Networks of one transmitter ---

    #[test]
    fn the_networks_of_one_transmitter_count_once() {
        let row = |bssid: &str, channel: u64, signal: i64| json!({"bssid": bssid, "mhz": 5000 + 5 * channel, "signal": signal});
        let one_unit = [
            row("02:aa:bb:cc:dd:01", 36, -60),
            row("06:aa:bb:cc:dd:01", 36, -61),
            row("02:aa:bb:cc:dd:02", 36, -62),
        ];
        let two_units = [heard(0x31, 149, -60), heard(0x32, 149, -60)];
        let mut all = site(&[ONE], T0);
        scan(
            &mut all,
            one_unit.iter().chain(&two_units).cloned().collect(),
        );
        let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
        assert!(why.contains("has fewer"), "{why}");
    }

    // --- Our own APs that do not hear each other ---

    /// ap-one and five more APs of a large house, 40 MHz wide.
    fn house(channels: [u64; 5]) -> Vec<Snapshot> {
        let at = |name, number, channel| Ap {
            name,
            number,
            mhz: 5000 + 5 * channel,
            channel,
            center: channel + 2,
            htmode: "HE40",
            others: 10,
            client_airtime: true,
        };
        let one = Ap {
            center: 38,
            htmode: "HE40",
            ..ONE
        };
        let names = ["ap-two", "ap-three", "ap-four", "ap-five", "ap-six"];
        let mut aps = vec![one];
        aps.extend(
            names
                .iter()
                .zip(2..)
                .zip(channels)
                .map(|((name, number), channel)| at(name, number, channel)),
        );
        let mut all = site(&aps, T0);
        scan(&mut all, two_on_36_and_one_on_157());
        // Each other AP hears a network, and not ap-one.
        for device in &mut all[0].devices[1..] {
            put(
                device,
                "iwinfo.scan:w0",
                json!({"results": [heard(0x39, 36, -90)]}),
            );
        }
        all
    }

    fn two_on_36_and_one_on_157() -> Vec<Value> {
        vec![
            heard(0x31, 36, -60),
            heard(0x32, 36, -70),
            heard(0x33, 157, -70),
        ]
    }

    #[test]
    fn a_channel_of_own_aps_out_of_range_can_be_proposed() {
        let found = propose(&house([44, 44, 149, 149, 157]), LIMIT);
        let p = &found.proposals[0];
        assert_eq!(p.to, Channel::Fixed(44).into(), "{found:?}");
        let text = p.evidence.join("\n");
        for part in [
            "and 0 of our radios",
            "channel 44: 0 transmitters of others",
            "also used by our AP ap-three/radio0, ap-two/radio0, out of range: the two do not \
             hear each other",
        ] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    #[test]
    fn a_channel_without_own_aps_is_preferred() {
        // 157 has a network of others. 44 and 149 have only our APs, out of range.
        let found = propose(&house([44, 44, 149, 149, 149]), LIMIT);
        let p = &found.proposals[0];
        assert_eq!(p.to, Channel::Fixed(157).into(), "{found:?}");
        assert!(p.evidence.join("\n").contains("none of our radios"));
    }

    #[test]
    fn an_own_ap_that_may_be_in_range_refuses_its_channel() {
        let channels = [44, 44, 149, 149, 157];
        // No scan of ap-three, ap-five and ap-six: one AP on each candidate is not known.
        let mut all = house(channels);
        for device in [2, 4, 5] {
            all[0].devices[device].responses.remove("iwinfo.scan:w0");
        }
        let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
        assert!(why.contains("none of ours"), "{why}");
        // One direction is enough: each of them hears ap-one.
        let mut all = house(channels);
        for device in [2, 4, 5] {
            put(
                &mut all[0].devices[device],
                "iwinfo.scan:w0",
                json!({"results": [heard(0x11, 36, -75)]}),
            );
        }
        let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
        assert!(why.contains("none of ours"), "{why}");
    }

    #[test]
    fn an_own_ap_out_of_range_on_the_present_channel_does_not_count() {
        // One network of others on 36 and one on 149, and our second AP on 36.
        let near = Ap {
            mhz: 5180,
            channel: 36,
            center: 42,
            ..TWO
        };
        let mut all = site(&[ONE, near], T0);
        let rows = vec![heard(0x31, 36, -60), heard(0x33, 149, -80)];
        scan(&mut all, rows.clone());
        // Its scan is not known, so it counts and 149 is better.
        assert_eq!(
            propose(&all, LIMIT).proposals[0].to,
            Channel::Fixed(149).into()
        );
        put(
            &mut all[0].devices[1],
            "iwinfo.scan:w0",
            json!({"results": rows}),
        );
        let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
        assert!(why.contains("has fewer"), "{why}");
    }

    /// The mesh interface keeps the channel, but the AP that could be heard is down.
    #[test]
    fn an_own_ap_that_was_off_air_at_the_scan_is_not_out_of_range() {
        let near = Ap {
            mhz: 5180,
            channel: 36,
            center: 42,
            ..TWO
        };
        let mut all = site(&[ONE, near], T0);
        let rows = vec![heard(0x31, 36, -60), heard(0x33, 149, -80)];
        scan(&mut all, rows.clone());
        put(
            &mut all[0].devices[1],
            "iwinfo.scan:w0",
            json!({"results": rows}),
        );
        for snapshot in &mut all {
            let d = &mut snapshot.devices[1];
            d.responses["network.wireless.status"]["radio0"]["interfaces"]
                .as_array_mut()
                .unwrap()
                .push(json!({"ifname": "w1", "config": {"mode": "mesh"}}));
            put(
                d,
                "iwinfo.info:w1",
                json!({"htmode": "HE80", "center_chan1": 42, "channel": 36, "frequency": 5180}),
            );
        }
        assert!(propose(&all, LIMIT).proposals.is_empty());
        all[0].devices[1].responses["hostapd.get_status:w0"]["status"] = json!("DISABLED");
        assert_eq!(
            propose(&all, LIMIT).proposals[0].to,
            Channel::Fixed(149).into()
        );
    }

    #[test]
    fn a_radio_of_the_same_device_is_never_out_of_range() {
        let mut all = site(&[ONE], T0);
        for (n, snapshot) in all.iter_mut().enumerate() {
            let d = &mut snapshot.devices[0];
            d.responses["network.wireless.status"]["radio1"] =
                json!({"interfaces": [{"ifname": "w1", "config": {"mode": "ap"}}]});
            put(
                d,
                "hostapd.get_status:w1",
                json!({"status": "ENABLED", "freq": 5745, "channel": 149}),
            );
            put(
                d,
                "iwinfo.info:w1",
                json!({"htmode": "HE80", "center_chan1": 155, "bssid": mac(0x41)}),
            );
            if n == 0 {
                put(d, "iwinfo.scan:w1", json!({"results": rows()}));
            }
        }
        let why = reason(&propose(&all, LIMIT), "ap-one/radio0");
        assert!(why.contains("none of ours"), "{why}");
    }

    // --- A narrower width ---

    /// Not busy enough for a channel, and quiet enough to lose half of the width.
    const WIDE: Ap = Ap { others: 30, ..ONE };

    const BOTH: Limits = Limits {
        airtime: Some(40.0),
        retry: Some(30.0),
        signal: None,
        refuse: None,
        busy: None,
    };

    fn retry(limit: f64) -> Limits {
        Limits {
            airtime: None,
            retry: Some(limit),
            signal: None,
            refuse: None,
            busy: None,
        }
    }

    fn htmode(text: &str) -> Setting {
        HtMode::parse(text).unwrap().into()
    }

    fn width_reason(found: &Outcome, subject: &str) -> String {
        assert!(!found.proposals.iter().any(|p| p.subject() == subject));
        let mut all = found.skipped.iter().filter(|s| s.subject == subject);
        let reason = all.find_map(|s| s.reason.strip_prefix("width: "));
        reason.expect(subject).to_string()
    }

    #[test]
    fn the_width_proposal_says_why() {
        let found = propose(&site(&[WIDE, TWO], T0), BOTH);
        let p = &found.proposals[0];
        assert_eq!(p.address(), "wireless.radio0.htmode");
        assert_eq!((p.from, p.to), (htmode("HE80"), htmode("HE40")));
        assert_eq!(p.clients, [Mac::parse(&mac(0x21)).unwrap()]);
        assert_eq!(p.metric, Metric::RadioRetry);
        assert_eq!(p.bound, Bound::Below(30.0));
        assert!((p.baseline.median - 40.0).abs() < 1e-9);
        assert_eq!(p.baseline.samples, 12);
        let guard = Guard {
            metric: Metric::AirtimeBusy,
            subject: "ap-one/radio0".to_string(),
            bound: Bound::Below(70.0),
        };
        assert_eq!(p.guards, [guard]);
        assert_eq!(
            p.evidence[..3],
            [
                "the retry index of the radio is 40.0% (median of 12 intervals, p10 40.0%, p90 \
                 40.0%), your limit is 30.0%",
                "in the present 80 MHz: 2 transmitters of others, the strongest at -60 dBm and 0 \
                 of our radios",
                "in the 40 MHz that stay: 1 transmitters of others, the strongest at -60 dBm and \
                 0 of our radios",
            ]
        );
        assert!(p.evidence[3].starts_with("scan of "), "{}", p.evidence[3]);
        assert_eq!(
            p.evidence[4..],
            [
                "the highest speed falls to about half",
                "the cause is not proven: clients that are far away also cause retries",
            ]
        );
        // The channel says why it has none.
        let own: Vec<&str> = found
            .skipped
            .iter()
            .filter(|s| s.subject == "ap-one/radio0")
            .map(|s| s.reason.as_str())
            .collect();
        assert_eq!(own.len(), 1, "{own:?}");
        assert!(own[0].starts_with("no measured problem: others use 30.0%"));
    }

    #[test]
    fn the_channel_comes_first() {
        let busy = Ap { others: 50, ..ONE };
        let all = site(std::slice::from_ref(&busy), T0);
        let width = propose(&all, retry(30.0));
        assert_eq!(width.proposals[0].to, htmode("HE40"), "{width:?}");
        let found = propose(&all, BOTH);
        assert_eq!(found.proposals.len(), 1);
        assert_eq!(found.proposals[0].to, Channel::Fixed(149).into());
        assert!(found.skipped.is_empty(), "{:?}", found.skipped);
        // As much on 149 as here: no channel is better.
        let mut all = site(&[busy], T0);
        let mut rows = rows();
        rows.extend([heard(0x34, 149, -80), heard(0x35, 149, -80)]);
        scan(&mut all, rows);
        let found = propose(&all, BOTH);
        assert_eq!(found.proposals[0].to, htmode("HE40"), "{found:?}");
        assert!(found.skipped[0].reason.contains("has fewer"), "{found:?}");
        // Without the retry limit nothing is said about the width.
        let found = propose(&all, LIMIT);
        assert!(found.proposals.is_empty());
        assert_eq!(found.skipped.len(), 1);
        assert!(!found.skipped[0].reason.starts_with("width: "));
    }

    #[test]
    fn each_gap_is_a_reason_for_no_width() {
        type Edit = fn(&mut Vec<Snapshot>);
        fn last(s: &mut [Snapshot]) -> &mut DeviceSnapshot {
            &mut s[12].devices[0]
        }
        fn option(s: &mut [Snapshot], name: &str, value: &str) {
            last(s).responses["uci.wireless"]["values"]["radio0"][name] = json!(value);
        }
        let cases: [(&str, Edit); 20] = [
            ("client or mesh", |s| {
                last(s).responses["network.wireless.status"]["radio0"]["interfaces"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"ifname": "w1", "config": {"mode": "mesh"}}));
            }),
            ("not known to be on air", |s| {
                last(s).responses["hostapd.get_status:w0"]["status"] = json!("DISABLED");
            }),
            ("frequencies are not known", |s| {
                last(s).responses["iwinfo.info:w0"]
                    .as_object_mut()
                    .unwrap()
                    .remove("htmode");
            }),
            ("MAC address", |s| last(s).id = None),
            ("name of the radio", |s| {
                let status = &mut last(s).responses["network.wireless.status"];
                let radio = status["radio0"].take();
                *status = json!({"radio 0": radio});
            }),
            ("uci.wireless is not known", |s| {
                last(s).responses.remove("uci.wireless");
            }),
            ("width in the config", |s| option(s, "htmode", "HE40")),
            ("6 GHz is not supported", |s| {
                last(s).responses["hostapd.get_status:w0"]["freq"] = json!(5975);
                last(s).responses["iwinfo.info:w0"]["center_chan1"] = json!(7);
            }),
            ("the channel is automatic", |s| option(s, "channel", "auto")),
            ("not the channel on air", |s| option(s, "channel", "40")),
            ("not one that wrtscope can change", |s| {
                option(s, "htmode", "he80");
            }),
            ("11 intervals on this channel with a retry index", |s| {
                s.remove(1);
            }),
            ("no scan", |s| {
                s[0].devices[0].responses.remove("iwinfo.scan:w0");
            }),
            ("no scan", |s| {
                s[0].taken_ms = s[12].taken_ms - MAX_SCAN_AGE_MS - 1
            }),
            ("no other network", |s| scan(s, Vec::new())),
            ("no other network", |s| scan(s, vec![heard(0x31, 44, -83)])),
            ("no other network", |s| scan(s, vec![heard(0x12, 44, -40)])),
            ("cannot be read", |s| {
                scan(s, vec![heard(0x31, 44, -60), json!({})])
            }),
            ("not a part of the present one", |s| {
                for snapshot in s {
                    snapshot.devices[0].responses["iwinfo.info:w0"]["center_chan1"] = json!(44);
                }
            }),
            ("only in the part that would be dropped", |s| {
                scan(s, vec![heard(0x31, 36, -60), heard(0x33, 149, -80)]);
            }),
        ];
        for (part, edit) in cases {
            let mut all = site(&[WIDE, TWO], T0);
            edit(&mut all);
            let found = propose(&all, retry(30.0));
            let subject = if part == "name of the radio" {
                "ap-one/radio 0"
            } else {
                "ap-one/radio0"
            };
            let why = width_reason(&found, subject);
            assert!(why.contains(part), "{part}: {why}");
        }
        let only = |ap: Ap, limits: Limits| {
            width_reason(&propose(&site(&[ap], T0), limits), "ap-one/radio0")
        };
        let narrow = Ap {
            center: 36,
            htmode: "HE20",
            ..WIDE
        };
        assert_eq!(only(narrow, retry(30.0)), "the radio already uses 20 MHz");
        assert_eq!(
            only(WIDE, retry(40.1)),
            "no measured problem: the retry index is 40.0%, the limit is 40.1%"
        );
        let blind = Ap {
            client_airtime: false,
            ..WIDE
        };
        assert!(only(blind, retry(30.0)).contains("airtime of our own clients is not known"));
        // Busy 65% and our own 5%: exactly 70% at half the width.
        let full = Ap { others: 60, ..ONE };
        assert_eq!(
            only(full, retry(30.0)),
            "at half the width the radio could be busy 70% of the time"
        );
        // Two busy hours of many quiet ones are enough to refuse.
        let mut all = site(&[WIDE], T0);
        for (extra, snapshot) in (1..).zip(&mut all[11..]) {
            let row = &mut snapshot.devices[0].responses["iwinfo.survey:w0"]["results"][0];
            row["busy_time"] = json!(row["busy_time"].as_u64().unwrap() + extra * 405_000);
        }
        let why = width_reason(&propose(&all, retry(30.0)), "ap-one/radio0");
        assert!(why.contains("could be busy"), "{why}");
        // At the edge of both limits there is a proposal.
        let edge = Ap { others: 59, ..ONE };
        let found = propose(&site(&[edge], T0), retry(40.0));
        assert_eq!(found.proposals.len(), 1, "{found:?}");
    }

    #[test]
    fn our_own_radios_in_the_dropped_part_count_when_they_can_be_in_range() {
        let near = Ap {
            mhz: 5220,
            channel: 44,
            center: 44,
            htmode: "HE20",
            ..TWO
        };
        let mut all = site(&[WIDE, near], T0);
        scan(&mut all, vec![heard(0x31, 36, -60)]);
        // Its scan is not known, so it can be in range.
        let found = propose(&all, retry(30.0));
        let p = &found.proposals[0];
        assert_eq!(p.subject(), "ap-one/radio0", "{found:?}");
        assert!(p.evidence[1].ends_with("and 1 of our radios"), "{p:?}");
        assert!(p.evidence[2].ends_with("and 0 of our radios"), "{p:?}");
        put(
            &mut all[0].devices[1],
            "iwinfo.scan:w0",
            json!({"results": [heard(0x39, 36, -90)]}),
        );
        let why = width_reason(&propose(&all, retry(30.0)), "ap-one/radio0");
        assert!(why.contains("only in the part"), "{why}");
    }

    #[test]
    fn each_band_and_width_steps_down_once() {
        let g2 = Ap {
            mhz: 2437,
            channel: 6,
            center: 8,
            htmode: "HT40",
            ..WIDE
        };
        let mut all = site(&[g2], T0);
        scan(
            &mut all,
            vec![json!({"bssid": mac(0x31), "mhz": 2462, "signal": -60})],
        );
        let found = propose(&all, retry(30.0));
        assert_eq!(found.proposals[0].to, htmode("HT20"), "{found:?}");
        let wide = Ap {
            center: 50,
            htmode: "HE160",
            ..WIDE
        };
        let mut all = site(&[wide], T0);
        scan(&mut all, vec![heard(0x31, 52, -60)]);
        let found = propose(&all, retry(30.0));
        assert_eq!(found.proposals[0].to, htmode("HE80"), "{found:?}");
    }

    // --- The commands ---

    struct Home(tempfile::TempDir);

    impl Home {
        fn new(extra: &str, snapshots: &[Snapshot]) -> Self {
            let home = Home(tempfile::tempdir().unwrap());
            // Port 1 of this computer: nothing answers there.
            let text = format!(
                "site = \"home\"\ndata_dir = \"data\"\n[improve]\nairtime_not_self_pct = 40\n\
                 [[device]]\nname = \"ap-one\"\nurl = \"https://127.0.0.1:1\"\nrole = \"ap\"\n{extra}\n\
                 [[device]]\nname = \"ap-two\"\nurl = \"https://127.0.0.1:2\"\nrole = \"ap\"\n"
            );
            let config = home.0.path().join("config.toml");
            std::fs::write(&config, text).unwrap();
            std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
            let store = home.store();
            for snapshot in snapshots {
                store.append(snapshot).unwrap();
            }
            home
        }

        fn store(&self) -> Store {
            Store::create(&self.0.path().join("data"), &Site::parse("home").unwrap()).unwrap()
        }

        fn run(&self, args: &[&str]) -> (i32, String, String) {
            let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
                .env_clear()
                .env("HOME", self.0.path())
                .env("WRTSCOPE_CONFIG", self.0.path().join("config.toml"))
                .env("WRTSCOPE_PASSWORD", "x")
                .env("WRTSCOPE_APPLY_PASSWORD", "y")
                .current_dir(self.0.path())
                .args(args)
                .output()
                .unwrap();
            let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
            (
                output.status.code().unwrap(),
                text(output.stdout),
                text(output.stderr),
            )
        }
    }

    const ASK: &str = "changes = \"ask\"";

    fn fresh() -> Vec<Snapshot> {
        site(
            &[ONE, TWO],
            now_unix_millis().unwrap() - 12 * QUARTER - 60_000,
        )
    }

    fn change(id: &str, state: State) -> Change {
        Change {
            schema: CHANGE_SCHEMA,
            id: id.to_string(),
            at_ms: T0,
            state,
            why: "because".to_string(),
            device: "ap-one".to_string(),
            mac: Mac::parse(&mac(1)).unwrap(),
            radio: RadioName::parse("radio0").unwrap(),
            from: Channel::Fixed(36).into(),
            to: Channel::Fixed(149).into(),
            approved: "--approve".to_string(),
            evidence: Vec::new(),
            prediction: None,
            undoes: None,
            timer_s: None,
        }
    }

    #[test]
    fn propose_and_dryrun_send_nothing() {
        let snapshots = fresh();
        let id = propose(&snapshots, LIMIT).proposals[0].id.clone();
        let home = Home::new(ASK, &snapshots);
        let (code, out, _) = home.run(&["propose"]);
        assert_eq!(code, 1, "{out}");
        assert!(out.starts_with(&format!(
            "{id} ap-one\n  wireless.radio0.channel: 36 -> 149\n"
        )));
        assert!(
            out.contains("1 clients lose the connection for some seconds"),
            "{out}"
        );
        let (code, out, err) = home.run(&["apply", &id, "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        for call in [
            "uci set ",
            "uci apply {\"rollback\":true,\"timeout\":90}",
            "uci confirm",
        ] {
            assert!(out.contains(call), "{out}");
        }
        assert!(home.store().changes().unwrap().0.is_empty());
        assert!(home.store().ledger().unwrap().0.is_empty());
    }

    fn add_retry_limit(home: &Home, value: &str) {
        let path = home.0.path().join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let with = format!("[improve]\nradio_retry_pct = {value}\n");
        std::fs::write(&path, text.replace("[improve]\n", &with)).unwrap();
    }

    #[test]
    fn a_width_proposal_and_its_dryrun() {
        let snapshots = site(
            &[WIDE, TWO],
            now_unix_millis().unwrap() - 12 * QUARTER - 60_000,
        );
        let id = propose(&snapshots, BOTH).proposals[0].id.clone();
        let home = Home::new(ASK, &snapshots);
        add_retry_limit(&home, "30");
        let (code, out, err) = home.run(&["apply", &id, "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        for part in [
            "wireless.radio0.htmode: HE80 -> HE40\n",
            "expected: median radio.retry_index of ap-one/radio0 below 30.0% in the next 24 hours",
            "must not get worse: airtime.busy of ap-one/radio0 stays below 70.0%",
            "sets wireless.radio0.htmode to HE80 again",
            "\"values\":{\"htmode\":\"HE40\"}",
            "uci apply {\"rollback\":true,\"timeout\":90}",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert!(home.store().changes().unwrap().0.is_empty());
    }

    #[test]
    fn the_retry_limit_is_checked() {
        for bad in ["0.9", "101"] {
            let home = Home::new(ASK, &[]);
            add_retry_limit(&home, bad);
            let (code, _, err) = home.run(&["propose"]);
            assert_eq!(code, 2, "{bad}");
            assert!(err.contains("radio_retry_pct must be 1 to 100"), "{err}");
        }
        for good in ["1", "100"] {
            let home = Home::new(ASK, &[]);
            add_retry_limit(&home, good);
            let inventory = Inventory::load(&home.0.path().join("config.toml")).unwrap();
            assert_eq!(inventory.retry_limit, good.parse().ok());
        }
    }

    // --- Less power, for a sticky client ---

    const SIGNAL: Limits = Limits {
        airtime: None,
        retry: None,
        signal: Some(-72.0),
        refuse: None,
        busy: None,
    };

    /// The weak client of ap-one, a strong one, and a third one that some tests add.
    fn weak() -> String {
        mac(0x21)
    }
    fn strong() -> String {
        mac(0x51)
    }
    fn third() -> String {
        mac(0x61)
    }

    /// Sets the signal of a client of ap-one in one read. A client that is new gets counters, so
    /// that it gives a retry index. `None` removes the client.
    fn signal(site: &mut [Snapshot], read: usize, client: &str, level: Option<i64>) {
        let n = u64::try_from(read).unwrap();
        let body = &mut site[read].devices[0].responses["iwinfo.assoclist:w0"];
        let rows = body["results"].as_array_mut().unwrap();
        let found = rows.iter().position(|row| row["mac"] == client);
        match (found, level) {
            (Some(row), Some(level)) => rows[row]["signal"] = json!(level),
            (Some(row), None) => {
                rows.remove(row);
            }
            (None, Some(level)) => rows.push(json!({"mac": client, "signal": level,
                "connected_time": 1000 + n * 900,
                "tx": {"packets": n * 600, "retries": n * 400, "failed": 0}})),
            (None, None) => {}
        }
    }

    /// How DAWN says in one read that the AP with this number hears a client.
    fn hears(site: &mut [Snapshot], read: usize, client: &str, ap: u64, level: i64) {
        let body = &mut site[read].devices[0].responses["dawn.get_hearing_map"];
        body["net-a"][client][mac(0x10 + ap)] = json!({ "signal": level });
    }

    /// ap-one sends with 23 dBm. Its client is at -75 dBm, ap-two hears it at -60 dBm. A second
    /// client is near.
    fn sticky(aps: &[Ap], start: u64, reads: u64) -> Vec<Snapshot> {
        let mut all = site_of(aps, start, reads);
        for read in 0..all.len() {
            for device in &mut all[read].devices {
                let status = &mut device.responses["network.wireless.status"];
                status["radio0"]["interfaces"][0]["config"]["ssid"] = json!("net-a");
            }
            let one = &mut all[read].devices[0];
            one.responses["iwinfo.info:w0"]["txpower"] = json!(23);
            let levels: Vec<Value> = (0..=23).map(|dbm| json!({ "dbm": dbm })).collect();
            put(one, "iwinfo.txpowerlist:w0", json!({ "results": levels }));
            put(one, "dawn.get_hearing_map", json!({"net-a": {}}));
            signal(&mut all, read, &weak(), Some(-75));
            signal(&mut all, read, &strong(), Some(-50));
            hears(&mut all, read, &weak(), 2, -60);
        }
        all
    }

    fn usual() -> Vec<Snapshot> {
        sticky(&[WIDE, TWO], T0, 13)
    }

    fn power_reason(found: &Outcome) -> String {
        assert!(found.proposals.is_empty(), "{:?}", found.proposals);
        let mut all = found
            .skipped
            .iter()
            .filter(|s| s.subject == "ap-one/radio0");
        let reason = all.find_map(|s| s.reason.strip_prefix("power: "));
        reason.expect("a reason").to_string()
    }

    fn graded(found: &Outcome) -> String {
        assert_eq!(found.proposals.len(), 1, "{found:?}");
        found.proposals[0].graded.clone()
    }

    #[test]
    fn less_power_for_a_sticky_client() {
        let mut all = usual();
        let found = propose(&all, SIGNAL);
        assert_eq!(graded(&found), weak());
        let p = &found.proposals[0];
        assert_eq!(p.subject(), "ap-one/radio0");
        assert_eq!(p.address(), "wireless.radio0.txpower");
        assert_eq!((p.from, p.to), (Power::Unset.into(), Power::Dbm(20).into()));
        assert_eq!(p.metric, Metric::ClientSignal);
        assert_eq!(p.bound, Bound::Above(-72.0));
        assert_eq!(p.baseline.samples, 13);
        assert!((p.baseline.median + 75.0).abs() < 1e-9);
        let guard = Guard {
            metric: Metric::RadioRetry,
            subject: "ap-one/radio0".to_string(),
            bound: Bound::Below(50.0),
        };
        assert_eq!(p.guards, [guard]);
        assert_eq!(p.clients.len(), 2);
        assert_eq!(
            p.evidence,
            [
                format!(
                    "{} has -75.0 dBm at ap-one (median of 13 reads, p10 -75.0 dBm, p90 -75.0 \
                     dBm), your limit is -72.0 dBm",
                    weak()
                ),
                "ap-two hears it at -60.0 dBm on the same band, 15.0 dB better, in 13 reads. The \
                 map can hold old values"
                    .to_string(),
                "the radio sends with 23 dBm, and txpower is not set".to_string(),
                "1 other clients of this radio, the weakest at -50.0 dBm".to_string(),
                "the client selects its AP: less power makes a move more likely, but does not \
                 force it"
                    .to_string(),
            ]
        );
        let json = serde_json::to_value(p).unwrap();
        assert_eq!(
            (&json["above"], &json["to"]),
            (&json!(-72.0), &json!({"dbm": 20}))
        );

        for snapshot in &mut all {
            let one = &mut snapshot.devices[0];
            one.responses["uci.wireless"]["values"]["radio0"]["txpower"] = json!("23");
        }
        for read in 0..13 {
            signal(&mut all, read, &strong(), None);
        }
        // The harm is seen in the retries of the weak client alone.
        let found = propose(&all, SIGNAL);
        let p = &found.proposals[0];
        assert_eq!(p.from, Power::Dbm(23).into());
        assert_eq!(
            p.evidence[2..4],
            [
                "the radio sends with 23 dBm, and txpower is set to 23 dBm",
                "no other client of this radio",
            ]
        );
    }

    #[test]
    fn the_edges_of_a_sticky_client() {
        // At the limit, and 1 dB above it.
        for (level, proposed) in [(-72, true), (-71, false)] {
            let mut all = usual();
            for read in 0..13 {
                signal(&mut all, read, &weak(), Some(level));
            }
            let found = propose(&all, SIGNAL);
            assert_eq!(found.proposals.len(), usize::from(proposed), "{level}");
        }
        // 6 dB better, and 5.
        for (there, proposed) in [(-69, true), (-70, false)] {
            let mut all = usual();
            for read in 0..13 {
                hears(&mut all, read, &weak(), 2, there);
            }
            let found = propose(&all, SIGNAL);
            assert_eq!(found.proposals.len(), usize::from(proposed), "{there}");
        }
        // 12 reads of the client, and 11. The other client gives the retry index.
        for (gone, proposed) in [(8, true), (9, false)] {
            let mut all = sticky(&[WIDE, TWO], T0, 20);
            for read in 0..gone {
                signal(&mut all, read, &weak(), None);
            }
            let found = propose(&all, SIGNAL);
            assert_eq!(found.proposals.len(), usize::from(proposed), "{gone}");
        }
        // Better in 12 reads and in half of them, in 11 reads, and in less than half.
        for (reads, better, proposed) in [
            (13, 12, true),
            (13, 11, false),
            (24, 12, true),
            (25, 12, false),
        ] {
            let mut all = sticky(&[WIDE, TWO], T0, reads);
            for read in better..all.len() {
                hears(&mut all, read, &weak(), 2, -75);
            }
            let found = propose(&all, SIGNAL);
            assert_eq!(
                found.proposals.len(),
                usize::from(proposed),
                "{better} of {reads}: {found:?}"
            );
        }
        // Another client can be cut off at 3 dB above the limit, and not at 4.
        for (level, refused) in [(-69, true), (-68, false)] {
            let mut all = usual();
            for read in 0..13 {
                signal(&mut all, read, &strong(), Some(level));
            }
            let found = propose(&all, SIGNAL);
            if refused {
                assert_eq!(
                    power_reason(&found),
                    format!(
                        "the client {} is at -69.0 dBm and no other AP is known to hear it \
                         better, so less power can cut it off",
                        strong()
                    )
                );
            } else {
                assert_eq!(graded(&found), weak());
            }
        }
        // A weak client that was here in 2 old reads was only passing. In 3 it counts, and so
        // does one that is here now.
        for (reads, proposed) in [(&[0, 1][..], true), (&[0, 1, 2], false), (&[12], false)] {
            let mut all = usual();
            for read in reads {
                signal(&mut all, *read, &third(), Some(-80));
            }
            let found = propose(&all, SIGNAL);
            assert_eq!(found.proposals.len(), usize::from(proposed), "{reads:?}");
        }
    }

    #[test]
    fn each_gap_is_a_reason_for_no_less_power() {
        type Edit = fn(&mut Vec<Snapshot>);
        fn each(s: &mut [Snapshot], source: &str, edit: fn(&mut Value)) {
            for snapshot in s {
                edit(&mut snapshot.devices[0].responses[source]);
            }
        }
        fn last(s: &mut [Snapshot]) -> &mut DeviceSnapshot {
            &mut s[12].devices[0]
        }
        fn txpower(s: &mut [Snapshot], value: &str) {
            last(s).responses["uci.wireless"]["values"]["radio0"]["txpower"] = json!(value);
        }
        fn on_air(s: &mut [Snapshot], dbm: i64) {
            last(s).responses["iwinfo.info:w0"]["txpower"] = json!(dbm);
        }
        let cases: [(&str, Edit); 18] = [
            ("the channel is automatic", |s| {
                last(s).responses["uci.wireless"]["values"]["radio0"]["channel"] = json!("auto");
            }),
            ("not known to be on air", |s| {
                last(s).responses["hostapd.get_status:w0"]["status"] = json!("DISABLED");
            }),
            ("MAC address", |s| last(s).id = None),
            ("no other AP of ours is on this band", |s| {
                s[12].devices[1].responses["hostapd.get_status:w0"]["status"] = json!("DISABLED");
            }),
            ("no other AP of ours is on this band", |s| {
                s[12].devices[1].responses["network.wireless.status"]["radio0"]["disabled"] =
                    json!(true);
            }),
            ("not a number from 0 to 40", |s| txpower(s, "auto")),
            ("the power on air is not known", |s| {
                last(s).responses["iwinfo.info:w0"]
                    .as_object_mut()
                    .unwrap()
                    .remove("txpower");
            }),
            ("the power on air is not known", |s| on_air(s, 0)),
            ("the power in the config is not the power on air", |s| {
                txpower(s, "20");
            }),
            ("not the channel on air", |s| {
                last(s).responses["uci.wireless"]["values"]["radio0"]["channel"] = json!("40");
            }),
            ("the power is already low", |s| on_air(s, 12)),
            ("above what wrtscope can set", |s| on_air(s, 44)),
            ("the list of power levels is not known", |s| {
                last(s).responses.remove("iwinfo.txpowerlist:w0");
            }),
            ("no power level of 20 dBm", |s| {
                last(s).responses["iwinfo.txpowerlist:w0"] =
                    json!({"results": [{"dbm": 19}, {"dbm": 23}]});
            }),
            ("needs DAWN or usteer", |s| {
                for snapshot in s {
                    snapshot.devices[0].responses.remove("dawn.get_hearing_map");
                }
            }),
            // Another SSID is often another band, and the client cannot move to it.
            ("no measured problem", |s| {
                each(s, "dawn.get_hearing_map", |map| {
                    *map = json!({"net-b": map["net-a"].take()});
                });
            }),
            ("does not hear the client well enough", |s| {
                *s = sticky(&[WIDE, TWO], T0, 20);
                for read in 0..4 {
                    signal(s, read, &weak(), Some(-55));
                }
            }),
            (
                "0 intervals on this channel with a retry index are recorded",
                |s| {
                    each(s, "iwinfo.assoclist:w0", |body| {
                        for row in body["results"].as_array_mut().unwrap() {
                            row["tx"]["packets"] = json!(0);
                            row["tx"]["retries"] = json!(0);
                        }
                    });
                },
            ),
        ];
        for (part, edit) in cases {
            let mut all = usual();
            edit(&mut all);
            let why = power_reason(&propose(&all, SIGNAL));
            assert!(why.contains(part), "{part}: {why}");
        }
        // 13 - 3 is the least power that can be set.
        let mut all = usual();
        on_air(&mut all, 13);
        assert_eq!(propose(&all, SIGNAL).proposals[0].to, Power::Dbm(10).into());
        assert_eq!(
            power_reason(&propose(&sticky(&[WIDE], T0, 13), SIGNAL)),
            "no other AP of ours is on this band"
        );
    }

    #[test]
    fn an_ap_on_the_other_band_proves_nothing() {
        let low = Ap {
            mhz: 2412,
            channel: 1,
            center: 1,
            htmode: "HT20",
            ..TWO
        };
        assert_eq!(
            power_reason(&propose(&sticky(&[WIDE, low.clone()], T0, 13), SIGNAL)),
            "no other AP of ours is on this band"
        );
        // A third AP on 5 GHz does not hear the client. ap-two on 2.4 GHz does.
        let third_ap = Ap {
            name: "ap-three",
            number: 3,
            ..TWO
        };
        let all = sticky(&[WIDE, low, third_ap], T0, 13);
        assert_eq!(
            power_reason(&propose(&all, SIGNAL)),
            "no measured problem: no client is at or below -72.0 dBm here while another AP hears \
             it 6 dB better in 12 reads"
        );
    }

    #[test]
    fn the_other_band_of_an_ap_with_two_radios_proves_nothing() {
        let mut all = usual();
        for read in 0..13 {
            let two = &mut all[read].devices[1];
            two.responses["network.wireless.status"]["radio1"] = json!({"interfaces":
                [{"ifname": "w1", "config": {"mode": "ap", "ssid": "net-a"}}]});
            put(
                two,
                "hostapd.get_status:w1",
                json!({"status": "ENABLED", "freq": 2412, "channel": 1}),
            );
            put(
                two,
                "iwinfo.info:w1",
                json!({"htmode": "HT20", "center_chan1": 1, "bssid": mac(0x41)}),
            );
            // Its 5 GHz radio hears the client 1 dB better, its 2.4 GHz radio 15 dB.
            hears(&mut all, read, &weak(), 2, -74);
            hears(&mut all, read, &weak(), 0x31, -60);
        }
        let why = power_reason(&propose(&all, SIGNAL));
        assert!(why.starts_with("no measured problem"), "{why}");
    }

    #[test]
    fn a_client_that_left_is_not_sticky() {
        let mut all = usual();
        signal(&mut all, 12, &weak(), None);
        let why = power_reason(&propose(&all, SIGNAL));
        // It is still a client that can be cut off.
        assert!(why.starts_with("no measured problem"), "{why}");
    }

    #[test]
    fn of_two_sticky_clients_the_one_with_more_to_gain() {
        let two = |level| {
            let mut all = usual();
            for read in 0..13 {
                signal(&mut all, read, &third(), Some(-75));
                hears(&mut all, read, &third(), 2, level);
            }
            graded(&propose(&all, SIGNAL))
        };
        assert_eq!(two(-55), third());
        assert_eq!(two(-65), weak());
        // As much for both: the first MAC.
        assert_eq!(two(-60), weak());
    }

    #[test]
    fn the_channel_then_the_power_then_the_width() {
        let all_limits = Limits {
            airtime: Some(40.0),
            retry: Some(30.0),
            signal: Some(-72.0),
            refuse: None,
            busy: None,
        };
        let busy = sticky(&[ONE, TWO], T0, 13);
        let found = propose(&busy, all_limits);
        assert_eq!(found.proposals[0].to, Channel::Fixed(149).into());
        assert!(!found.skipped.iter().any(|s| s.subject == "ap-one/radio0"));
        let quiet = usual();
        assert_eq!(
            propose(&quiet, all_limits).proposals[0].to,
            Power::Dbm(20).into()
        );
        let mut near = usual();
        for read in 0..13 {
            signal(&mut near, read, &weak(), Some(-60));
        }
        let found = propose(&near, all_limits);
        assert_eq!(found.proposals[0].to, htmode("HE40"), "{found:?}");
        let own: Vec<&str> = found
            .skipped
            .iter()
            .filter(|s| s.subject == "ap-one/radio0")
            .map(|s| s.reason.as_str())
            .collect();
        assert!(own[1].starts_with("power: no measured problem"), "{own:?}");
        // Without the signal limit nothing is said about the power.
        let found = propose(&quiet, BOTH);
        assert!(
            !found
                .skipped
                .iter()
                .any(|s| s.reason.starts_with("power: "))
        );
    }

    fn add_signal_limit(home: &Home, value: &str) {
        let path = home.0.path().join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let with = format!("[improve]\nclient_signal_dbm = {value}\n");
        std::fs::write(&path, text.replace("[improve]\n", &with)).unwrap();
    }

    #[test]
    fn a_power_proposal_and_its_dryrun() {
        let snapshots = sticky(
            &[WIDE, TWO],
            now_unix_millis().unwrap() - 12 * QUARTER - 60_000,
            13,
        );
        let id = graded_id(&snapshots);
        let home = Home::new(ASK, &snapshots);
        add_signal_limit(&home, "-72");
        let (code, out, err) = home.run(&["apply", &id, "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        for part in [
            "wireless.radio0.txpower: not set -> 20 dBm\n",
            &format!(
                "expected: median client.signal of {} above -72.0 dBm in the next 24 hours",
                weak()
            ),
            "must not get worse: radio.retry_index of ap-one/radio0 stays below 50.0%",
            "sets wireless.radio0.txpower to not set again",
            "\"values\":{\"txpower\":\"20\"}",
            "uci apply {\"rollback\":true,\"timeout\":90}",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
        assert!(home.store().changes().unwrap().0.is_empty());

        let kept = Change {
            from: Power::Unset.into(),
            to: Power::Dbm(20).into(),
            ..change("c-1@1", State::Kept)
        };
        let added = home.store().append_change(&kept, |_, _| None);
        added.unwrap().unwrap();
        let (code, out, _) = home.run(&["undo", "c-1@1", "--dryrun"]);
        assert_eq!(code, 0);
        assert!(
            out.contains("wireless.radio0.txpower: 20 dBm -> not set"),
            "{out}"
        );
        assert!(out.contains("\"values\":{\"txpower\":\"\"}"), "{out}");
    }

    fn graded_id(snapshots: &[Snapshot]) -> String {
        propose(snapshots, SIGNAL).proposals[0].id.clone()
    }

    #[test]
    fn the_signal_limit_is_checked() {
        for (bad, part) in [
            ("-96", "client_signal_dbm must be -95 to -40"),
            ("-39", "client_signal_dbm must be -95 to -40"),
            ("\"weak\"", "wrong value"),
        ] {
            let home = Home::new(ASK, &[]);
            add_signal_limit(&home, bad);
            let (code, _, err) = home.run(&["propose"]);
            assert_eq!(code, 2, "{bad}");
            assert!(err.contains(part), "{bad}: {err}");
        }
        for good in ["-95", "-40"] {
            let home = Home::new(ASK, &[]);
            add_signal_limit(&home, good);
            let inventory = Inventory::load(&home.0.path().join("config.toml")).unwrap();
            assert_eq!(inventory.signal_limit, good.parse().ok());
        }
    }

    const REFUSE: Limits = Limits {
        airtime: None,
        retry: None,
        signal: None,
        refuse: Some(-80),
        busy: None,
    };

    /// As `usual`, but the client is at -85 dBm.
    fn far(start: u64) -> Vec<Snapshot> {
        let mut all = sticky(&[WIDE, TWO], start, 13);
        for read in 0..13 {
            signal(&mut all, read, &weak(), Some(-85));
        }
        all
    }

    /// The newest read again each 30 minutes, for the 7 days before it: 48 reads in each day.
    fn days_before(all: &[Snapshot]) -> Vec<Snapshot> {
        let last = all.last().unwrap();
        let mut out: Vec<Snapshot> = (0..7 * 48)
            .map(|n| {
                let mut copy = last.clone();
                copy.taken_ms -= n * 2 * QUARTER;
                copy
            })
            .collect();
        out.reverse();
        out
    }

    fn with_week(all: &[Snapshot], before: &[Snapshot]) -> Outcome {
        let mut week = Week::new(REFUSE.refuse);
        before.iter().for_each(|s| week.add(s));
        wrtscope::propose::propose(all, REFUSE, &week)
    }

    fn refuse_reason(found: &Outcome) -> String {
        assert!(found.proposals.is_empty(), "{:?}", found.proposals);
        let mut all = found
            .skipped
            .iter()
            .filter(|s| s.subject == "ap-one/radio0");
        let reason = all.find_map(|s| s.reason.strip_prefix("weak clients: "));
        reason.expect("a reason").to_string()
    }

    #[test]
    fn a_limit_for_a_client_that_stays_weak() {
        let all = far(T0);
        let found = with_week(&all, &days_before(&all));
        assert_eq!(graded(&found), weak());
        let p = &found.proposals[0];
        assert_eq!(p.address(), "wireless.radio0.rssi_reject_assoc_rssi");
        assert_eq!(
            (p.from, p.to),
            (Refuse::Never.into(), Refuse::Below(-80).into())
        );
        assert_eq!(p.metric, Metric::ClientSignal);
        assert_eq!(p.bound, Bound::Above(-80.0));
        let guard = Guard {
            metric: Metric::RadioRetry,
            subject: "ap-one/radio0".to_string(),
            bound: Bound::Below(50.0),
        };
        assert_eq!(p.guards, [guard]);
        assert!(p.evidence[0].ends_with("your limit is -80.0 dBm"));
        assert!(p.evidence[1].starts_with("ap-two hears it at -60.0 dBm"));
        assert_eq!(
            p.evidence[2],
            "in the last week, 1 clients were near or below the limit here, and another AP heard \
             each of them well in all but at most 2 reads"
        );
        assert!(p.evidence[3].contains("can be locked out"));
        assert!(p.evidence[4].contains("without MBO"));
    }

    #[test]
    fn the_limit_needs_a_client_below_it() {
        // hostapd accepts a client that is exactly at the limit.
        for (level, proposed) in [(-81, true), (-80, false)] {
            let mut all = far(T0);
            for read in 0..13 {
                signal(&mut all, read, &weak(), Some(level));
            }
            let found = with_week(&all, &days_before(&all));
            assert_eq!(found.proposals.len(), usize::from(proposed), "{level}");
        }
    }

    #[test]
    fn the_limit_needs_a_full_week() {
        let all = far(T0);
        let before = days_before(&all);
        let short =
            "a week of client signals is needed, and 6 of the last 7 days have 48 reads or more";
        // The oldest day has 47 reads, and then a day in the middle.
        assert_eq!(refuse_reason(&with_week(&all, &before[1..])), short);
        let mut gap = before.clone();
        gap.remove(150);
        assert_eq!(refuse_reason(&with_week(&all, &gap)), short);
        // A read twice is one read.
        gap.push(gap[149].clone());
        assert_eq!(refuse_reason(&with_week(&all, &gap)), short);
        // A read without the hearing map, or without the list of clients, says nothing.
        for source in ["dawn.get_hearing_map", "iwinfo.assoclist:w0"] {
            let mut blind = before.clone();
            blind[150].devices[0].responses.remove(source);
            assert_eq!(refuse_reason(&with_week(&all, &blind)), short, "{source}");
        }
        let why = refuse_reason(&propose(&all, REFUSE));
        assert!(why.contains("and 0 of the last 7 days"), "{why}");
        // A week that was counted for another limit proves nothing.
        let mut other = Week::new(Some(-85));
        before.iter().for_each(|s| other.add(s));
        let found = wrtscope::propose::propose(&all, REFUSE, &other);
        assert!(refuse_reason(&found).starts_with("a week of client signals"));
    }

    /// The same facts as the DAWN map of the first device, as usteer replies.
    fn as_usteer(site: &mut [Snapshot]) {
        for snapshot in site {
            let one = &mut snapshot.devices[0];
            let map = one.responses.remove("dawn.get_hearing_map").unwrap();
            one.records.retain(|r| r.source != "dawn.get_hearing_map");
            let mut record = one.records[0].clone();
            record.source = "dawn.get_hearing_map".to_string();
            record.outcome = FetchOutcome::Absent;
            one.records.push(record);
            let (mut clients, mut nodes) = (json!({}), json!({}));
            for ap in 2..4 {
                let node = format!("192.0.2.{ap}#hostapd.w0");
                nodes[&node] = json!({"bssid": mac(0x10 + ap), "ssid": "net-a"});
            }
            for (client, aps) in map["net-a"].as_object().unwrap() {
                for ap in 2..4 {
                    if let Some(body) = aps.get(mac(0x10 + ap)) {
                        clients[client][format!("192.0.2.{ap}#hostapd.w0")] = body.clone();
                    }
                }
            }
            put(one, "usteer.get_clients", clients);
            put(one, "usteer.remote_info", nodes);
        }
    }

    #[test]
    fn usteer_gives_the_same_actions_as_dawn() {
        let dawn = far(T0);
        let mut usteer = dawn.clone();
        as_usteer(&mut usteer);
        let week = |all: &[Snapshot], usteer: bool| {
            let mut before = days_before(&dawn);
            if usteer {
                as_usteer(&mut before);
            }
            with_week(all, &before)
        };
        let expected = format!("{:?}", week(&dawn, false));
        assert!(expected.contains("rssi_reject_assoc_rssi") || expected.contains("Refuse"));
        assert_eq!(format!("{:?}", week(&usteer, true)), expected);
    }

    #[test]
    fn a_client_that_has_no_other_ap_stops_the_limit() {
        let all = far(T0);
        let with = |reads: usize, level: i64, there: Option<i64>| {
            let mut before = days_before(&all);
            for read in 0..reads {
                signal(&mut before, read, &third(), Some(level));
                if let Some(there) = there {
                    hears(&mut before, read, &third(), 2, there);
                }
            }
            with_week(&all, &before)
        };
        assert_eq!(
            refuse_reason(&with(3, -88, None)),
            format!(
                "the client {} was weak here in 3 reads of the last week (lowest -88 dBm) while \
                 no other AP was known to hear it well, so the limit can lock it out",
                third()
            )
        );
        assert_eq!(with(2, -88, None).proposals.len(), 1);
        // Up to 3 dB above the limit is near it.
        assert!(refuse_reason(&with(3, -78, None)).contains("lock it out"));
        assert_eq!(with(3, -77, None).proposals.len(), 1);
        // The other AP must hear it 6 dB above the limit.
        assert!(refuse_reason(&with(3, -88, Some(-75))).contains("lock it out"));
        assert_eq!(with(3, -88, Some(-74)).proposals.len(), 1);
    }

    #[test]
    fn the_limit_needs_a_radio_that_has_none_and_stays_on_its_channel() {
        for (option, value, reason) in [
            (
                "rssi_reject_assoc_rssi",
                "-85",
                "the radio already has a limit for weak clients",
            ),
            (
                "rssi_reject_assoc_rssi",
                "0",
                "the radio already has a limit for weak clients",
            ),
            (
                "channel",
                "auto",
                "the channel is automatic, so the radio could move at the same time",
            ),
        ] {
            let mut all = far(T0);
            for s in &mut all {
                let one = &mut s.devices[0].responses["uci.wireless"];
                one["values"]["radio0"][option] = json!(value);
            }
            let found = with_week(&all, &days_before(&all));
            assert_eq!(refuse_reason(&found), reason, "{option} {value}");
        }
        let mut alone = sticky(&[WIDE], T0, 13);
        for read in 0..13 {
            signal(&mut alone, read, &weak(), Some(-85));
        }
        assert_eq!(
            refuse_reason(&with_week(&alone, &days_before(&alone))),
            "no other AP of ours is on this band"
        );
    }

    #[test]
    fn the_limit_comes_after_the_power_and_before_the_width() {
        let all = far(T0);
        let mut week = Week::new(REFUSE.refuse);
        days_before(&all).iter().for_each(|s| week.add(s));
        let limits = Limits {
            airtime: None,
            retry: Some(30.0),
            signal: Some(-72.0),
            refuse: Some(-80),
            busy: None,
        };
        let first = |limits| wrtscope::propose::propose(&all, limits, &week).proposals[0].to;
        assert_eq!(first(limits), Power::Dbm(20).into());
        let no_power = Limits {
            signal: None,
            ..limits
        };
        assert_eq!(first(no_power), Refuse::Below(-80).into());
    }

    fn add_refuse_limit(home: &Home, value: &str) {
        let path = home.0.path().join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let with = format!("[improve]\nrefuse_weaker_than_dbm = {value}\n");
        std::fs::write(&path, text.replace("[improve]\n", &with)).unwrap();
    }

    #[test]
    fn a_limit_proposal_reads_the_whole_week_from_the_store() {
        let all = far(now_unix_millis().unwrap() - 12 * QUARTER - 60_000);
        let mut before = days_before(&all);
        // The newest reads are in `all` too.
        before.retain(|s| s.taken_ms < all[0].taken_ms);
        for read in 0..3 {
            signal(&mut before, read, &third(), Some(-88));
        }
        let store = |before: &[Snapshot]| {
            let mut stored = before.to_vec();
            stored.extend(all.iter().cloned());
            let home = Home::new(ASK, &stored);
            add_refuse_limit(&home, "-80");
            home
        };
        let (code, out, err) = store(&before).run(&["propose"]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains("in 3 reads of the last week"), "{out}");

        for read in 0..3 {
            signal(&mut before, read, &third(), None);
        }
        let home = store(&before);
        let (code, out, err) = home.run(&["propose", "--json"]);
        assert_eq!(code, 1, "{out}{err}");
        let found: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(found["proposals"][0]["to"], json!({"below": -80}));
        let id = found["proposals"][0]["id"].as_str().unwrap();
        let (code, out, err) = home.run(&["apply", id, "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        for part in [
            "wireless.radio0.rssi_reject_assoc_rssi: not set -> -80 dBm\n",
            "\"values\":{\"rssi_reject_assoc_rssi\":\"-80\"}",
            "sets wireless.radio0.rssi_reject_assoc_rssi to not set again",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
    }

    #[test]
    fn the_limit_for_weak_clients_is_checked() {
        let range = "refuse_weaker_than_dbm must be a whole number from -90 to -75";
        for (bad, part) in [("-91", range), ("-74", range), ("-80.5", "wrong value")] {
            let home = Home::new(ASK, &[]);
            add_refuse_limit(&home, bad);
            let (code, _, err) = home.run(&["propose"]);
            assert_eq!(code, 2, "{bad}");
            assert!(err.contains(part), "{bad}: {err}");
        }
        for good in ["-90", "-75"] {
            let home = Home::new(ASK, &[]);
            add_refuse_limit(&home, good);
            let inventory = Inventory::load(&home.0.path().join("config.toml")).unwrap();
            assert_eq!(inventory.refuse_limit, good.parse().ok());
        }
    }

    const RATES: Limits = Limits {
        airtime: None,
        retry: None,
        signal: None,
        refuse: None,
        busy: Some(50.0),
    };

    const LOW: Ap = Ap {
        mhz: 2412,
        channel: 1,
        center: 1,
        htmode: "HT20",
        ..ONE
    };

    fn edit(all: &mut [Snapshot], source: &str, change: impl Fn(&mut Value)) {
        for snapshot in all {
            change(&mut snapshot.devices[0].responses[source]);
        }
    }

    /// ap-one permits 802.11b rates at 2.4 GHz. It is busy, and its client uses 802.11n.
    fn old(start: u64) -> Vec<Snapshot> {
        let mut all = site_of(&[LOW], start, 13);
        edit(&mut all, "uci.wireless", |body| {
            body["values"]["radio0"]["legacy_rates"] = json!("1");
        });
        edit(&mut all, "hostapd.get_clients:w0", |body| {
            body["clients"][mac(0x21)]["ht"] = json!(true);
        });
        all
    }

    fn rates_with(all: &[Snapshot], before: &[Snapshot]) -> Outcome {
        let mut week = Week::new(None);
        before.iter().for_each(|s| week.add(s));
        wrtscope::propose::propose(all, RATES, &week)
    }

    fn rates_reason(found: &Outcome) -> String {
        assert!(found.proposals.is_empty(), "{:?}", found.proposals);
        let reason = found.skipped[0].reason.strip_prefix("old rates: ");
        reason.expect("a reason").to_string()
    }

    #[test]
    fn old_rates_go_off_on_a_busy_radio() {
        let all = old(T0);
        let found = rates_with(&all, &days_before(&all));
        assert_eq!(found.proposals.len(), 1, "{found:?}");
        let p = &found.proposals[0];
        assert_eq!(p.address(), "wireless.radio0.legacy_rates");
        assert_eq!((p.from, p.to), (OldRates::On.into(), OldRates::Off.into()));
        assert_eq!(p.metric, Metric::AirtimeTx);
        assert_eq!(p.graded, "ap-one/radio0");
        let Bound::Below(bound) = p.bound else {
            panic!("{:?}", p.bound)
        };
        assert!((bound - 5.0).abs() < 0.1, "{bound}");
        assert_eq!(p.guards[0].metric, Metric::RadioRetry);
        assert_eq!(
            p.evidence[2],
            "in the last week, each of the 1 clients of this radio used a newer standard than \
             802.11b"
        );
        assert!(p.evidence[3].contains("cannot connect any more"));
        // The owner's limit decides what is busy.
        let quiet = Limits {
            busy: Some(99.0),
            ..RATES
        };
        let mut week = Week::new(None);
        days_before(&all).iter().for_each(|s| week.add(s));
        let found = wrtscope::propose::propose(&all, quiet, &week);
        assert!(rates_reason(&found).starts_with("no measured problem"));
    }

    #[test]
    fn a_client_that_can_need_old_rates_stops_the_change() {
        let all = old(T0);
        // The client of one read in the week, by its rates in kbit/s.
        let with = |rx: u64, tx: u64, ht: bool| {
            let mut before = days_before(&all);
            let body = &mut before[100].devices[0].responses["iwinfo.assoclist:w0"];
            body["results"].as_array_mut().unwrap().push(json!({
                "mac": third(), "signal": -60,
                "rx": {"rate": rx, "ht": ht}, "tx": {"rate": tx}}));
            rates_with(&all, &before)
        };
        assert_eq!(
            rates_reason(&with(11_000, 1000, false)),
            format!(
                "the client {} was here in the last week and never showed a rate above 11 Mbit/s, \
                 so it can need the 802.11b rates",
                third()
            )
        );
        for (rx, tx, ht) in [
            (12_000, 1000, false),
            (1000, 54_000, false),
            (1000, 1000, true),
        ] {
            assert_eq!(with(rx, tx, ht).proposals.len(), 1, "{rx} {tx} {ht}");
        }
    }

    #[test]
    fn old_rates_need_a_week_of_clients() {
        let all = old(T0);
        let before = days_before(&all);
        let short = "a week of clients is needed, and 6 of the last 7 days have 48 reads or more";
        assert_eq!(rates_reason(&rates_with(&all, &before[1..])), short);
        let mut blind = before.clone();
        blind[150].devices[0]
            .responses
            .remove("iwinfo.assoclist:w0");
        assert_eq!(rates_reason(&rates_with(&all, &blind)), short);
    }

    #[test]
    fn old_rates_need_a_radio_where_only_that_option_counts() {
        for (option, value, reason) in [
            (
                "legacy_rates",
                json!("0"),
                "legacy_rates is not 1, so there is nothing to turn off",
            ),
            (
                "legacy_rates",
                json!("true"),
                "legacy_rates is not 1, so there is nothing to turn off",
            ),
            (
                "cell_density",
                json!("2"),
                "cell_density also selects the rates",
            ),
            (
                "require_mode",
                json!("n"),
                "require_mode also selects the rates",
            ),
            (
                "basic_rate",
                json!(["1000"]),
                "basic_rate also selects the rates",
            ),
            (
                "channel",
                json!("auto"),
                "the channel is automatic, so the radio could move at the same time",
            ),
        ] {
            let mut all = old(T0);
            edit(&mut all, "uci.wireless", |body| {
                body["values"]["radio0"][option] = value.clone();
            });
            let found = rates_with(&all, &days_before(&all));
            assert_eq!(rates_reason(&found), reason, "{option}");
        }
        for density in ["0", "1"] {
            let mut all = old(T0);
            edit(&mut all, "uci.wireless", |body| {
                body["values"]["radio0"]["cell_density"] = json!(density);
            });
            assert_eq!(rates_with(&all, &days_before(&all)).proposals.len(), 1);
        }
        let high = site_of(&[ONE], T0, 13);
        assert_eq!(
            rates_reason(&rates_with(&high, &days_before(&high))),
            "only 2.4 GHz has 802.11b rates"
        );
    }

    #[test]
    fn a_radio_that_sends_almost_nothing_gains_nothing() {
        let mut all = old(T0);
        for (n, snapshot) in all.iter_mut().enumerate() {
            let body = &mut snapshot.devices[0].responses["iwinfo.survey:w0"];
            // 0.9% of the time.
            body["results"][0]["tx_time"] = json!(n * 8100);
        }
        assert_eq!(
            rates_reason(&rates_with(&all, &days_before(&all))),
            "the radio itself sends too little for a gain"
        );
    }

    #[test]
    fn an_old_rates_proposal_from_the_store() {
        let all = old(now_unix_millis().unwrap() - 12 * QUARTER - 60_000);
        let mut stored = days_before(&all);
        stored.retain(|s| s.taken_ms < all[0].taken_ms);
        stored.extend(all.iter().cloned());
        let with = |value: &str| {
            let home = Home::new(ASK, &stored);
            let path = home.0.path().join("config.toml");
            let text = std::fs::read_to_string(&path).unwrap();
            let limit = format!("[improve]\nradio_busy_pct = {value}\n");
            std::fs::write(&path, text.replace("[improve]\n", &limit)).unwrap();
            home
        };
        let home = with("50");
        let (_, out, err) = home.run(&["propose", "--json"]);
        let found: Value = serde_json::from_str(&out).expect(&err);
        assert_eq!(found["proposals"][0]["to"], "old_rates_off", "{out}");
        let id = found["proposals"][0]["id"].as_str().unwrap();
        let (code, out, err) = home.run(&["apply", id, "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        for part in [
            "wireless.radio0.legacy_rates: 1 -> 0\n",
            "\"values\":{\"legacy_rates\":\"0\"}",
            "sets wireless.radio0.legacy_rates to 1 again",
        ] {
            assert!(out.contains(part), "{part}: {out}");
        }
        for bad in ["0.5", "101"] {
            let (code, _, err) = with(bad).run(&["propose"]);
            assert_eq!(code, 2);
            assert!(err.contains("radio_busy_pct must be 1 to 100"), "{err}");
        }
    }

    #[test]
    fn apply_needs_a_person_and_permission() {
        let snapshots = fresh();
        let id = propose(&snapshots, LIMIT).proposals[0].id.clone();
        let home = Home::new(ASK, &snapshots);
        let refused = |home: &Home, args: &[&str], part: &str| {
            let (code, out, err) = home.run(args);
            assert_eq!(code, 2, "{out}");
            assert!(err.contains(part), "{part}: {err}");
            assert!(home.store().changes().unwrap().0.iter().all(|c| c.id != id));
            assert!(home.store().ledger().unwrap().0.is_empty());
        };
        // No terminal, and no approval.
        refused(&home, &["apply", &id], "a person must approve");
        refused(&home, &["apply", &id, "--approve", "c-0"], "another id");
        refused(
            &home,
            &["apply", "c-0", "--approve", "c-0"],
            "no proposal c-0 now",
        );
        // Approved, and the device does not answer. Nothing is written down.
        refused(&home, &["apply", &id, "--approve", &id], "write login");

        let never = Home::new("", &snapshots);
        refused(
            &never,
            &["apply", &id, "--approve", &id],
            "not permitted on ap-one",
        );
        for (state, part) in [
            (State::Open, "not settled"),
            (State::Started, "not settled"),
            (State::RolledBack, "was rolled back"),
        ] {
            let home = Home::new(ASK, &snapshots);
            let line = change("c-1@1", state);
            home.store()
                .append_change(&line, |_, _| None)
                .unwrap()
                .unwrap();
            refused(&home, &["apply", &id, "--approve", &id], part);
        }
        let old = Home::new(ASK, &site(&[ONE, TWO], T0));
        refused(
            &old,
            &["apply", &id, "--approve", &id],
            "older than 30 minutes",
        );
    }

    /// `--at` some seconds from now. `during` runs while the command waits.
    fn apply_later(home: &Home, id: &str, during: impl FnOnce()) -> String {
        let start = utc(now_unix_millis().unwrap() + 3000);
        std::thread::scope(|scope| {
            let args = ["apply", id, "--approve", id, "--at", &start];
            let waiting = scope.spawn(move || {
                let begun = std::time::Instant::now();
                (home.run(&args), begun.elapsed())
            });
            std::thread::sleep(std::time::Duration::from_secs(1));
            assert!(!waiting.is_finished());
            during();
            let ((code, out, err), time) = waiting.join().unwrap();
            assert_eq!(code, 2, "{out}");
            assert!(time.as_secs() >= 2, "{time:?}");
            assert!(err.contains(&format!("waiting until {start}")), "{err}");
            err
        })
    }

    fn approved() -> (Vec<Snapshot>, String, Home) {
        let snapshots = fresh();
        let id = propose(&snapshots, LIMIT).proposals[0].id.clone();
        let home = Home::new(ASK, &snapshots);
        (snapshots, id, home)
    }

    #[test]
    fn a_later_start_goes_on_when_nothing_changed() {
        let (_, id, home) = approved();
        // As far as the device, which does not answer.
        let err = apply_later(&home, &id, || {});
        assert!(err.contains("write login"), "{err}");
    }

    #[test]
    fn a_later_start_sees_an_edit_of_the_config() {
        let (snapshots, id, home) = approved();
        let err = apply_later(&home, &id, || {
            let mut newest = snapshots[12].clone();
            newest.taken_ms += 30_000;
            let uci = &mut newest.devices[0].responses["uci.wireless"];
            uci["values"]["main"]["isolate"] = json!("1");
            home.store().append(&newest).unwrap();
        });
        assert!(err.contains("nothing was changed"), "{err}");
        assert!(err.contains("there is no proposal"), "{err}");
    }

    #[test]
    fn a_later_start_sees_another_change() {
        let (_, id, home) = approved();
        let err = apply_later(&home, &id, || {
            let line = change("c-1@1", State::Open);
            let added = home.store().append_change(&line, |_, _| None);
            added.unwrap().unwrap();
        });
        assert!(err.contains("not settled"), "{err}");
        assert!(home.store().ledger().unwrap().0.is_empty());
    }

    #[test]
    fn a_later_start_is_shown_and_refused_early() {
        let (_, id, home) = approved();
        let (code, out, err) = home.run(&["apply", &id, "--at", "90m", "--dryrun"]);
        assert_eq!(code, 0, "{err}");
        assert!(out.contains(", in 1 h 30 min, when this proposal"), "{out}");
        for (args, part) in [
            // Without an approval, so that a fault here cannot wait for a day.
            (&["--at", "25h"][..], "24 hours"),
            (&["--at", "3m"], "a person must approve"),
        ] {
            let (code, _, err) = home.run(&[&["apply", id.as_str()], args].concat());
            assert_eq!(code, 2);
            assert!(err.contains(part), "{part}: {err}");
        }
        // A password that is missing is found before the wait.
        let output = Command::new(env!("CARGO_BIN_EXE_wrtscope"))
            .env_clear()
            .env("HOME", home.0.path())
            .env("WRTSCOPE_CONFIG", home.0.path().join("config.toml"))
            .env("WRTSCOPE_APPLY_PASSWORD", "y")
            .current_dir(home.0.path())
            .args(["apply", &id, "--approve", &id, "--at", "3m"])
            .output()
            .unwrap();
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(err.contains("WRTSCOPE_PASSWORD"), "{err}");
        assert!(!err.contains("waiting until"), "{err}");
    }

    #[test]
    fn undo_and_changes() {
        let home = Home::new(ASK, &fresh());
        let (code, out, _) = home.run(&["changes"]);
        assert_eq!((code, out.as_str()), (0, "no change is recorded\n"));
        let add = |c: &Change| {
            let added = home.store().append_change(c, |_, _| None);
            added.unwrap().unwrap();
        };
        add(&change("c-1@1", State::Kept));
        add(&change("c-2@2", State::RolledBack));
        let (code, out, _) = home.run(&["undo", "c-1@1", "--dryrun"]);
        assert_eq!(code, 0);
        assert!(out.contains("wireless.radio0.channel: 149 -> 36"), "{out}");
        assert!(out.contains("\"values\":{\"channel\":\"36\"}"), "{out}");
        for (args, part) in [
            (&["undo", "c-1@1"][..], "a person must approve"),
            (&["undo", "c-2@2", "--dryrun"], "kept or open"),
            (&["undo", "c-9@9"], "no change c-9@9"),
            (&["changes", "--clear", "c-1@1"], "can be cleared"),
            (&["changes", "--resolve", "c-1@1"], "settled"),
        ] {
            let (code, _, err) = home.run(args);
            assert_eq!(code, 2, "{args:?}");
            assert!(err.contains(part), "{args:?}: {err}");
        }
        let (code, out, _) = home.run(&["changes", "--clear", "c-2@2"]);
        assert_eq!(code, 0);
        assert!(out.starts_with("CLEARED c-2@2 ap-one"), "{out}");
        assert_eq!(home.run(&["changes"]).0, 0);
        add(&change("c-3@3", State::Started));
        let (code, out, _) = home.run(&["changes"]);
        assert_eq!(code, 1, "an open change needs attention");
        assert_eq!(out.matches("wireless.radio0.channel: 36 -> 149").count(), 3);
    }

    #[test]
    fn the_write_login_needs_care_in_the_config() {
        let snapshots = fresh();
        for (extra, part) in [
            ("changes = \"yes\"", "never or ask"),
            (
                "changes = \"ask\"\napply_username = \"wrtscope\"",
                "another login",
            ),
            (
                "changes = \"ask\"\ntls_insecure = true",
                "checked certificate",
            ),
            ("apply_username = \"x\"", "needs changes"),
        ] {
            let home = Home::new(extra, &snapshots);
            let (code, _, err) = home.run(&["propose"]);
            assert_eq!(code, 2, "{extra}");
            assert!(err.contains(part), "{extra}: {err}");
        }
    }

    #[test]
    fn the_write_login_has_its_own_password() {
        let home = Home::new(ASK, &[]);
        let inventory = Inventory::load(&home.0.path().join("config.toml")).unwrap();
        let time = inventory.timeout;
        let only = |name: &'static str| move |v: &str| (v == name).then(|| name.to_string());
        let [one, two] = &inventory.devices[..] else {
            panic!("two devices");
        };
        let error = one
            .apply_access(time, &only("WRTSCOPE_PASSWORD"))
            .unwrap_err();
        assert!(error.to_string().contains("WRTSCOPE_APPLY_PASSWORD_AP_ONE"));
        assert!(one.access(time, &only("WRTSCOPE_APPLY_PASSWORD")).is_err());
        for name in ["WRTSCOPE_APPLY_PASSWORD", "WRTSCOPE_APPLY_PASSWORD_AP_ONE"] {
            let access = one.apply_access(time, &only(name)).unwrap();
            assert_eq!(
                (access.username.as_str(), access.password.as_str()),
                ("wrtscope-apply", name)
            );
        }
        let error = two
            .apply_access(time, &only("WRTSCOPE_APPLY_PASSWORD"))
            .unwrap_err();
        assert!(error.to_string().contains("not permitted on ap-two"));
    }

    /// `src/**/*.rs`, without `src/transport.rs`, that name the session that can write.
    #[test]
    fn only_apply_and_undo_can_write() {
        fn walk(dir: &Path, out: &mut BTreeSet<String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    let text = std::fs::read_to_string(&path).unwrap();
                    if text.contains("WriteSession") || text.contains("apply_access(") {
                        out.insert(path.file_name().unwrap().to_string_lossy().into_owned());
                    }
                }
            }
        }
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        walk(&src, &mut found);
        // `inventory` makes the login, and `doctor` lists what it may do with a read session.
        let want = ["change.rs", "doctor.rs", "inventory.rs", "transport.rs"];
        assert_eq!(found.iter().map(String::as_str).collect::<Vec<_>>(), want);
        let change = std::fs::read_to_string(src.join("cli/change.rs")).unwrap();
        assert_eq!(change.matches("WriteSession::connect").count(), 1);
        let doctor = std::fs::read_to_string(src.join("cli/doctor.rs")).unwrap();
        assert!(!doctor.contains("WriteSession"));
    }
}
