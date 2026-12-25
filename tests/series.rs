//! Counter differences: no reset, restart or roam gives a negative or invented value.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::series::{
        Interval, airtime, client_deltas, client_points, cpu_percent, hourly, median, percent,
        port_deltas, temperatures, tracks, trim,
    };
    use wrtscope::types::Mac;

    const QUARTER_MS: u64 = 900_000;
    const ASSOC: &str = "iwinfo.assoclist:w0";
    const SURVEY: &str = "iwinfo.survey:w0";
    const CLIENTS: &str = "hostapd.get_clients:w0";
    const STATUS: &str = "hostapd.get_status:w0";
    const PORTS: &str = "network.device.status";
    const FLAPS: &str = "file:/sys/class/net/lan1/carrier_changes";
    const CPU: &str = "file:/proc/stat";

    /// Read number `n` of a device with steady counters, 15 minutes apart.
    fn device(n: u64) -> DeviceSnapshot {
        let seconds = n * 900;
        let responses: Map<String, Value> = [
            ("system.info", json!({"uptime": 10_000 + seconds})),
            (
                "network.wireless.status",
                json!({"radio0": {"interfaces": [{"ifname": "w0", "config": {"mode": "ap"}}]}}),
            ),
            (
                STATUS,
                json!({"status": "ENABLED", "freq": 2437, "channel": 6}),
            ),
            (
                ASSOC,
                json!({"results": [{"mac": "02:00:00:00:00:01", "signal": -60, "signal_avg": -61,
                    "inactive": 10, "connected_time": 5_000 + seconds, "rx": {"rate": 6000},
                    "tx": {"packets": 100 + n * 1000, "retries": 50 + n * 100, "failed": n}}]}),
            ),
            (
                SURVEY,
                json!({"results": [{"mhz": 2412, "active_time": 1}, {"mhz": 2437,
                    "active_time": 7 + n * 900_000, "busy_time": 5 + n * 450_000,
                    "tx_time": 3 + n * 90_000, "rx_time": n * 800_000}]}),
            ),
            (
                CLIENTS,
                json!({"clients": {"02:00:00:00:00:01": {"airtime": {"rx": 9 + n * 90_000_000},
                    "packets": {"rx": 4 + n * 500}}}}),
            ),
            (
                PORTS,
                json!({"lan1": {"link-supported": ["1000baseT-F"],
                    "statistics": {"rx_errors": n * 2, "tx_errors": n}}, "lo": {},
                    "lan1.2": {"link-supported": ["1000baseT-F"]}}),
            ),
            (FLAPS, json!({"data": format!("{}\n", n * 4)})),
            (
                CPU,
                json!({"data": format!("cpu  {} 0 0 {} 0 0 0 0 0 0\ncpu0 1 1\n", n * 30, n * 70)}),
            ),
        ]
        .into_iter()
        .map(|(name, body)| (name.to_string(), body))
        .collect();
        DeviceSnapshot {
            name: "ap".to_string(),
            id: Some(Mac::parse("02:00:00:00:00:99").unwrap()),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: responses
                .keys()
                .map(|source| FetchRecord {
                    source: source.clone(),
                    outcome: FetchOutcome::Ok,
                    sent_ms: Some(n * QUARTER_MS + 1),
                    elapsed_ms: 0,
                })
                .collect(),
            responses,
        }
    }

    fn snapshots(devices: Vec<DeviceSnapshot>) -> Vec<Snapshot> {
        (0u64..)
            .zip(devices)
            .map(|(n, d)| Snapshot {
                schema: SCHEMA,
                collector: "c".to_string(),
                site: "s".to_string(),
                taken_ms: n * QUARTER_MS,
                devices: vec![d],
            })
            .collect()
    }

    fn with(change: impl Fn(&mut DeviceSnapshot)) -> Vec<Snapshot> {
        let mut second = device(1);
        change(&mut second);
        snapshots(vec![device(0), second])
    }

    fn interval(all: &[Snapshot]) -> Interval<'_> {
        tracks(all)[0].intervals().next().unwrap()
    }

    #[test]
    fn steady_counters() {
        let all = with(|_| {});
        let i = interval(&all);
        assert_eq!((i.ms, i.rebooted), (QUARTER_MS, false));
        let [client] = &client_deltas(&i)[..] else {
            panic!("one client");
        };
        assert_eq!(
            (client.tx_packets, client.tx_retries, client.tx_failed),
            (1000, 100, 1)
        );
        let [air] = &airtime(&i)[..] else {
            panic!("one radio");
        };
        assert_eq!(
            (air.active, air.busy, air.tx, air.own_rx),
            (900_000, 450_000, 90_000, Some(90_000))
        );
        // 50% busy, minus 10% tx and 10% from our clients. The survey rx is not used.
        assert_eq!(air.not_self_percent(), Some(30.0));
        assert_eq!(cpu_percent(&i), Some(30.0));
        let ports = port_deltas(&i);
        assert_eq!(ports.len(), 1);
        assert_eq!(
            (ports[0].errors, ports[0].carrier_changes),
            (Some(3), Some(4))
        );
        let point = &client_points(&i.to)[0];
        assert_eq!(
            (point.signal_dbm, point.rx_rate_kbps),
            (Some(-61), Some(6000))
        );
    }

    #[test]
    fn a_restart_gives_no_difference_at_all() {
        // The second uptime is above the first one, but too low for the time that passed.
        for uptime in [5, 10_100, 10_779] {
            let all = with(|d| d.responses["system.info"] = json!({"uptime": uptime}));
            let i = interval(&all);
            assert!(i.rebooted, "{uptime}");
            assert!(client_deltas(&i).is_empty() && airtime(&i).is_empty());
            assert!(port_deltas(&i).is_empty() && cpu_percent(&i).is_none());
        }
        let all = with(|d| d.responses["system.info"] = json!({"uptime": 10_780}));
        assert!(!interval(&all).rebooted);
        let all = with(|d| d.responses["system.info"] = json!({}));
        assert!(tracks(&all)[0].intervals().next().is_none());
    }

    #[test]
    fn a_counter_that_goes_down_gives_nothing() {
        let zero = |d: &mut DeviceSnapshot, source: &str, path: &str| {
            *d.responses[source].pointer_mut(path).unwrap() = json!(0);
        };
        for counter in ["packets", "retries"] {
            let all = with(|d| zero(d, ASSOC, &format!("/results/0/tx/{counter}")));
            assert!(client_deltas(&interval(&all)).is_empty(), "{counter}");
        }
        for counter in ["active_time", "busy_time", "tx_time"] {
            let all = with(|d| zero(d, SURVEY, &format!("/results/1/{counter}")));
            assert!(airtime(&interval(&all)).is_empty(), "{counter}");
        }
        let mut first = device(1);
        first.responses["system.info"] = json!({"uptime": 100});
        let mut second = device(0);
        second.responses["system.info"] = json!({"uptime": 1000});
        // The counters of the two reads are exchanged, and the clock is not.
        std::mem::swap(&mut first.records, &mut second.records);
        let all = snapshots(vec![first, second]);
        let i = interval(&all);
        assert_eq!(cpu_percent(&i), None);
        let port = &port_deltas(&i)[0];
        assert_eq!((port.errors, port.carrier_changes), (None, None));
    }

    #[test]
    fn a_new_association_is_not_a_difference() {
        let all = with(|d| d.responses[ASSOC]["results"][0]["connected_time"] = json!(60));
        assert!(client_deltas(&interval(&all)).is_empty());
        let all = with(|d| d.responses[ASSOC]["results"][0]["mac"] = json!("02:00:00:00:00:02"));
        assert!(client_deltas(&interval(&all)).is_empty());
        // Its airtime counts from zero.
        let all = with(|d| {
            let row = &mut d.responses[CLIENTS]["clients"]["02:00:00:00:00:01"];
            *row = json!({"airtime": {"rx": 2000}, "packets": {"rx": 3}});
        });
        assert_eq!(airtime(&interval(&all))[0].own_rx, Some(2));
    }

    #[test]
    fn airtime_that_cannot_be_used() {
        let all = with(|d| d.responses[STATUS]["freq"] = json!(2462));
        assert!(airtime(&interval(&all)).is_empty(), "other channel");
        for (name, value) in [
            ("active_time", 2_000_000),
            ("busy_time", 900_010),
            ("tx_time", 900_010),
            ("active_time", 7),
        ] {
            let all = with(|d| d.responses[SURVEY]["results"][1][name] = json!(value));
            assert!(airtime(&interval(&all)).is_empty(), "{name} {value}");
        }
        // Frames without airtime: the driver does not count it, so the result is a bound.
        let all = with(|d| {
            d.responses[CLIENTS]["clients"]["02:00:00:00:00:01"]["airtime"]["rx"] = json!(9);
        });
        let air = &airtime(&interval(&all))[0];
        assert_eq!((air.own_rx, air.not_self_percent()), (None, Some(40.0)));
        let all = with(|d| d.responses[CLIENTS] = json!({}));
        assert_eq!(airtime(&interval(&all))[0].own_rx, None);
        let all = with(|d| d.responses[CLIENTS] = json!({"clients": {}}));
        assert_eq!(airtime(&interval(&all))[0].own_rx, Some(0));
    }

    #[test]
    fn an_outage_joins_the_good_reads_on_both_sides() {
        let mut down = device(1);
        down.connect_error = Some("refused".to_string());
        down.id = None;
        down.responses.clear();
        down.records.clear();
        let all = snapshots(vec![device(0), down.clone(), device(2)]);
        let i = interval(&all);
        assert_eq!((i.ms, i.rebooted), (2 * QUARTER_MS, false));
        assert_eq!(client_deltas(&i)[0].tx_packets, 2000);
        // A device that is down now still has its history, also under an older name.
        let mut old = device(0);
        old.name = "before".to_string();
        let all = snapshots(vec![old, device(1), down]);
        assert_eq!(tracks(&all)[0].shots.len(), 2);
    }

    #[test]
    fn only_devices_of_the_newest_snapshot() {
        let mut all = with(|_| {});
        all[1].devices.clear();
        assert!(tracks(&all).is_empty());
        assert!(tracks(&[]).is_empty());
    }

    #[test]
    fn sensors() {
        let mut d = device(0);
        for (path, text) in [
            ("thermal/thermal_zone0/temp", "61500\n"),
            ("thermal/thermal_zone0/type", "cpu-thermal\n"),
            ("hwmon/hwmon1/temp1_input", "71000"),
            ("hwmon/hwmon1/name", "ath10k_hwmon"),
            ("hwmon/hwmon2/temp1_input", "0"),
            ("hwmon/hwmon3/temp1_input", "x"),
        ] {
            let source = format!("file:/sys/class/{path}");
            d.responses.insert(source.clone(), json!({"data": text}));
            d.records.push(FetchRecord {
                source,
                outcome: FetchOutcome::Ok,
                sent_ms: None,
                elapsed_ms: 0,
            });
        }
        let got: Vec<_> = temperatures(&d)
            .into_iter()
            .map(|t| (t.radio, t.celsius))
            .collect();
        assert_eq!(got, [(false, 61.5), (true, 71.0)]);
    }

    #[test]
    fn numbers() {
        assert_eq!(percent(1, 3), Some(33.33));
        assert_eq!(percent(1, 0), None);
        assert_eq!(percent(u64::MAX, u64::MAX), Some(100.0));
        assert_eq!(percent(u64::MAX, 1), None);
        assert_eq!(median([]), None);
        assert_eq!(median([3.0, f64::NAN, 1.0]), Some(2.0));
        assert_eq!(median([9.0, 1.0, 5.0]), Some(5.0));
        let hours = hourly([(3_599_999, 1), (3_600_000, 2), (7_199_999, 3)]);
        assert_eq!(hours[&0], [1]);
        assert_eq!(hours[&1], [2, 3]);
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        for bad in [
            json!(null),
            json!([]),
            json!({}),
            json!(u64::MAX),
            json!({"results": [null, {"mac": 1}, {"mac": "02:00:00:00:00:01", "tx": 1}]}),
            json!({"data": "cpu  18446744073709551615 1 1 1 1 1 1 1"}),
            json!({"clients": {"a": {"airtime": {"rx": u64::MAX}, "packets": {"rx": u64::MAX}},
                "b": {"airtime": {"rx": u64::MAX}, "packets": {"rx": u64::MAX}}}}),
            json!({"uptime": u64::MAX}),
        ] {
            for source in device(0).responses.keys() {
                for both in [false, true] {
                    let mut first = device(0);
                    let mut second = device(1);
                    second.responses[source] = bad.clone();
                    if both {
                        first.responses[source] = bad.clone();
                    }
                    let all = snapshots(vec![first, second]);
                    for track in tracks(&all) {
                        for i in track.intervals() {
                            let _ = (client_deltas(&i), airtime(&i), cpu_percent(&i));
                            let _ = (port_deltas(&i), client_points(&i.to));
                            let _ = temperatures(i.to.device);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn trim_keeps_only_the_clients_of_the_device() {
        let hears = json!({"02:00:00:00:00:B0": {"signal": -60}});
        let mut all = with(|d| {
            d.responses.insert(
                "dawn.get_hearing_map".to_string(),
                json!({
                    // DAWN writes upper case. `:01` is on this AP, `:77` is on another one.
                    "net-a": {"02:00:00:00:00:01": hears, "02:00:00:00:00:77": hears},
                    "net-b": {"02:00:00:00:00:77": hears},
                    "odd": 1,
                }),
            );
            let mut put = |name: &str, body| d.responses.insert(name.to_string(), body);
            put("dawn.get_network", json!({"big": 1}));
            put(
                "usteer.get_clients",
                json!({"02:00:00:00:00:01": {"n": hears}, "02:00:00:00:00:77": {"n": hears}}),
            );
            put(
                "usteer.remote_info",
                json!({"n": {"bssid": "b", "ssid": "s", "node_info": {"big": 1}}, "odd": 1}),
            );
        });
        let before = all.clone();
        all.iter_mut().for_each(trim);
        let body = |name: &str| &all[1].devices[0].responses[name];
        assert_eq!(
            body("dawn.get_hearing_map"),
            &json!({"net-a": {"02:00:00:00:00:01": hears}, "net-b": {}, "odd": 1})
        );
        // The fact that the daemon replied stays.
        assert_eq!(body("dawn.get_network"), &Value::Null);
        assert_eq!(
            body("usteer.get_clients"),
            &json!({"02:00:00:00:00:01": {"n": hears}})
        );
        assert_eq!(
            body("usteer.remote_info"),
            &json!({"n": {"bssid": "b", "ssid": "s"}, "odd": 1})
        );
        let points = |all: &[Snapshot]| client_points(&interval(all).to);
        assert!(!points(&all).is_empty());
        assert_eq!(points(&all), points(&before));
        assert_eq!(all[0], before[0]);
    }
}
