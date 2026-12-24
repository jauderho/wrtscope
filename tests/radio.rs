//! The radio view on replies of real devices, and on what goes wrong.

#[cfg(test)]
mod t {
    use std::path::Path;

    use serde_json::{Map, Value, json};
    use wrtscope::radio::{Air, Band, radios};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord};

    fn recorded(tag: &str, ifnames: &[&str]) -> DeviceSnapshot {
        let load = |file: String| -> Value {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(file);
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
        };
        let mut responses = Map::new();
        for source in ["network.wireless.status", "uci.wireless"] {
            responses.insert(source.to_string(), load(format!("{source}@{tag}.json")));
        }
        for call in ["iwinfo.info", "iwinfo.txpowerlist", "hostapd.get_status"] {
            for i in ifnames {
                responses.insert(
                    format!("{call}:{i}"),
                    load(format!("{call}@{tag}-{i}.json")),
                );
            }
        }
        DeviceSnapshot {
            name: tag.to_string(),
            id: None,
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: responses
                .keys()
                .map(|source| FetchRecord {
                    source: source.clone(),
                    outcome: FetchOutcome::Ok,
                    sent_ms: None,
                    elapsed_ms: 0,
                })
                .collect(),
            responses,
        }
    }

    fn set_outcome(device: &mut DeviceSnapshot, source: &str, outcome: FetchOutcome) {
        device.responses.remove(source);
        device
            .records
            .iter_mut()
            .find(|r| r.source == source)
            .unwrap()
            .outcome = outcome;
    }

    #[test]
    fn real_radios() {
        let mut seen = Vec::new();
        for (tag, ifnames) in [
            ("ath", ["phy0-ap0", "phy1-ap0"]),
            ("mt76", ["wl0-ap0", "wl1-ap0"]),
        ] {
            for r in radios(&recorded(tag, &ifnames)).unwrap() {
                assert!(r.on_air() && !r.disabled && !r.follows_another());
                assert_eq!(
                    r.option("channel"),
                    r.operating.channel.map(|c| c.to_string())
                );
                let o = r.operating;
                seen.push((
                    o.band.unwrap(),
                    o.width.unwrap(),
                    o.spans,
                    o.txpower_dbm.unwrap(),
                    o.max_txpower_dbm.unwrap(),
                ));
            }
        }
        assert_eq!(
            seen,
            [
                (Band::G5, 80, vec![(5170, 5250)], 23, 23),
                (Band::G2, 20, vec![(2427, 2447)], 25, 25),
                (Band::G2, 20, vec![(2452, 2472)], 28, 28),
                (Band::G5, 80, vec![(5735, 5815)], 27, 27),
            ]
        );
    }

    #[test]
    fn a_radio_without_hostapd_is_off_although_netifd_says_up() {
        let mut device = recorded("mt76", &["wl0-ap0", "wl1-ap0"]);
        set_outcome(
            &mut device,
            "hostapd.get_status:wl0-ap0",
            FetchOutcome::Absent,
        );
        let radio = &radios(&device).unwrap()[0];
        assert_eq!(radio.ifaces[0].air, Air::Off);
        assert_eq!(radio.operating.channel, None);
    }

    #[test]
    fn a_failed_or_refused_call_is_unknown_and_not_off() {
        for outcome in [
            FetchOutcome::Denied,
            FetchOutcome::Failed {
                reason: "timed out".to_string(),
            },
        ] {
            let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
            set_outcome(&mut device, "hostapd.get_status:phy0-ap0", outcome.clone());
            let radio = &radios(&device).unwrap()[0];
            assert!(matches!(radio.ifaces[0].air, Air::Unknown(_)));

            set_outcome(&mut device, "network.wireless.status", outcome);
            assert!(radios(&device).is_err());
        }
        let mut device = recorded("ath", &["phy0-ap0"]);
        set_outcome(&mut device, "network.wireless.status", FetchOutcome::Absent);
        assert_eq!(radios(&device), Ok(Vec::new()));
    }

    #[test]
    fn radar_check_and_hostile_values() {
        let status = "hostapd.get_status:phy0-ap0";
        let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
        device.responses[status]["dfs"]["cac_active"] = json!(true);
        assert!(matches!(
            radios(&device).unwrap()[0].ifaces[0].air,
            Air::Starting(_)
        ));

        for bad in [
            json!(null),
            json!([]),
            json!(u64::MAX),
            json!(-1),
            json!("x"),
        ] {
            let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
            device.responses[status]["freq"] = bad.clone();
            for field in ["center_chan1", "htmode", "frequency", "txpower"] {
                device.responses["iwinfo.info:phy0-ap0"][field] = bad.clone();
            }
            let operating = &radios(&device).unwrap()[0].operating;
            assert!(
                operating.spans.is_empty() && operating.band.is_none(),
                "{bad}"
            );
            for source in device.responses.clone().keys() {
                let mut broken = device.clone();
                broken.responses[source] = bad.clone();
                let _ = radios(&broken);
            }
        }
    }

    #[test]
    fn a_radio_of_another_shape_is_unknown() {
        for bad in [json!(null), json!({}), json!({"interfaces": 1})] {
            let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
            device.responses["network.wireless.status"]["radio1"] = bad;
            assert!(radios(&device).unwrap_err().contains("radio1"));
        }
    }

    #[test]
    fn two_segments_of_80_plus_80() {
        let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
        let info = &mut device.responses["iwinfo.info:phy0-ap0"];
        info["htmode"] = json!("VHT80+80");
        info["center_chan2"] = json!(155);
        let operating = &radios(&device).unwrap()[0].operating;
        assert_eq!(operating.width, Some(160));
        assert_eq!(operating.spans, [(5170, 5250), (5735, 5815)]);
    }

    #[test]
    fn client_and_mesh_interfaces_follow_another_radio() {
        for mode in ["sta", "mesh"] {
            let mut device = recorded("ath", &["phy0-ap0", "phy1-ap0"]);
            device.responses["network.wireless.status"]["radio0"]["interfaces"][0]["config"]["mode"] =
                json!(mode);
            let all = radios(&device).unwrap();
            assert!(all[0].follows_another() && !all[0].on_air(), "{mode}");
            // The channel is still known, from iwinfo and hostapd of that interface.
            assert_eq!(all[0].operating.channel, Some(36));
            assert!(!all[1].follows_another());
        }
    }
}
