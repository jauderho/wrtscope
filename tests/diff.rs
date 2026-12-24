//! Configuration diff between snapshots.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::diff::{Diff, carry, diff, read_ms};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::types::Mac;

    /// A device on which every source is absent.
    fn device(name: &str, mac: u8) -> DeviceSnapshot {
        DeviceSnapshot {
            name: name.to_string(),
            id: Some(Mac::parse(&format!("02:00:00:00:00:{mac:02x}")).expect("mac")),
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: Vec::new(),
            records: registry::device_plan()
                .iter()
                .map(|s| FetchRecord {
                    source: s.name(),
                    outcome: FetchOutcome::Absent,
                    sent_ms: None,
                    elapsed_ms: 0,
                })
                .collect(),
            responses: Map::new(),
        }
    }

    fn outcome(d: &mut DeviceSnapshot, source: &str, outcome: FetchOutcome) {
        d.responses.remove(source);
        let record = d.records.iter_mut().find(|r| r.source == source);
        record.expect("planned source").outcome = outcome;
    }

    fn put(d: &mut DeviceSnapshot, source: &str, body: Value) {
        outcome(d, source, FetchOutcome::Ok);
        d.responses.insert(source.to_string(), body);
    }

    /// Sections in file order, as rpcd sends them.
    fn uci(sections: &[(&str, &str, bool, Value)]) -> Value {
        let mut values = Map::new();
        for (index, (name, kind, anonymous, options)) in sections.iter().enumerate() {
            let mut body =
                json!({".type": kind, ".name": name, ".anonymous": anonymous, ".index": index});
            body.as_object_mut()
                .expect("object")
                .extend(options.as_object().expect("options").clone());
            values.insert((*name).to_string(), body);
        }
        json!({ "values": values })
    }

    fn radio(options: Value) -> Value {
        uci(&[("radio0", "wifi-device", false, options)])
    }

    fn with(source: &str, body: Value) -> DeviceSnapshot {
        let mut d = device("ap-one", 1);
        put(&mut d, source, body);
        d
    }

    fn snapshot(taken_ms: u64, devices: Vec<DeviceSnapshot>) -> Snapshot {
        Snapshot {
            schema: SCHEMA,
            collector: "t".to_string(),
            site: "home".to_string(),
            taken_ms,
            devices,
        }
    }

    fn one(old: DeviceSnapshot, new: DeviceSnapshot) -> Diff {
        diff(&snapshot(1, vec![old]), &snapshot(2, vec![new]))
    }

    fn addresses(d: &Diff) -> Vec<String> {
        d.changes
            .iter()
            .map(wrtscope::diff::Change::address)
            .collect()
    }

    fn board(version: &str) -> Value {
        json!({"board_name": "x,y", "release": {"version": version, "revision": "r1"}})
    }

    #[test]
    fn telemetry_alone_is_no_change() {
        let at = |uptime: u64, clients: Value| {
            let mut d = with("uci.wireless", radio(json!({"channel": "36"})));
            put(&mut d, "system.info", json!({ "uptime": uptime }));
            put(&mut d, "network.device.status", clients);
            put(&mut d, "system.board", board("25.12"));
            d
        };
        let result = one(
            at(1, json!({})),
            at(9999, json!({"eth0": {"carrier": true}})),
        );
        assert_eq!(result, Diff::default());
    }

    #[test]
    fn options_sections_and_firmware() {
        let mut old = with(
            "uci.wireless",
            uci(&[
                (
                    "radio0",
                    "wifi-device",
                    false,
                    json!({"channel": "36", "type": "mac80211"}),
                ),
                ("guest", "wifi-iface", false, json!({"ssid": "g"})),
            ]),
        );
        put(&mut old, "system.board", board("25.12.6"));
        let mut new = with(
            "uci.wireless",
            uci(&[
                (
                    "radio0",
                    "wifi-device",
                    false,
                    json!({"channel": "40", "type": "mac80211"}),
                ),
                ("extra", "wifi-device", false, json!({"type": "mac80211"})),
            ]),
        );
        put(&mut new, "system.board", board("25.12.7"));
        let result = one(old, new);
        assert_eq!(
            addresses(&result),
            [
                "firmware.release.version",
                "wireless.extra",
                "wireless.guest",
                "wireless.radio0.channel"
            ]
        );
        assert_eq!(result.changes[1].from, None);
        assert_eq!(
            result.changes[1].to,
            Some(json!({"type": "mac80211", ".type": "wifi-device"}))
        );
        assert_eq!(
            result.changes[2].from,
            Some(json!({"ssid": "g", "type": "wifi-iface"}))
        );
        assert!(result.changes[2].matches("wireless.guest.ssid"));
        assert!(!result.changes[3].matches("ssid"));
    }

    #[test]
    fn a_firmware_reply_without_a_field_is_not_compared() {
        let old = with("system.board", board("25.12"));
        let new = with("system.board", json!({"board_name": "x,y"}));
        let result = one(old, new);
        assert!(result.changes.is_empty());
        assert!(result.notes[0].contains("unexpected shape"), "{result:?}");
    }

    #[test]
    fn a_reorder_of_firewall_rules_is_only_noted() {
        let rules = |names: [&str; 2]| {
            let rule = |name| ("cfg", "rule", true, json!({ "name": name }));
            let mut list = vec![rule(names[0]), rule(names[1])];
            list[0].0 = "cfg01";
            list[1].0 = "cfg02";
            with("uci.firewall", uci(&list))
        };
        let result = one(rules(["a", "b"]), rules(["b", "a"]));
        assert!(result.changes.is_empty(), "{result:?}");
        assert_eq!(
            result.notes,
            ["ap-one firewall: the order of the sections changed"]
        );
        // Order has no meaning elsewhere.
        let hosts = |names: [&str; 2]| {
            with(
                "uci.dhcp",
                uci(&[
                    ("cfg1", "host", true, json!({"mac": names[0]})),
                    ("cfg2", "host", true, json!({"mac": names[1]})),
                ]),
            )
        };
        assert_eq!(one(hosts(["a", "b"]), hosts(["b", "a"])), Diff::default());
    }

    #[test]
    fn a_failed_read_is_a_note_and_no_change() {
        for bad in [
            FetchOutcome::Denied,
            FetchOutcome::Failed {
                reason: "timed out".to_string(),
            },
        ] {
            let old = with("uci.wireless", radio(json!({})));
            let mut new = old.clone();
            outcome(&mut new, "uci.wireless", bad);
            let result = one(old.clone(), new.clone());
            assert!(result.changes.is_empty());
            assert!(result.notes[0].starts_with("ap-one wireless: not compared: uci.wireless: "));
            assert_eq!(one(new, old).changes, []);
        }
        let old = with("uci.wireless", radio(json!({})));
        let mut new = old.clone();
        new.records.retain(|r| r.source != "uci.wireless");
        assert!(one(old.clone(), new).notes[0].contains("not collected"));
        assert!(
            one(old.clone(), with("uci.wireless", json!([]))).notes[0].contains("unexpected shape")
        );

        let mut down = old.clone();
        down.connect_error = Some("refused".to_string());
        let result = one(old, down);
        assert!(result.changes.is_empty());
        assert_eq!(
            result.notes,
            ["ap-one: not compared: no connection: refused"]
        );
    }

    #[test]
    fn a_package_that_appears_or_goes_is_one_change() {
        let has = with("uci.usteer", radio(json!({"a": "1", "b": "2"})));
        let none = device("ap-one", 1);
        for (old, new, from, to) in [
            (has.clone(), none.clone(), "present", "absent"),
            (none, has, "absent", "present"),
        ] {
            let result = one(old, new);
            assert_eq!(addresses(&result), ["usteer.(package)"]);
            assert_eq!(result.changes[0].from, Some(json!(from)));
            assert_eq!(result.changes[0].to, Some(json!(to)));
            assert!(result.changes[0].matches("usteer.radio0.a"));
        }
    }

    #[test]
    fn secrets_lists_and_strings() {
        let key = |v: Value| with("uci.wireless", radio(json!({ "key": v })));
        let old = key(json!("hmac:aa"));
        let result = one(old.clone(), key(json!("hmac:bb")));
        assert_eq!(result.changes[0].from, Some(json!("hmac:aa")));
        assert_eq!(result.changes[0].to, Some(json!("hmac:bb")));

        assert_eq!(one(key(json!("x")), key(json!(["x"]))), Diff::default());
        assert_eq!(one(key(json!(["x"])), key(json!("x"))), Diff::default());
        assert_eq!(
            one(key(json!("x y")), key(json!(["x", "y"]))).changes.len(),
            1
        );
        assert_eq!(one(key(json!(1)), key(json!(["1"]))).changes.len(), 1);
    }

    #[test]
    fn devices_join_by_mac_then_name() {
        let old = with("uci.wireless", radio(json!({"channel": "1"})));
        let mut new = with("uci.wireless", radio(json!({"channel": "6"})));
        new.name = "ap-two".to_string();
        let result = one(old.clone(), new.clone());
        assert_eq!(result.notes, ["ap-two: renamed from ap-one"]);
        assert_eq!(result.changes[0].device, "ap-two");

        // Another MAC is another device, also with the same name.
        new.name = "ap-one".to_string();
        new.id = device("x", 2).id;
        let result = one(old.clone(), new.clone());
        assert!(result.changes.is_empty());
        assert_eq!(result.notes.len(), 2);
        assert!(result.notes[0].contains("only in the newer"));
        assert!(result.notes[1].contains("only in the older"));

        new.id = None;
        assert_eq!(one(old, new).changes.len(), 1);
    }

    #[test]
    fn positional_sections_are_noted_when_they_change() {
        let rules = |ports: [&str; 2]| {
            with(
                "uci.firewall",
                uci(&[
                    ("cfg1", "rule", true, json!({"port": ports[0]})),
                    ("cfg2", "rule", true, json!({"port": ports[1]})),
                ]),
            )
        };
        assert_eq!(one(rules(["1", "2"]), rules(["1", "2"])), Diff::default());
        let result = one(rules(["1", "2"]), rules(["2", "1"]));
        assert_eq!(
            addresses(&result),
            ["firewall.@rule[0].port", "firewall.@rule[1].port"]
        );
        assert_eq!(result.notes.len(), 1);
        assert!(result.notes[0].contains("matched by position"));
    }

    #[test]
    fn carry_keeps_the_last_good_data() {
        let channel = |c: &str| with("uci.wireless", radio(json!({ "channel": c })));
        let mut down = device("ap-one", 1);
        down.id = None;
        down.connect_error = Some("refused".to_string());
        down.records.clear();
        let mut failed = channel("1");
        outcome(&mut failed, "uci.wireless", FetchOutcome::Denied);

        for bad in [
            snapshot(20, vec![down]),
            snapshot(20, vec![failed]),
            snapshot(20, vec![]),
        ] {
            let empty = snapshot(0, vec![]);
            let good = carry(&empty, &snapshot(10, vec![channel("1")]));
            let good = carry(&good, &bad);
            let new = snapshot(30, vec![channel("6")]);
            let result = diff(&good, &new);
            assert_eq!(addresses(&result), ["wireless.radio0.channel"]);
            assert_eq!(read_ms(&good, &new, &result.changes[0]), Some(10));
        }
    }

    #[test]
    fn hostile_shapes_do_not_panic() {
        for body in [
            json!(null),
            json!([1]),
            json!(u64::MAX),
            json!({"values": {"a": {".type": "x", ".index": u64::MAX}}}),
            json!({"board_name": [], "release": 1}),
        ] {
            let mut d = device("ap-one", 1);
            for source in [Source::SystemBoard.name(), "uci.firewall".to_string()] {
                put(&mut d, &source, body.clone());
            }
            let _ = one(d.clone(), d.clone());
            let _ = carry(&snapshot(u64::MAX, vec![d.clone()]), &snapshot(0, vec![d]));
        }
    }
}
