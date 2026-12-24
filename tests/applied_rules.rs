//! The saved Wi-Fi config against the running one: fire, stay quiet, INDET, private values.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};

    const RULE: &str = "governance.wireless_config_not_applied";
    const STATUS: &str = "network.wireless.status";
    const WIRELESS: &str = "uci.wireless";
    const KEY: &str = "hmac:00112233445566778899aabbccddeeff";
    const OTHER_KEY: &str = "hmac:ffeeddccbbaa99887766554433221100";

    /// One radio with one network. The two sides are equal in content, not in form.
    fn saved() -> Value {
        json!({
            "radio0": {".type": "wifi-device", ".name": "radio0", "type": "mac80211",
                "channel": "36", "htmode": "HE80", "country": "DE", "cell_density": "0",
                "path": "platform/soc"},
            "main": {".type": "wifi-iface", ".name": "main", "device": "radio0", "mode": "ap",
                "ssid": "net", "encryption": "psk2", "key": KEY, "network": "lan",
                "isolate": "0", "dtim_period": "3", "not_in_the_driver": "1"}
        })
    }

    fn running() -> Value {
        json!({"radio0": {
            "up": true, "pending": false, "disabled": false,
            "config": {"channel": "36", "htmode": "HE80", "country": "DE", "cell_density": 0,
                "path": "platform/soc"},
            "interfaces": [{"section": "main", "ifname": "wl0", "config": {
                "mode": "ap", "ssid": "net", "encryption": "psk2", "key": KEY,
                "network": ["lan"], "isolate": false, "dtim_period": 3, "radios": [0],
                "device": ["radio0"]}, "vlans": [], "stations": []}]
        }})
    }

    /// Sets the value at the pointer. `Null` removes it.
    fn edit(mut body: Value, pointer: &str, value: Value) -> Value {
        let (parent, name) = pointer.rsplit_once('/').expect("pointer");
        let parent = body
            .pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .expect("parent");
        if value.is_null() {
            parent.remove(name).expect("present");
        } else {
            parent.insert(name.to_string(), value);
        }
        body
    }

    fn check(saved: Option<Value>, running: Value) -> Report {
        let mut responses = Map::new();
        let mut records = Vec::new();
        let mut put = |source: &str, body: Option<Value>| {
            records.push(FetchRecord {
                source: source.to_string(),
                outcome: match body {
                    Some(_) => FetchOutcome::Ok,
                    None => FetchOutcome::Denied,
                },
                sent_ms: Some(1),
                elapsed_ms: 0,
            });
            if let Some(body) = body {
                responses.insert(source.to_string(), body);
            }
        };
        put(WIRELESS, saved.map(|values| json!({"values": values})));
        put(STATUS, Some(running));
        put(
            "hostapd.get_status:wl0",
            Some(json!({"status": "ENABLED", "channel": 36, "freq": 5180})),
        );
        let device = DeviceSnapshot {
            name: "ap-one".to_string(),
            id: None,
            role: "ap".to_string(),
            connect_error: None,
            clock_skew_ms: Some(0),
            planned: Vec::new(),
            records,
            responses,
        };
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: 0,
            devices: vec![device],
        };
        let report = run(&[snapshot], &[], &[]);
        let text = format!("{report:?}");
        for private in ["hmac:", "00112233", "ffeeddcc"] {
            assert!(!text.contains(private), "{private} in {text}");
        }
        report
    }

    fn found(report: &Report) -> Vec<&Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == RULE)
            .collect()
    }

    fn unknown(report: &Report) -> Vec<String> {
        report
            .indeterminate
            .iter()
            .filter(|i| i.rule == RULE)
            .map(|i| i.reason.clone())
            .collect()
    }

    #[track_caller]
    fn quiet(saved: Value, running: Value) {
        let report = check(Some(saved), running);
        assert!(found(&report).is_empty(), "{:?}", found(&report));
        assert!(unknown(&report).is_empty(), "{:?}", unknown(&report));
    }

    #[track_caller]
    fn fires(saved: Value, running: Value, severity: Severity, line: &str) {
        let report = check(Some(saved), running);
        let all = found(&report);
        assert_eq!(all.len(), 1, "{all:?}");
        assert_eq!(all[0].severity(), severity);
        assert_eq!(all[0].evidence()[0], line, "{all:?}");
        // The line, what follows, and the causes. Nothing else differs.
        assert_eq!(all[0].evidence().len(), 3, "{all:?}");
    }

    #[test]
    fn equal_content_in_another_form_is_quiet() {
        quiet(saved(), running());
        for (yes, value) in [("1", true), ("on", true), ("yes", true), ("off", false)] {
            quiet(
                edit(saved(), "/main/isolate", json!(yes)),
                edit(
                    running(),
                    "/radio0/interfaces/0/config/isolate",
                    json!(value),
                ),
            );
        }
        quiet(
            edit(saved(), "/main/network", json!("lan guest")),
            edit(
                running(),
                "/radio0/interfaces/0/config/network",
                json!(["lan", "guest"]),
            ),
        );
    }

    #[test]
    fn a_radio_option_differs() {
        for (name, old, new) in [
            ("channel", "36", "40"),
            ("htmode", "HE80", "HE40"),
            ("country", "DE", "FR"),
        ] {
            fires(
                edit(saved(), &format!("/radio0/{name}"), json!(new)),
                running(),
                Severity::Warn,
                &format!("{name}: saved {new}, running {old}"),
            );
        }
        fires(
            edit(saved(), "/radio0/country", Value::Null),
            running(),
            Severity::Warn,
            "country: saved not set, running DE",
        );
        fires(
            saved(),
            edit(running(), "/radio0/config/country", Value::Null),
            Severity::Warn,
            "country: saved DE, running not set",
        );
        // The value of another option can be private, so only its name is shown.
        fires(
            edit(saved(), "/radio0/path", json!("platform/other")),
            running(),
            Severity::Warn,
            "the option path differs",
        );
        fires(
            edit(saved(), "/radio0/cell_density", json!("2")),
            running(),
            Severity::Warn,
            "the option cell_density differs",
        );
    }

    #[test]
    fn a_network_option_differs() {
        for (name, new) in [
            ("key", json!(OTHER_KEY)),
            ("ssid", json!("other")),
            ("encryption", json!("sae")),
            ("network", json!("guest")),
            ("network", json!(["lan", "guest"])),
            ("isolate", json!("1")),
            ("dtim_period", json!("2")),
            ("key", Value::Null),
        ] {
            fires(
                edit(saved(), &format!("/main/{name}"), new),
                running(),
                Severity::Warn,
                &format!("SSID \"net\": these options differ: {name}"),
            );
        }
    }

    #[test]
    fn options_that_say_nothing_are_quiet() {
        // netifd drops a value that is not of the right type.
        for (name, value) in [("isolate", "maybe"), ("dtim_period", "many")] {
            quiet(
                edit(saved(), &format!("/main/{name}"), json!(value)),
                running(),
            );
        }
        // netifd can set these itself.
        for name in ["macaddr", "ifname"] {
            quiet(
                edit(saved(), &format!("/main/{name}"), json!("one")),
                edit(
                    running(),
                    &format!("/radio0/interfaces/0/config/{name}"),
                    json!("two"),
                ),
            );
        }
        // One fingerprint of all the text against one of each part.
        quiet(
            edit(saved(), "/main/sae_password", json!(KEY)),
            edit(
                running(),
                "/radio0/interfaces/0/config/sae_password",
                json!([OTHER_KEY, KEY]),
            ),
        );
        // Another driver can ignore a known option.
        quiet(
            edit(saved(), "/radio0/type", json!("broadcom")),
            edit(running(), "/radio0/config/htmode", Value::Null),
        );
    }

    #[test]
    fn networks_on_one_side() {
        let guest = json!({".type": "wifi-iface", "device": "radio0", "mode": "ap",
            "ssid": "guest", "encryption": "none", "network": "lan"});
        fires(
            edit(saved(), "/guest", guest.clone()),
            running(),
            Severity::Warn,
            "SSID \"guest\" is saved, but does not run",
        );
        let mut off = guest.clone();
        off["disabled"] = json!("1");
        quiet(edit(saved(), "/guest", off.clone()), running());
        let mut other = guest.clone();
        other["device"] = json!("radio1");
        quiet(edit(saved(), "/guest", other), running());

        let mut both = running();
        both["radio0"]["interfaces"]
            .as_array_mut()
            .expect("array")
            .push(
                json!({"section": "guest", "ifname": "wl1", "config": {"mode": "ap",
                    "ssid": "guest", "encryption": "none", "network": ["lan"]}}),
            );
        quiet(edit(saved(), "/guest", guest), both.clone());
        // It stays on although the owner turned it off.
        fires(
            edit(saved(), "/guest", off),
            both.clone(),
            Severity::Warn,
            "SSID \"guest\" runs, but is saved as disabled",
        );
        // A service can add a network.
        fires(
            saved(),
            both.clone(),
            Severity::Info,
            "SSID \"guest\" runs, but is not saved",
        );
        let listed = edit(both, "/radio0/interfaces/1/config/disabled", json!(true));
        quiet(saved(), listed);
    }

    /// The name of an anonymous section changes when it or an earlier section changes.
    #[test]
    fn anonymous_sections_are_paired() {
        let rename = |ssid: &str| {
            let mut all = saved();
            let mut main = all["main"].take();
            main["ssid"] = json!(ssid);
            all.as_object_mut().expect("object").remove("main");
            all["cfg04abcd"] = main;
            all
        };
        quiet(rename("net"), running());
        fires(
            rename("other"),
            running(),
            Severity::Warn,
            "SSID \"net\": these options differ: ssid",
        );

        // Two networks: the equal one is found first, although it is last.
        let mut two = rename("changed");
        two["cfg05abcd"] = saved()["main"].clone();
        let mut both = running();
        let mut old = both["radio0"]["interfaces"][0].clone();
        old["section"] = json!("cfg03ffff");
        old["config"]["ssid"] = json!("old");
        both["radio0"]["interfaces"]
            .as_array_mut()
            .expect("array")
            .push(old);
        fires(
            two,
            both,
            Severity::Warn,
            "SSID \"old\": these options differ: ssid",
        );
    }

    #[test]
    fn a_radio_is_on_and_off() {
        let off = edit(saved(), "/radio0/disabled", json!("1"));
        fires(
            off.clone(),
            running(),
            Severity::Warn,
            "the radio: saved off, running on",
        );
        // Without a network in the status, as netifd does for a radio that is off.
        let mut stopped = running();
        stopped["radio0"]["disabled"] = json!(true);
        stopped["radio0"]["config"]["disabled"] = json!(true);
        stopped["radio0"]["interfaces"] = json!([]);
        fires(
            saved(),
            stopped.clone(),
            Severity::Warn,
            "the radio: saved on, running off",
        );
        quiet(off, stopped);
        quiet(edit(saved(), "/radio0/disabled", json!("0")), running());
    }

    #[test]
    fn a_radio_that_is_not_saved_is_only_noted() {
        fires(
            edit(saved(), "/radio0", Value::Null),
            running(),
            Severity::Info,
            "the radio runs, but the saved config does not have it",
        );
    }

    #[test]
    fn missing_data_is_unknown() {
        let report = check(None, running());
        assert!(found(&report).is_empty());
        assert_eq!(
            unknown(&report),
            ["ap-one radio0: uci.wireless has no data for this radio"]
        );
        // A reload runs, so the two sides can differ for a moment.
        let report = check(
            Some(edit(saved(), "/radio0/channel", json!("40"))),
            edit(running(), "/radio0/pending", json!(true)),
        );
        assert!(found(&report).is_empty());
        assert_eq!(
            unknown(&report),
            ["ap-one radio0: the radio starts or stops at this time"]
        );
        let report = check(
            Some(saved()),
            edit(running(), "/radio0/config", Value::Null),
        );
        assert_eq!(
            unknown(&report),
            ["ap-one radio0: the running config is not reported"]
        );
    }
}
