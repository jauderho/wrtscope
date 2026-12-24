//! Rule 28: fire, stay quiet, INDET, boundaries, both sources.

#[cfg(test)]
mod t {
    use serde_json::{Map, Value, json};
    use wrtscope::check::{Finding, Report, Severity, run};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};

    const RULE: &str = "ap_health.poe_budget_high";
    const POE: &str = "poe.info";
    const STATUS: &str = "network.device.status";

    fn device(name: &str, replies: &[(&str, Value)]) -> DeviceSnapshot {
        let responses: Map<String, Value> = replies
            .iter()
            .map(|(source, body)| ((*source).to_string(), body.clone()))
            .collect();
        let records = registry::device_plan()
            .iter()
            .map(Source::name)
            .map(|source| FetchRecord {
                outcome: if responses.contains_key(&source) {
                    FetchOutcome::Ok
                } else {
                    FetchOutcome::Absent
                },
                source,
                sent_ms: None,
                elapsed_ms: 0,
            })
            .collect();
        DeviceSnapshot {
            name: name.to_string(),
            id: None,
            role: "switch".to_string(),
            connect_error: None,
            clock_skew_ms: None,
            planned: registry::device_plan().iter().map(Source::name).collect(),
            records,
            responses,
        }
    }

    fn outcome(mut device: DeviceSnapshot, source: &str, outcome: &FetchOutcome) -> DeviceSnapshot {
        device.responses.remove(source);
        for record in &mut device.records {
            if record.source == source {
                record.outcome = outcome.clone();
            }
        }
        device
    }

    fn check(devices: Vec<DeviceSnapshot>) -> Report {
        let snapshot = Snapshot {
            schema: SCHEMA,
            collector: "c".to_string(),
            site: "home".to_string(),
            taken_ms: 0,
            devices,
        };
        run(&[snapshot], &[], &[])
    }

    fn info(consumption: Value, budget: Value, status: &str) -> Value {
        json!({"firmware": "v80.1", "mcu": "m", "budget": budget, "consumption": consumption,
            "ports": {"lan1": {"priority": 2, "mode": "PoE+", "status": status}}})
    }

    fn daemon(body: Value) -> Report {
        check(vec![device("sw", &[(POE, body)])])
    }

    fn pse(table: Value) -> Value {
        json!({"lan2": {"carrier": false, "pse": table}})
    }

    fn netifd(admin: &str, status: &str) -> Report {
        let table = json!({"c33-admin-state": admin, "c33-power-status": status,
            "c33-actual-power": 5100});
        check(vec![device("sw", &[(STATUS, pse(table))])])
    }

    fn findings(report: &Report) -> Vec<&Finding> {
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

    fn one(report: &Report, severity: Severity) -> String {
        let [finding] = findings(report)[..] else {
            panic!("{report:?}");
        };
        assert_eq!(finding.severity(), severity, "{report:?}");
        assert!(finding.falsifier().contains("below 75%"), "{report:?}");
        finding.evidence().join("\n")
    }

    fn quiet(report: &Report) {
        assert!(findings(report).is_empty(), "{report:?}");
        assert!(unknown(report).is_empty(), "{report:?}");
    }

    #[test]
    fn budget_thresholds() {
        let at = |used: Value, budget: Value| daemon(info(used, budget, "Searching"));
        quiet(&at(json!(74.99), json!(100)));
        one(&at(json!(75), json!(100)), Severity::Info);
        one(&at(json!(48.75), json!(65.0)), Severity::Info);
        one(&at(json!(84.99), json!(100)), Severity::Info);
        one(&at(json!(85), json!(100)), Severity::Warn);
        one(&at(json!(55.25), json!(65)), Severity::Warn);
        quiet(&at(json!(0), json!(65)));
        let text = one(&at(json!(60), json!(65.0)), Severity::Warn);
        for part in ["92.3%", "60.0 W of 65.0 W", "75%", "85%", "at start"] {
            assert!(text.contains(part), "{part}: {text}");
        }
    }

    #[test]
    fn faults_of_the_daemon() {
        for status in [
            "Disabled",
            "Searching",
            "Delivering power",
            "Requesting power",
        ] {
            quiet(&daemon(info(json!(1), json!(65), status)));
        }
        for status in ["Fault", "Other fault"] {
            let text = one(&daemon(info(json!(1), json!(65), status)), Severity::Warn);
            assert!(text.contains(&format!("lan1: status {status}")), "{text}");
        }
        for status in ["unknown", "other"] {
            let report = daemon(info(json!(1), json!(65), status));
            assert!(findings(&report).is_empty(), "{report:?}");
            assert_eq!(unknown(&report), ["sw: lan1: the PoE status is not known"]);
        }
    }

    #[test]
    fn one_finding_for_a_device() {
        let mut body = info(json!(60), json!(65), "Fault");
        body["ports"]["lan3"] = json!({"status": "Fault"});
        let text = one(&daemon(body), Severity::Warn);
        assert!(text.contains("lan1: status Fault"), "{text}");
        assert!(text.contains("lan3: status Fault"), "{text}");
        assert!(text.contains("92.3%"), "{text}");
        // A share that alone is Info does not lower a fault.
        let text = one(
            &daemon(info(json!(75), json!(100), "Fault")),
            Severity::Warn,
        );
        assert!(text.contains("75.0%"), "{text}");
    }

    #[test]
    fn unusable_budget_still_judges_ports() {
        for (used, budget) in [
            (json!(1), json!(0)),
            (json!(1), json!(-5)),
            (json!(-1), json!(65)),
            (json!("1"), json!(65)),
            (Value::Null, json!(65)),
            (json!(1), Value::Null),
        ] {
            let report = daemon(info(used, budget, "Fault"));
            one(&report, Severity::Warn);
            assert_eq!(
                unknown(&report),
                ["sw: poe.info: the budget or the consumption is not usable"]
            );
        }
        let report = daemon(json!({"budget": 65, "consumption": 1}));
        assert_eq!(
            unknown(&report),
            ["sw: poe.info: the ports are not reported"]
        );
    }

    #[test]
    fn netifd_faults_and_status() {
        for status in ["fault", "otherfault"] {
            for admin in ["enabled", "unknown"] {
                let report = netifd(admin, status);
                let text = one(&report, Severity::Warn);
                assert!(
                    text.contains(&format!("lan2: pse status {status}")),
                    "{text}"
                );
                assert_eq!(unknown(&report), ["sw: the power budget is not reported"]);
            }
            let report = netifd("disabled", status);
            assert!(findings(&report).is_empty(), "{report:?}");
        }
        for status in ["disabled", "searching", "delivering", "test"] {
            let report = netifd("enabled", status);
            assert!(findings(&report).is_empty(), "{report:?}");
            assert_eq!(unknown(&report), ["sw: the power budget is not reported"]);
        }
        let port = "sw: lan2: the PoE status is not known";
        let budget = "sw: the power budget is not reported";
        assert_eq!(unknown(&netifd("enabled", "unknown")), [port, budget]);
        let bare = |admin: &str| {
            let table = json!({"c33-admin-state": admin});
            check(vec![device("sw", &[(STATUS, pse(table))])])
        };
        assert_eq!(unknown(&bare("enabled")), [port, budget]);
        assert_eq!(unknown(&bare("disabled")), [budget]);
    }

    #[test]
    fn the_daemon_gives_the_budget_for_pse_ports() {
        let table = json!({"c33-admin-state": "enabled", "c33-power-status": "delivering"});
        let both = device(
            "sw",
            &[
                (POE, info(json!(1), json!(65), "Searching")),
                (STATUS, pse(table)),
            ],
        );
        quiet(&check(vec![both]));
    }

    const NONE: &str = "no device reports PoE; a switch with a supported Realtek PoE chip \
                        needs the package realtek-poe";

    #[test]
    fn no_snapshot_is_indeterminate() {
        assert_eq!(unknown(&run(&[], &[], &[])), ["no snapshot is recorded"]);
    }

    #[test]
    fn no_device_reports_poe() {
        let podl = pse(json!({"podl-admin-state": "enabled", "podl-power-status": "fault"}));
        let report = check(vec![
            device("a", &[(STATUS, podl)]),
            device("b", &[(STATUS, json!({"lan1": {}}))]),
            device("c", &[]),
        ]);
        assert!(findings(&report).is_empty(), "{report:?}");
        assert_eq!(unknown(&report), [NONE]);
    }

    #[test]
    fn other_devices_are_silent_when_one_reports() {
        let switch = device("sw", &[(POE, info(json!(1), json!(65), "Searching"))]);
        quiet(&check(vec![device("ap", &[]), switch]));
        let table = json!({"c33-admin-state": "disabled"});
        let report = check(vec![
            device("ap", &[]),
            device("sw", &[(STATUS, pse(table))]),
        ]);
        assert_eq!(unknown(&report), ["sw: the power budget is not reported"]);
    }

    #[test]
    fn a_failed_source_is_indeterminate_once() {
        let failed = FetchOutcome::Failed {
            reason: "timed out".to_string(),
        };
        for (how, why) in [
            (&FetchOutcome::Denied, "sw: poe.info: refused by the ACL"),
            (&failed, "sw: poe.info: timed out"),
        ] {
            let sw = outcome(device("sw", &[]), POE, how);
            let report = check(vec![sw.clone()]);
            assert_eq!(unknown(&report), [why]);
            let report = check(vec![outcome(sw, STATUS, how)]);
            assert_eq!(unknown(&report), [why]);
        }
        let mut down = device("sw", &[]);
        down.connect_error = Some("refused".to_string());
        let report = check(vec![down]);
        assert_eq!(unknown(&report), ["sw: no connection: refused"]);
    }

    #[test]
    fn a_failed_port_status_without_the_daemon_is_indeterminate() {
        let sw = outcome(device("sw", &[]), STATUS, &FetchOutcome::Denied);
        let report = check(vec![sw]);
        let why = "sw: network.device.status: refused by the ACL";
        assert_eq!(unknown(&report), [why]);
        let report = check(vec![device("sw", &[(STATUS, json!([]))])]);
        let why = "sw: network.device.status: unexpected shape";
        assert_eq!(unknown(&report), [why]);
        // With the daemon, the ports are judged and the uplink rule reports the status.
        let body = info(json!(1), json!(65), "Searching");
        let sw = device("sw", &[(POE, body)]);
        quiet(&check(vec![outcome(sw, STATUS, &FetchOutcome::Denied)]));
    }

    #[test]
    fn the_source_is_read_only() {
        let call = Source::PoeInfo.call();
        assert_eq!((call.object.as_str(), call.method), ("poe", "info"));
        assert_eq!(call.args, json!({}));
        let plan = registry::device_plan();
        let at = plan.iter().position(|s| *s == Source::Mwan3Status);
        assert_eq!(at.and_then(|i| plan.get(i + 1)), Some(&Source::PoeInfo));
        for neighbors in [false, true] {
            let acl = registry::acl(neighbors, None);
            let ubus = &acl["wrtscope"]["read"]["ubus"];
            assert_eq!(ubus["poe"], json!(["info"]));
            let text = ubus.to_string();
            for method in ["manage", "sendframe", "reload"] {
                assert!(!text.contains(&format!("\"{method}\"")), "{method}");
            }
        }
    }
}
