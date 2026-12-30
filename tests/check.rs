//! The two governance rules: fire, stay quiet, INDET.

#[cfg(test)]
mod t {
    use serde_json::Map;
    use wrtscope::check::{Finding, Report, Severity, run};
    use wrtscope::record::{DeviceSnapshot, FetchOutcome, FetchRecord, SCHEMA, Snapshot};
    use wrtscope::registry::{self, Source};
    use wrtscope::store::RunRecord;

    const BEHIND: &str = "governance.collector_behind_binary";
    const TRANSPORT: &str = "governance.collector_transport_failures";

    fn snapshot(records: Vec<(&str, FetchOutcome)>) -> Snapshot {
        Snapshot {
            schema: SCHEMA,
            collector: "0.0.1+gold".to_string(),
            site: "home".to_string(),
            taken_ms: 86_400_000,
            devices: vec![DeviceSnapshot {
                name: "ap".to_string(),
                id: None,
                role: "ap".to_string(),
                connect_error: None,
                clock_skew_ms: None,
                planned: registry::device_plan().iter().map(Source::name).collect(),
                records: records
                    .into_iter()
                    .map(|(source, outcome)| FetchRecord {
                        source: source.to_string(),
                        outcome,
                        sent_ms: None,
                        elapsed_ms: 0,
                    })
                    .collect(),
                responses: Map::new(),
            }],
        }
    }

    fn runs(total: usize, failed: usize) -> Vec<RunRecord> {
        (0..total)
            .map(|i| RunRecord {
                started_ms: Some(1000 * i as u64),
                collector: "c".to_string(),
                ok: true,
                failed_devices: if i < failed {
                    vec!["ap".to_string()]
                } else {
                    Vec::new()
                },
                error: None,
            })
            .collect()
    }

    fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
        report
            .findings
            .iter()
            .filter(|f| f.rule() == rule)
            .collect()
    }

    fn unknown(report: &Report, rule: &str) -> bool {
        report.indeterminate.iter().any(|i| i.rule == rule)
    }

    fn failed() -> FetchOutcome {
        FetchOutcome::Failed {
            reason: "timeout".to_string(),
        }
    }

    #[test]
    fn a_finding_needs_evidence_and_a_falsifier() {
        let new = |evidence: &[&str], falsifier: &str| {
            Finding::new(
                BEHIND,
                Severity::Info,
                "s".to_string(),
                evidence.iter().map(|e| (*e).to_string()).collect(),
                falsifier.to_string(),
            )
        };
        assert!(new(&[], "f").is_none());
        assert!(new(&["e", " "], "f").is_none());
        assert!(new(&["e"], "").is_none());
        let finding = new(&["e"], "f").expect("finding");
        assert_eq!(finding.summary(), "s");
        assert_eq!(finding.severity(), Severity::Info);
        assert_eq!(finding.evidence(), ["e"]);
        assert_eq!(finding.falsifier(), "f");
    }

    #[test]
    fn collector_behind_binary() {
        let mut old = snapshot(Vec::new());
        let quiet = run(&[old.clone()], &runs(5, 0), &[]);
        assert!(of(&quiet, BEHIND).is_empty() && !unknown(&quiet, BEHIND));

        let dropped = old.devices[0].planned.pop().expect("plan");
        let report = run(&[old.clone()], &[], &[]);
        let [finding] = of(&report, BEHIND)[..] else {
            panic!("{report:?}");
        };
        assert_eq!(finding.severity(), Severity::Info);
        let text = finding.evidence().join("\n");
        assert!(text.contains(&dropped), "{text}");
        assert!(text.contains("0.0.1+gold") && text.contains(&wrtscope::collector_id()));
        assert!(text.contains("1970-01-02T00:00:00Z"), "{text}");

        // Only the newest snapshot counts.
        let fixed = run(&[old.clone(), snapshot(Vec::new())], &[], &[]);
        assert!(of(&fixed, BEHIND).is_empty());

        old.devices[0].connect_error = Some("down".to_string());
        let down = run(&[old], &[], &[]);
        assert!(of(&down, BEHIND).is_empty() && unknown(&down, BEHIND));
        assert!(unknown(&run(&[], &[], &[]), BEHIND));
    }

    #[test]
    fn failed_runs_need_the_share_and_two_runs() {
        let fires = |total, failed| !of(&run(&[], &runs(total, failed), &[]), TRANSPORT).is_empty();
        assert!(fires(20, 2));
        assert!(fires(5, 2));
        assert!(!fires(21, 2));
        assert!(!fires(5, 1));
        assert!(!fires(50, 0));
        // Only the last 50 runs count.
        let mut old = runs(10, 10);
        old.extend(runs(50, 0));
        assert!(of(&run(&[], &old, &[]), TRANSPORT).is_empty());

        let report = run(&[], &runs(10, 3), &[]);
        let [finding] = of(&report, TRANSPORT)[..] else {
            panic!("{report:?}");
        };
        assert_eq!(finding.severity(), Severity::Warn);
        assert!(finding.summary().starts_with("ap:"));
        let text = finding.evidence().join("\n");
        assert!(text.contains("3 of 10"), "{text}");
        assert!(text.contains("1970-01-01T00:00:09Z"), "{text}");
    }

    #[test]
    fn few_runs_are_indeterminate() {
        let report = run(&[], &runs(4, 4), &[]);
        assert!(of(&report, TRANSPORT).is_empty());
        assert!(
            report
                .indeterminate
                .iter()
                .any(|i| i.rule == TRANSPORT && i.reason.starts_with("4 runs"))
        );
    }

    #[test]
    fn failed_and_denied_records() {
        let mostly_ok = |bad: usize| {
            let mut records = vec![("a", FetchOutcome::Ok); 20 - bad];
            records.extend(vec![("b", failed()); bad]);
            run(&[snapshot(records)], &runs(5, 0), &[])
        };
        assert!(of(&mostly_ok(1), TRANSPORT).is_empty());
        let report = mostly_ok(2);
        let found = of(&report, TRANSPORT);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].severity(), Severity::Warn);

        let report = run(
            &[snapshot(vec![
                ("uci.dhcp", FetchOutcome::Denied),
                ("x", FetchOutcome::Absent),
            ])],
            &runs(5, 0),
            &[],
        );
        let [finding] = of(&report, TRANSPORT)[..] else {
            panic!("{report:?}");
        };
        assert_eq!(finding.severity(), Severity::Info);
        assert!(finding.summary().ends_with("uci.dhcp"));
    }

    #[test]
    fn a_refused_call_that_is_answered_later_is_settled() {
        let read = |outcome: Option<FetchOutcome>| {
            snapshot(outcome.map(|o| ("uci.dhcp", o)).into_iter().collect())
        };
        let refused = || read(Some(FetchOutcome::Denied));
        let fires = |later: Vec<Snapshot>| {
            let mut all = vec![refused()];
            all.extend(later);
            !of(&run(&all, &[], &[]), TRANSPORT).is_empty()
        };
        assert!(!fires(vec![read(Some(FetchOutcome::Ok))]));
        assert!(!fires(vec![read(Some(FetchOutcome::Absent))]));
        // These say nothing about the ACL.
        assert!(fires(vec![read(Some(failed()))]));
        assert!(fires(vec![read(None)]));
        // Refused again after an answer.
        assert!(fires(vec![read(Some(FetchOutcome::Ok)), refused()]));

        // Another device that answers settles nothing.
        let mut other = read(Some(FetchOutcome::Ok));
        other.devices[0].name = "ap-two".to_string();
        assert!(fires(vec![other]));
    }
}
