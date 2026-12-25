//! `[thresholds]` and `[[quiet]]` of the config, and what they do to `check`.

#[cfg(test)]
mod t {
    use std::collections::BTreeMap;
    use std::path::Path;

    use wrtscope::check::{Finding, Severity};
    use wrtscope::inventory::Inventory;
    use wrtscope::quiet::{Quiet, Verdict, verdict};
    use wrtscope::thresholds::Thresholds;

    const DEVICE: &str = "[[device]]\nname = \"a\"\nurl = \"https://192.0.2.2\"\nrole = \"ap\"\n";
    const RULE: &str = "coverage.client_signal_sustained";
    /// 2026-06-30T00:00:00Z.
    const LAST_DAY: u64 = 1_782_777_600_000;
    const DAY: u64 = 86_400_000;

    fn load(text: &str) -> Result<Inventory, String> {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("config.toml");
        let text = format!("site = \"home\"\ndata_dir = \"data\"\n{DEVICE}{text}");
        std::fs::write(&path, text).expect("write");
        Inventory::load(Path::new(&path)).map_err(|e| e.to_string())
    }

    fn finding(summary: &str) -> Finding {
        let text = |t: &str| t.to_string();
        Finding::new(
            RULE,
            Severity::Warn,
            text(summary),
            vec![text("e")],
            text("f"),
        )
        .expect("finding")
    }

    fn quiet(text: Option<&str>, until: Option<&str>) -> Quiet {
        let own = |t: &str| t.to_string();
        Quiet::new(own(RULE), text.map(own), own("known"), until.map(own)).expect("rule")
    }

    #[test]
    fn limits_of_the_config_replace_the_defaults() {
        let none = load("").expect("config");
        assert_eq!(none.thresholds, Thresholds::default());
        assert!(none.thresholds.changed().is_empty() && none.quiet.is_empty());
        let some =
            load("[thresholds]\nclient_signal_dbm = -78\nap_retry_pct = 10").expect("config");
        let want = Thresholds {
            client_signal_dbm: -78.0,
            ..Thresholds::default()
        };
        assert_eq!(some.thresholds, want);
        // A value that is the default is not a change.
        let changed = some.thresholds.changed();
        assert_eq!(changed.len(), 1);
        assert_eq!(
            (changed[0].key, changed[0].value, changed[0].default),
            ("client_signal_dbm", -78.0, -72.0)
        );
    }

    #[test]
    fn each_limit_has_a_range() {
        for (key, min, max) in [
            ("ap_retry_pct", 1.0, 100.0),
            ("radio_retry_pct", 1.0, 100.0),
            ("client_tx_retry_pct", 1.0, 100.0),
            ("airtime_not_self_pct", 1.0, 100.0),
            ("radio_busy_pct", 50.0, 100.0),
            ("client_signal_dbm", -95.0, -40.0),
            ("neighbor_cci_dbm", -95.0, -30.0),
            ("band_power_delta_db", 0.0, 20.0),
            ("roam_ping_pong_count", 2.0, 100.0),
            ("cpu_baseline_delta_pct", 1.0, 100.0),
            ("device_temp_warn_c", 75.0, 125.0),
            ("mesh_min_snr_db", 1.0, 60.0),
        ] {
            let set = |value| Thresholds::new(&BTreeMap::from([(key.to_string(), value)]));
            for value in [min, max] {
                let changed = set(value).expect(key).changed();
                assert_eq!((changed[0].key, changed[0].value), (key, value));
            }
            for value in [min - 0.1, max + 0.1, f64::NAN, f64::INFINITY] {
                let error = set(value).expect_err(key);
                assert!(
                    error.contains(&format!("{key} must be {min} to {max}")),
                    "{error}"
                );
            }
        }
    }

    #[test]
    fn a_wrong_config_is_refused() {
        let quiet = |lines: &str| format!("[[quiet]]\nrule = \"{RULE}\"\n{lines}");
        for (text, part) in [
            (
                "[thresholds]\nclient_signal = -78".into(),
                "no limit is named \"client_signal\"",
            ),
            ("[thresholds]\nap_retry_pct = \"9\"".into(), "wrong value"),
            (
                "[thresholds]\nroam_ping_pong_count = 4.5".into(),
                "a whole number",
            ),
            (
                "[[quiet]]\nrule = \"nope\"\nwhy = \"x\"".into(),
                "quiet 1: no rule is named \"nope\"",
            ),
            ("[[quiet]]\nwhy = \"x\"".into(), "missing field `rule`"),
            (quiet(""), "missing field `why`"),
            (quiet("why = \" \""), "why is empty"),
            (quiet("why = \"x\"\nmatch = \"\""), "match is empty"),
            (quiet("why = \"x\"\nmach = \"y\""), "unknown field `mach`"),
            (
                quiet("why = \"x\"\nuntil = \"2026-02-30\""),
                "until must be a date",
            ),
            (
                quiet("why = \"x\"\nuntil = \"2026/06/30\""),
                "until must be a date",
            ),
            (
                quiet("why = \"x\"\nuntil = \"2026-06-30T00:00:00Z\""),
                "until must be a date",
            ),
            (quiet("why = \"x\"\nuntil = 2026-06-30"), "wrong value"),
        ] {
            let error = load(&text).expect_err(&text);
            assert!(error.contains(part), "{part:?} not in {error}");
        }
    }

    #[test]
    fn a_quiet_rule_needs_the_rule_and_the_text() {
        let found = finding("ap-one 02:00:00:00:00:09: the signal of this client stays weak");
        let all = quiet(None, None);
        let this = quiet(Some("02:00:00:00:00:09"), None);
        let other = quiet(Some("02:00:00:00:00:08"), None);
        assert!(all.matches(&found) && this.matches(&found) && !other.matches(&found));
        let mut elsewhere = this.clone();
        elsewhere.rule = "ap_health.port_errors_or_flaps_climbing".to_string();
        assert!(!elsewhere.matches(&found));
        assert_eq!(verdict(&[], &found, 0), Verdict::Shown);
        assert_eq!(
            verdict(std::slice::from_ref(&other), &found, 0),
            Verdict::Shown
        );
        assert_eq!(
            verdict(&[other, this.clone()], &found, 0),
            Verdict::Quiet(&this)
        );
    }

    #[test]
    fn a_quiet_rule_ends_after_its_last_day() {
        let found = finding("ap-one: weak");
        let rule = quiet(None, Some("2026-06-30"));
        let at = |rules: &[Quiet], now| match verdict(rules, &found, now) {
            Verdict::Shown => "shown",
            Verdict::Quiet(_) => "quiet",
            Verdict::Ended(_) => "ended",
        };
        let ended = [rule];
        assert_eq!(at(&ended, LAST_DAY + DAY - 1), "quiet");
        assert_eq!(at(&ended, LAST_DAY + DAY), "ended");
        // Another rule still applies, in both orders.
        let [rule] = ended;
        let both = [rule.clone(), quiet(None, None)];
        assert_eq!(at(&both, LAST_DAY + DAY), "quiet");
        let both = [quiet(None, None), rule];
        assert_eq!(at(&both, LAST_DAY + DAY), "quiet");
    }
}
