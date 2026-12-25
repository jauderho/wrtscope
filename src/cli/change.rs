//! `wrtscope propose`, `apply`, `undo` and `changes`. The only commands that can use the login
//! that writes are `apply` and `undo`.

use std::fmt::Write as _;
use std::io::{BufRead, IsTerminal as _};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use wrtscope::action::{Channel, Setting, WriteCall};
use wrtscope::apply::{
    self, CHANGE_SCHEMA, Change, Clock, End, Order, State, blocked, current, resolved,
};
use wrtscope::check::WINDOW;
use wrtscope::fingerprint::Fingerprinter;
use wrtscope::inventory::{Device, Inventory};
use wrtscope::ledger::{Claim, Entry, LEDGER_SCHEMA, Prediction};
use wrtscope::metrics::{Metric, Stat};
use wrtscope::propose::{Bound, GRADE_HOURS, Limits, Outcome, Proposal, address, propose};
use wrtscope::radio::reply;
use wrtscope::record::Snapshot;
use wrtscope::registry::{Source, UciPackage};
use wrtscope::store::Store;
use wrtscope::terminal::sanitize;
use wrtscope::transport::{DeviceAccess, Session, WriteSession};
use wrtscope::types::{now_unix_millis, utc};
use wrtscope::uci;

use super::collect::key_path;
use super::series::load_trimmed;
use super::{CLEAN, CONTENT, COULD_NOT_RUN, Ctx, env, json, ledger as read_ledger, warn};

const HOUR_MS: u64 = 3_600_000;
/// Values that settle a prediction: two hours at one each 15 minutes.
const MIN_SAMPLES: usize = 8;

struct Started(Instant);

impl Clock for Started {
    fn seconds(&self) -> u32 {
        u32::try_from(self.0.elapsed().as_secs()).unwrap_or(u32::MAX)
    }

    fn sleep(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

struct Data {
    inventory: Inventory,
    store: Store,
    snapshots: Vec<Snapshot>,
    outcome: Outcome,
}

fn load(ctx: &Ctx) -> Result<Data> {
    let inventory = ctx.inventory()?;
    let (store, list) = ctx.snapshots()?;
    let mut notes = Vec::new();
    let mut snapshots = Vec::new();
    for reference in list.iter().skip(list.len().saturating_sub(WINDOW)) {
        snapshots.extend(load_trimmed(ctx, &store, reference, &mut notes)?);
    }
    // The newest one says how the site is now. An older one must not stand for it.
    if list.last().map(|r| r.taken_ms) != snapshots.last().map(|s| s.taken_ms) {
        bail!("the newest snapshot cannot be read: run collect first");
    }
    let limits = Limits {
        airtime: inventory.airtime_limit,
        retry: inventory.retry_limit,
        signal: inventory.signal_limit,
    };
    let outcome = propose(&snapshots, limits);
    Ok(Data {
        inventory,
        store,
        snapshots,
        outcome,
    })
}

/// `below 40.0%`, or `above -72.0 dBm`.
fn bound_text(metric: Metric, bound: Bound) -> String {
    let (side, value) = match bound {
        Bound::Below(value) => ("below", value),
        Bound::Above(value) => ("above", value),
    };
    let unit = metric.unit();
    let space = if unit == "%" { "" } else { " " };
    format!("{side} {value:.1}{space}{unit}")
}

fn describe(p: &Proposal) -> String {
    let mut out = String::new();
    let mut line = |text: String| {
        let _ = writeln!(out, "{}", sanitize(&text));
    };
    line(format!("{} {}", p.id, p.device));
    line(format!("  {}: {} -> {}", p.address(), p.from, p.to));
    for text in &p.evidence {
        line(format!("  {text}"));
    }
    line(format!(
        "  expected: median {} of {} {} in the next {GRADE_HOURS} hours",
        p.metric.name(),
        p.graded,
        bound_text(p.metric, p.bound)
    ));
    for guard in &p.guards {
        let what = match guard.metric {
            Metric::AirtimeNotSelf => guard.subject.clone(),
            other => format!("{} of {}", other.name(), guard.subject),
        };
        line(format!(
            "  must not get worse: {what} stays {}",
            bound_text(guard.metric, guard.bound)
        ));
    }
    let clients: Vec<&str> = p.clients.iter().map(|m| m.as_str()).collect();
    if clients.is_empty() {
        line("  no client was connected in the newest snapshot".to_string());
    } else {
        line(format!(
            "  {} clients lose the connection for some seconds: {}",
            clients.len(),
            clients.join(", ")
        ));
    }
    line(format!(
        "  undo: `wrtscope undo <CHANGE>` sets {} to {} again",
        p.address(),
        p.from
    ));
    out
}

pub(super) fn propose_command(ctx: &Ctx, out: &mut String, as_json: bool) -> Result<u8> {
    let found = load(ctx)?.outcome;
    if as_json {
        json(out, &found)?;
    } else {
        for proposal in &found.proposals {
            out.push_str(&describe(proposal));
        }
        if found.proposals.is_empty() {
            writeln!(out, "no proposal")?;
        }
        for skipped in &found.skipped {
            let text = format!("{}: {}", skipped.subject, skipped.reason);
            writeln!(out, "{}", sanitize(&text))?;
        }
    }
    Ok(if found.proposals.is_empty() {
        CLEAN
    } else {
        CONTENT
    })
}

/// Shows `text` and waits for the id. Without a terminal, only `--approve` with the same id
/// counts.
fn approval(text: &str, id: &str, given: Option<&str>) -> Result<String> {
    if let Some(given) = given {
        if given != id {
            bail!("--approve names another id than {id}");
        }
        return Ok("--approve".to_string());
    }
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        bail!("a person must approve this: use a terminal, or --approve {id}");
    }
    for line in text.lines() {
        warn(line);
    }
    warn(&format!(
        "Type {id} to approve this change, or press Enter to stop:"
    ));
    typed(id, std::io::stdin().lock())?;
    Ok("typed in a terminal".to_string())
}

fn typed(id: &str, mut input: impl BufRead) -> Result<()> {
    let mut line = String::new();
    input
        .read_line(&mut line)
        .context("cannot read the terminal")?;
    if line.trim() != id {
        bail!("not approved, nothing was changed");
    }
    Ok(())
}

/// The timer that `apply::run` will use, when the newest snapshot has the config.
fn known_timer(data: &Data, p: &Proposal) -> Option<u32> {
    let devices = &data.snapshots.last()?.devices;
    let device = devices.iter().find(|d| d.name == p.device)?;
    let body = reply(device, &Source::Uci(UciPackage::Wireless)).ok()?;
    Some(apply::timer_s(&uci::sections(body)?, &p.radio, &p.to))
}

/// Without the config of the device, `timer` is `None` and the slowest timer is shown.
fn dryrun(out: &mut String, text: &str, order: &Order, timer: Option<u32>) -> Result<()> {
    out.push_str(text);
    let calls = [
        WriteCall::Set {
            radio: order.radio.clone(),
            value: order.to,
        },
        WriteCall::Apply {
            timeout_s: timer.unwrap_or_else(|| apply::timeout_s(Channel::Auto, 160)),
        },
        WriteCall::Confirm,
    ];
    for call in calls {
        let call = call.call();
        writeln!(out, "  {} {} {}", call.object, call.method, call.args)?;
    }
    writeln!(
        out,
        "dry run: nothing was sent. confirm is sent only when all checks pass"
    )?;
    Ok(())
}

/// Every other device that wrtscope knows. One that cannot be read is a reason to stop.
fn others(accesses: &[(String, DeviceAccess)]) -> Result<(), String> {
    for (name, access) in accesses {
        let session = Session::connect(access).map_err(|e| format!("{name}: {e}"))?;
        apply::all_on_air(&session).map_err(|why| format!("{name}: {why}"))?;
    }
    Ok(())
}

/// Predictions with claims that wait for their deadline.
fn pending(store: &Store, now_ms: u64) -> Result<Vec<String>> {
    let (entries, all_read) = read_ledger(store)?;
    if !all_read {
        bail!("the ledger cannot be read in full");
    }
    Ok(entries
        .into_iter()
        .filter(|e| !e.prediction.claims.is_empty() && e.prediction.deadline_ms > now_ms)
        .map(|e| e.id)
        .collect())
}

/// `above` and `below` of a prediction.
fn sides(bound: Bound) -> (Option<f64>, Option<f64>) {
    match bound {
        Bound::Below(value) => (None, Some(value)),
        Bound::Above(value) => (Some(value), None),
    }
}

/// The main prediction of a proposal, then one for each radio that must not get worse.
fn predictions(p: &Proposal, now_ms: u64, anchor_ms: u64) -> Result<Vec<Entry>> {
    let (above, below) = sides(p.bound);
    let base = Prediction {
        schema: LEDGER_SCHEMA,
        collector: wrtscope::collector_id(),
        recorded_ms: now_ms,
        anchor_ms,
        deadline_ms: now_ms.saturating_add(GRADE_HOURS * HOUR_MS),
        hypothesis: match p.to {
            Setting::Channel(_) => format!("channel {} has less airtime of others", p.to),
            Setting::Width(_) => format!("htmode {} has fewer retries", p.to),
            Setting::Power(_) => {
                format!("with {} the client {} uses a better AP", p.to, p.graded)
            }
        },
        metric: p.metric,
        subject: p.graded.clone(),
        stat: Stat::Median,
        above,
        below,
        min_samples: MIN_SAMPLES,
        claims: vec![Claim {
            device: p.device.clone(),
            id: Some(p.mac.clone()),
            address: p.address(),
        }],
        control_of: None,
        baseline: Some(p.baseline),
    };
    if let Some(problem) = base.problem() {
        bail!("{problem}");
    }
    let main = base
        .clone()
        .entry()
        .context("cannot encode the prediction")?;
    let mut out = vec![main];
    for guard in &p.guards {
        let (above, below) = sides(guard.bound);
        let harm = if guard.metric == Metric::AirtimeBusy {
            "fill"
        } else {
            "harm"
        };
        let guard = Prediction {
            hypothesis: format!("the change does not {harm} {}", guard.subject),
            metric: guard.metric,
            subject: guard.subject.clone(),
            above,
            below,
            claims: Vec::new(),
            control_of: Some(out.first().map(|e| e.id.clone()).unwrap_or_default()),
            baseline: None,
            ..base.clone()
        };
        out.push(guard.entry().context("cannot encode the prediction")?);
    }
    Ok(out)
}

fn device<'a>(inventory: &'a Inventory, name: &str) -> Result<&'a Device> {
    inventory
        .devices
        .iter()
        .find(|d| d.name == name)
        .with_context(|| format!("no device named {name} in the config"))
}

/// Runs `order` and writes each step down. The id of the change is in `change`.
fn execute(
    data: &Data,
    order: &Order,
    mut change: Change,
    entries: &[Entry],
    waiting: &[String],
) -> Result<Change> {
    let inventory = &data.inventory;
    let target = device(inventory, &change.device)?;
    let access = target.apply_access(inventory.timeout, &env)?;
    let mut accesses = Vec::new();
    // An undo must not wait for another device that is down.
    if change.undoes.is_none() {
        for other in inventory.devices.iter().filter(|d| d.name != target.name) {
            accesses.push((other.name.clone(), other.access(inventory.timeout, &env)?));
        }
    }
    let secrets = Fingerprinter::load_or_create(&key_path(inventory))?;
    let session =
        WriteSession::connect(&access).with_context(|| format!("{}: write login", target.name))?;
    let start = |change: &Change| -> Result<(), String> {
        let check = |lines: Vec<Change>, unreadable: usize| {
            if unreadable > 0 {
                return Some("changes.jsonl cannot be read in full".to_string());
            }
            let undoes = change.undoes.as_deref();
            blocked(&current(lines), waiting, &change.mac, &change.radio, undoes)
        };
        let written = data.store.append_change(change, check);
        written.map_err(|e| e.to_string())??;
        for entry in entries {
            let written = data.store.append_prediction(entry);
            written.map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    let mut begun = false;
    let end = apply::run(
        &session,
        &Started(Instant::now()),
        &secrets,
        order,
        &mut || others(&accesses),
        &mut |timer_s| {
            begun = true;
            change.timer_s = Some(timer_s);
            start(&change)
        },
    );
    session.close();
    (change.state, change.why) = match end {
        End::Kept => (State::Kept, "all checks passed".to_string()),
        End::RolledBack(why) => (State::RolledBack, why),
        End::Open(why) => (State::Open, why),
        End::NotStarted(why) => (State::NotApplied, why),
    };
    change.at_ms = now_unix_millis().unwrap_or(change.at_ms);
    if begun {
        record(&data.store, &change)?;
    } else {
        // Nothing was written down, so there is no prediction to look at.
        change.prediction = None;
    }
    Ok(change)
}

/// Adds the newest state of a change. An undo that was kept also closes the change before it.
fn record(store: &Store, change: &Change) -> Result<()> {
    let add = |line: &Change| -> Result<()> {
        store
            .append_change(line, |_, _| None)?
            .map_err(anyhow::Error::msg)
    };
    add(change)?;
    if let (State::Kept, Some(id)) = (change.state, &change.undoes) {
        let (lines, _) = store.changes()?;
        if let Some(mut old) = current(lines).into_iter().find(|c| c.id == *id) {
            old.state = State::Undone;
            old.why = format!("undone by {}", change.id);
            old.at_ms = change.at_ms;
            add(&old)?;
        }
    }
    Ok(())
}

fn line(change: &Change) -> String {
    let mut text = format!(
        "{} {} {} {}: {} -> {}\n  {}, {}",
        change.state.label(),
        change.id,
        change.device,
        address(&change.radio, &change.to),
        change.from,
        change.to,
        utc(change.at_ms),
        change.why
    );
    if let Some(id) = &change.prediction {
        text.push_str(&format!("\n  prediction {id}: `wrtscope grade --id {id}`"));
    }
    text
}

fn print(out: &mut String, change: &Change) -> Result<()> {
    for text in line(change).lines() {
        writeln!(out, "{}", sanitize(text))?;
    }
    Ok(())
}

fn finish(out: &mut String, change: &Change) -> Result<u8> {
    print(out, change)?;
    Ok(match change.state {
        State::Kept => {
            writeln!(
                out,
                "run `wrtscope collect` now, so that the change is recorded"
            )?;
            CLEAN
        }
        State::NotApplied => COULD_NOT_RUN,
        State::Open => {
            writeln!(
                out,
                "look at the device now. Then run `wrtscope changes --resolve {}`",
                change.id
            )?;
            CONTENT
        }
        _ => CONTENT,
    })
}

pub(super) fn apply_command(
    ctx: &Ctx,
    out: &mut String,
    id: &str,
    approve: Option<&str>,
    dry: bool,
) -> Result<u8> {
    let data = load(ctx)?;
    let Some(proposal) = data.outcome.proposals.iter().find(|p| p.id == id) else {
        bail!(
            "there is no proposal {id} now. An edit of the config or new data makes a proposal void: run `wrtscope propose`"
        );
    };
    let order = Order {
        radio: proposal.radio.clone(),
        from: proposal.from,
        to: proposal.to,
        config: Some(proposal.config.clone()),
    };
    let text = describe(proposal);
    // Before the approval, so that nobody approves what cannot start.
    let access = device(&data.inventory, &proposal.device)?
        .apply_username
        .is_some();
    if !access {
        bail!(
            "changes are not permitted on {}: set changes = \"ask\" for it in the config",
            proposal.device
        );
    }
    let now_ms = now_unix_millis().context("cannot read the clock")?;
    let (lines, unreadable) = data.store.changes()?;
    if unreadable > 0 {
        bail!("{unreadable} lines of changes.jsonl cannot be read");
    }
    let waiting = pending(&data.store, now_ms)?;
    if let Some(why) = blocked(
        &current(lines),
        &waiting,
        &proposal.mac,
        &proposal.radio,
        None,
    ) {
        bail!("{why}");
    }
    let anchor_ms = data.snapshots.last().map_or(0, |s| s.taken_ms);
    predictions(proposal, now_ms, anchor_ms)?;
    if dry {
        dryrun(out, &text, &order, known_timer(&data, proposal))?;
        return Ok(CLEAN);
    }
    let approved = approval(&text, id, approve)?;
    // The person took time. The prediction must be older than the change, and not much older.
    let now_ms = now_unix_millis().context("cannot read the clock")?;
    let entries = predictions(proposal, now_ms, anchor_ms)?;
    let change = Change {
        schema: CHANGE_SCHEMA,
        id: format!("{id}@{now_ms}"),
        at_ms: now_ms,
        state: State::Started,
        why: "started".to_string(),
        device: proposal.device.clone(),
        mac: proposal.mac.clone(),
        radio: proposal.radio.clone(),
        from: proposal.from,
        to: proposal.to,
        approved,
        evidence: proposal.evidence.clone(),
        prediction: entries.first().map(|e| e.id.clone()),
        undoes: None,
        timer_s: None,
    };
    let done = execute(&data, &order, change, &entries, &waiting)?;
    finish(out, &done)
}

fn find(store: &Store, id: &str) -> Result<Change> {
    let (lines, _) = store.changes()?;
    current(lines)
        .into_iter()
        .find(|c| c.id == id)
        .with_context(|| format!("no change {id} is recorded: run `wrtscope changes`"))
}

pub(super) fn undo_command(
    ctx: &Ctx,
    out: &mut String,
    id: &str,
    approve: Option<&str>,
    dry: bool,
) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let store = ctx.store()?.context("no change is recorded")?;
    let old = find(&store, id)?;
    if !matches!(old.state, State::Kept | State::Open | State::Started) {
        bail!("only a change that is kept or open can be undone");
    }
    let order = Order {
        radio: old.radio.clone(),
        from: old.to,
        to: old.from,
        config: None,
    };
    let text = format!(
        "undo {id} on {}\n  {}: {} -> {}\n  the clients of this radio lose the connection for \
         some seconds\n",
        old.device,
        address(&old.radio, &order.to),
        order.from,
        order.to
    );
    if dry {
        dryrun(out, &text, &order, None)?;
        return Ok(CLEAN);
    }
    let approved = approval(&text, id, approve)?;
    let now_ms = now_unix_millis().context("cannot read the clock")?;
    let change = Change {
        id: format!("undo-{}@{now_ms}", id.split('@').next().unwrap_or(id)),
        at_ms: now_ms,
        state: State::Started,
        why: "started".to_string(),
        from: order.from,
        to: order.to,
        approved,
        evidence: Vec::new(),
        prediction: None,
        undoes: Some(id.to_string()),
        timer_s: None,
        ..old
    };
    let data = Data {
        inventory,
        store,
        snapshots: Vec::new(),
        outcome: Outcome::default(),
    };
    let done = execute(&data, &order, change, &[], &[])?;
    finish(out, &done)
}

pub(super) fn changes_command(
    ctx: &Ctx,
    out: &mut String,
    resolve: Option<&str>,
    clear: Option<&str>,
    as_json: bool,
) -> Result<u8> {
    let inventory = ctx.inventory()?;
    let Some(store) = ctx.store()? else {
        writeln!(out, "no change is recorded")?;
        return Ok(CLEAN);
    };
    let now_ms = now_unix_millis().context("cannot read the clock")?;
    if let Some(id) = clear {
        let mut change = find(&store, id)?;
        if !matches!(change.state, State::RolledBack | State::Open) {
            bail!("only a change that was rolled back or is open can be cleared");
        }
        change.state = State::Cleared;
        change.why = "a person looked at it".to_string();
        change.at_ms = now_ms;
        record(&store, &change)?;
        print(out, &change)?;
        return Ok(CLEAN);
    }
    if let Some(id) = resolve {
        let mut change = find(&store, id)?;
        if !matches!(change.state, State::Started | State::Open) {
            bail!("this change is settled");
        }
        let target = device(&inventory, &change.device)?;
        let session = Session::connect(&target.access(inventory.timeout, &env)?)
            .with_context(|| target.name.clone())?;
        let secrets = Fingerprinter::load_or_create(&key_path(&inventory))?;
        let (state, why) = resolved(&change, now_ms, &session, &secrets);
        // An open change stays as it was. A new time would start the wait again.
        if state != State::Open {
            change.at_ms = now_ms;
            change.state = state;
            change.why = why;
            record(&store, &change)?;
            print(out, &change)?;
            return Ok(CLEAN);
        }
        change.why = why;
        print(out, &change)?;
        return Ok(CONTENT);
    }
    let (lines, unreadable) = store.changes()?;
    if unreadable > 0 {
        warn(&format!(
            "warn: {unreadable} lines of changes.jsonl cannot be read"
        ));
    }
    let all = current(lines);
    if as_json {
        json(out, &all)?;
    } else if all.is_empty() {
        writeln!(out, "no change is recorded")?;
    } else {
        for change in &all {
            print(out, change)?;
        }
    }
    let unsettled = |c: &Change| matches!(c.state, State::Started | State::Open);
    Ok(if unreadable > 0 || all.iter().any(unsettled) {
        CONTENT
    } else {
        CLEAN
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_width_is_predicted_by_retries_and_guarded_by_busy_time() -> Result<()> {
        let p: Proposal = serde_json::from_value(serde_json::json!({
            "id": "c-1", "device": "ap-one", "mac": "02:00:00:00:00:aa", "radio": "radio0",
            "from": "HE80", "to": "HE40", "config": "0", "evidence": [], "clients": [],
            "metric": "radio.retry_index", "graded": "ap-one/radio0", "below": 30.0,
            "baseline": {"samples": 12, "p10": 40.0, "median": 40.0, "p90": 40.0},
            "guards": [{"metric": "airtime.busy", "subject": "ap-one/radio0", "below": 70.0}],
        }))?;
        let entries = predictions(&p, 2, 1)?;
        let [main, guard] = &entries[..] else {
            bail!("{} predictions", entries.len());
        };
        assert_eq!(main.prediction.metric, Metric::RadioRetry);
        assert_eq!(main.prediction.hypothesis, "htmode HE40 has fewer retries");
        assert_eq!(main.prediction.claims[0].address, "wireless.radio0.htmode");
        assert_eq!(guard.prediction.metric, Metric::AirtimeBusy);
        assert_eq!(
            guard.prediction.hypothesis,
            "the change does not fill ap-one/radio0"
        );
        assert_eq!(guard.prediction.below, Some(70.0));
        assert_eq!(guard.prediction.control_of.as_ref(), Some(&main.id));
        Ok(())
    }

    #[test]
    fn a_power_is_predicted_by_the_signal_of_the_client() -> Result<()> {
        let client = "02:00:00:00:00:01";
        let p: Proposal = serde_json::from_value(serde_json::json!({
            "id": "c-1", "device": "ap-one", "mac": "02:00:00:00:00:aa", "radio": "radio0",
            "from": "unset", "to": {"dbm": 20}, "config": "0", "evidence": [], "clients": [],
            "metric": "client.signal", "graded": client, "above": -72.0,
            "baseline": {"samples": 12, "p10": -75.0, "median": -75.0, "p90": -75.0},
            "guards": [{"metric": "radio.retry_index", "subject": "ap-one/radio0", "below": 50.0}],
        }))?;
        let entries = predictions(&p, 2, 1)?;
        let [main, guard] = &entries[..] else {
            bail!("{} predictions", entries.len());
        };
        assert_eq!(main.prediction.subject, client);
        assert_eq!(
            (main.prediction.above, main.prediction.below),
            (Some(-72.0), None)
        );
        assert_eq!(
            main.prediction.hypothesis,
            format!("with 20 dBm the client {client} uses a better AP")
        );
        assert_eq!(main.prediction.claims[0].address, "wireless.radio0.txpower");
        assert_eq!(
            guard.prediction.hypothesis,
            "the change does not harm ap-one/radio0"
        );
        assert_eq!(
            (guard.prediction.above, guard.prediction.below),
            (None, Some(50.0))
        );
        Ok(())
    }

    #[test]
    fn only_the_id_is_an_approval() {
        assert!(typed("c-1", " c-1 \n".as_bytes()).is_ok());
        for other in ["", "\n", "y\n", "yes\n", "c-2\n", "c-1 c-1\n", "\nc-1\n"] {
            assert!(typed("c-1", other.as_bytes()).is_err(), "{other:?}");
        }
    }
}
