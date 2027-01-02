# wrtscope: a uniscope for OpenWrt

Plan for a CLI that records an OpenWrt network, diagnoses it, and then **improves it with
changes that the evidence supports**. The first two parts are modelled on [uniscope](https://github.com/igrigorik/uniscope) v1.0.0
(`bf5a9ff`, MIT), which never writes to the network. The third part is new. Later versions are
compared [below](#later-versions-of-uniscope), up to `831c757`.

Status: **Phases [1](#phase-1-record) (record), [2](#phase-2-configuration) (configuration),
[3](#phase-3-measurement) (measurement), [4](#phase-4-events) (events),
[5](#phase-5-experiment-and-release) (experiment) and [7](#phase-7-optional-sources) (optional
sources) are built, but there is no release yet. Of phase [6](#phase-6-improve) (improve), five
actions are built, and only one was used on a real radio, one time.** 35 of uniscope's 36 rules come over, and one does not apply. The [full mapping](#rules-all-36-mapped) is below. OpenWrt
[packages that fill the gaps](#packages-that-fill-the-gaps) are listed after it, then
[how changes are made](#improving-the-network).

Claims are graded the way uniscope grades them:

- **Sourced**: read in OpenWrt source on 2026-12-23. Component heads were used, plus
  the pinned `rpcd`, `netifd` and `hostapd` versions of 25.12 and 24.10 where noted.
- **Reasoned**: follows from something sourced.
- **Assumed**: plausible and unverified.
- **Measured**: seen on real access points, with read-only calls and
  samples of about one minute: ath9k and ath10k radios on 25.12, and mt7622 and mt7915
  radios (the mt76 driver) on 23.05. This is not a corpus, so
  [Phase 0](#phase-0-capture-real-devices) still comes first.

## What uniscope does

It keeps history that the controller overwrites, and it refuses to guess.

| Layer | Commands | Job |
|---|---|---|
| Record | `collect` | Append compressed snapshots (state) and events (transitions) to a local log |
| Read | `inspect`, `series`, `history` | Show the newest state, one metric over time, every observed config transition |
| Diagnose | `check`, `diff` | 36 deterministic rules, and config changes labelled by what is known of their origin |
| Experiment | `predict`, `grade` | Write down a measurable expectation, then score it against later samples |
| Operate | `doctor`, `prune`, `config`, `skills` | Health of the tool, retention, settings, the bundled agent skill |

wrtscope adds a sixth layer, **Improve**: `propose`, `apply` and `undo`.

These properties are the product. wrtscope changes the first and keeps the rest:

- uniscope has no write path at all. In wrtscope, observing cannot write, and changing is a
  separate command with its own login ([Decision 7](#decision-7-a-separate-write-path)). Both
  use a closed list of possible requests.
- A finding cannot be built without evidence and a falsifier.
- Missing input gives `INDET`, never "healthy". Absent is never zero.
- Every number carries its window and its vantage.
- A gap in collection is a written record.
- Predictions are recorded before the change and cannot be edited.
- Analysis is offline and pure: no I/O and no clock inside a rule.

## What is different on OpenWrt

| Topic | UniFi | OpenWrt | Consequence |
|---|---|---|---|
| Topology | One controller sees every device | Each device knows only itself | wrtscope owns the inventory and joins devices into one site snapshot |
| Config and telemetry | Mixed in one `stat/device` object | Config is UCI, telemetry is ubus and sysfs | No long hand-kept telemetry list. All collected UCI options count as config |
| Radio airtime and retries | Trailing averages over an undocumented window | Cumulative counters | Subtracting two snapshots gives a **declared** window |
| Hourly history | Controller keeps some | None | Nothing to backfill. Trends start with the first `collect` |
| Admin change log | Partial, field-level | None. Only logins are logged | `⚠ UNLOGGED` cannot be ported as is. An [optional helper](#an-audit-log-for-openwrt) recovers the time of each write |
| Event log | Controller database | RAM ring buffer, lost at reboot | Poll often. Entry ids make gaps provable |
| Neighbors | Passive background scan | A scan must be triggered | Neighbor data is opt-in |
| Hardware | One vendor | Many drivers | A counter may exist but never move. Support must be inferred per radio |

## Architecture

```text
 OpenWrt devices (AP, router, switch)
   uhttpd /ubus  ->  rpcd ACL (read-only login)
                         |  closed (object, method, args) registry
                         v
 collect [--snapshot | --events]        networked, cannot write
                         |  secrets fingerprinted before disk
                         v
 THE LOG   sites/<site>/snapshots/*.json.zst
                       /events/<device MAC>/<UTC day>.jsonl, .zst when the day is over
                       /collector_runs.jsonl  /ledger.jsonl
                         |  pure functions
                         v
 inspect  check  diff  history  series  grade
                         v
 judgment: a person, or an agent with the bundled skill
                         v
 propose  ->  approval by a person  ->  apply  ->  grade  ->  keep or undo
                                          |
                                          v  separate login, closed action catalog
                                     one OpenWrt device, with automatic rollback
```

wrtscope runs off the router, on a Mac or Linux host. Flash wear, small storage and
clocks without a battery make the router a poor place for the log.

### Decision 1: Rust, reusing uniscope's vendor-neutral modules

uniscope's core does not know about UniFi. Copy it with its MIT notice, and replace the
vendor edge. Do not try to make one binary serve both: uniscope states "one vendor, done
properly" as a tenet.

| uniscope module | Plan |
|---|---|
| `types`, `quiet`, `grade`, `diff`, `history` | Reuse almost unchanged |
| `log` | Reuse. Widen fetch records from `endpoint` to `(device, source)` |
| `ruleset` | Reuse the overlay, thresholds and redaction. Replace the classification data |
| `check/mod` (`Finding`, `Indeterminate`, catalog) | Reuse unchanged |
| `series` | Reuse point, window and summary types. Add counter deltas |
| `attribute` | Reuse prediction matching. Rewrite corroboration ([Decision 5](#decision-5-a-new-label-in-place-of-unlogged)) |
| `check/*` rules | Keep ids, structure and wording. Change the inputs |
| `registry`, `transport`, `collect`, `events`, `fields` | Rewrite |
| `cli/*` | Reuse. Replace controller flags with an inventory |
| Test tooling: mutation script, read-only guard, hostile-peer tests, generated transcripts, fixture redactor | Port |

wrtscope is BSD-3-Clause and uniscope is MIT. They are compatible, but copied files must
keep the MIT copyright notice.

### Decision 2: ubus over HTTPS, with a read-only login for collection

| Option | Verdict |
|---|---|
| **ubus JSON-RPC over HTTPS** | **Chosen.** rpcd enforces an ACL on the device, so a stolen collection credential still cannot write |
| SSH and shell commands | Rejected as default. Stock OpenWrt has only `root`, so least privilege depends on a forced command. Possible later for devices without `uhttpd` |
| Prometheus exporter | Rejected. It has no config, no events and no secrets boundary |
| An agent on the device | Rejected. It must be packaged and trusted on each architecture |

For collection, this is stronger than uniscope's guarantee. There, read-only rests on client
code and a viewer key. Here the client registry **and** the device ACL must both fail.

Setup per device: install `uhttpd-mod-ubus` if it is missing, add one `login` section to
`/etc/config/rpcd` with `list read 'wrtscope'` and **no** `write` list, and add one ACL
file, `/usr/share/rpcd/acl.d/wrtscope.json`. `wrtscope config acl` prints both for review.
The user installs them, because wrtscope never grants itself access.

Tested on OpenWrt 25.12.7 in a container, with this ACL: each planned read of an object that
exists succeeded, and `uci set`, `system reboot` and a read of `/etc/shadow` were refused.

Transport rules carried over: HTTPS required and certificates verified by default, explicit
opt-outs, no redirects, bounded responses, credentials from the environment (the OS
keychain is planned), and error text that never repeats a response body. Two additions:

- OpenWrt certificates are self-signed. Support pinning a SHA-256 certificate fingerprint
  per device, so that `--tls-insecure` is not the normal case.
- `session.login` creates a temporary session on the device, so each run also calls
  `session.destroy`. These are the only two calls that touch device state. The security
  document must say so.

### Decision 3: one site snapshot per run

Several rules compare access points with each other. A snapshot therefore holds every
device in the inventory, plus an outcome for each `(device, source)` pair. A device that
is down is recorded as failed, and the run continues.

```toml
[[device]]
name = "ap-office"
url  = "https://192.168.1.2"
role = "ap"               # router | ap | switch
uplink_port = "wan"       # optional; without it, uplink findings say "port", not "uplink"
changes = "never"         # never (default) | approve
```

The stable device key is the MAC address from the device, never the name or the IP. Each
snapshot also stores the device clock beside the collector clock. Events from two access
points can only be ordered if the skew between them is known.

`system.info` reports local time and does not state the time zone. The skew is therefore
known only modulo 15 minutes, and it is recorded as unknown when it is more than 2 minutes.

After five failed calls in a row to one device, the rest are recorded as failed and are not
sent. Without this limit, a device that hangs costs one timeout for each call.

### Decision 4: secrets never reach the log

uniscope stores Wi-Fi passphrases in its snapshots and warns about it. rpcd cannot help
here: its UCI ACL works per config file, not per option, so read access to `wireless`
includes the keys (Sourced).

The collector replaces secret values in memory with `hmac:<hex>`, using a local random key.
A changed passphrase still shows as a change, and its value is never stored. This covers
Wi-Fi keys, SAE and RADIUS secrets, PPPoE passwords, WireGuard private and preshared
keys, and DAWN's `shared_key` and `iv`. The same projection applies to
`network.wireless status`, which repeats the wireless config. An option whose name matches a
secret pattern is fingerprinted even if unknown. This includes `name=value` lines inside a
value, such as `wpa_passphrase=` in `hostapd_options`, and passwords in URLs. Three forms are
found without a name: private keys in PEM form, JSON web tokens, and a user name of 20 or more
characters without a password in a URL, which is a token.

Limits:

- Someone who has both the log and the local key can still test guesses against a weak
  passphrase.
- A password in free text, with no `=` and no secret option name, is not found. An example is
  `password x` in `pppd_options`.

### Decision 5: a new label in place of UNLOGGED

On UniFi, `⚠ UNLOGGED` is meaningful because the controller normally logs admin changes.
OpenWrt never records which option changed (Sourced: rpcd's `uci` code writes no log
line). The label would fire on every change and mean nothing.

What OpenWrt does give:

- LuCI logs accepted and failed logins with user and source address (Sourced). dropbear
  logs each SSH login and exit, with the key fingerprint (Measured).
- `file.stat` gives the modification time of `/etc/config/<name>` (Measured). This can
  narrow the bracket between two snapshots, provided the device clock was set at the time.
- The optional [audit helper](#an-audit-log-for-openwrt) logs every write, so a change that
  is undone between two snapshots still leaves a trace.

| Label | Meaning |
|---|---|
| `✓ ATTRIBUTED <id>` | A prediction recorded before the window claims this change |
| `· login in window` | Nobody claims it. Someone logged in during the window. This is not authorship |
| `⚠ NO LOGIN SEEN` | Nobody claims it, and the log covers the window without a gap and shows no login |
| `? coverage unproven` | The log has a gap, restarted, or was not polled past the window |

`⚠ NO LOGIN SEEN` is the strong label. Its precondition must be printed with it: a session
opened before the window, a script, a package upgrade and a serial console all look the same.

### Decision 6: prove event coverage with log ids

`log.read` returns `id`, `time` (ms), `priority` and `msg`. The id increases by one per
entry (Sourced: `ubox/log/syslog.c`). If the oldest entry returned has an id above
`cursor + 1`, entries were lost, and a `Gap` is written. An id lower than the cursor, or a
new boot, means the buffer restarted, which is also a `Gap`. When the entry at the cursor is not
in the reply any more, the id `cursor + 1` proves nothing, because the ids can have started again.
After a boot, the log counts as complete from the start only when id 0 comes in the first minute
(Assumed) or before the time sync.

With a full buffer, a reply can start with one or two stale rows that have any id. This occurred two
times in a day, and looked like 900 million lost entries (Measured). The ids only go
up, so all rows before the last step down are dropped and counted as unreadable.

The buffer is 128 KB on a default install and lives in RAM. With a 64 KB
buffer, real devices held about 650 entries with unbroken ids, covering 46 minutes and
less, down to **6 minutes** (Measured). Most entries were 802.11k beacon traffic caused by the
steering daemon.

The device logs its time in UTC. Before the first time sync that time is wrong, so an entry
that is older than the start of the device gets no time. `log.read` needs `stream: false`,
because otherwise the reply is a file descriptor.

`BEACON-REQ-TX-STATUS` lines, and `BEACON-RESP-RX` lines without a report, are counted and
not stored. They were 84% of all entries (Measured). Answers with a report are kept for
rule 26. All other lines are stored as they are, after the secrets are replaced.

Poll every two minutes. Each run records the time the buffer covers. `doctor` warns when
that is less than three polling intervals, and suggests a larger `log_size` or remote syslog.

### Decision 7: a separate write path

| Part | Can write? | Login |
|---|---|---|
| `collect`, `doctor` | No. The write requests are not in its registry | `wrtscope`, read-only |
| `inspect`, `check`, `diff`, `propose`, `grade` | No. They are offline | None |
| `apply`, `undo` | Yes, only the [action catalog](#action-catalog) | `wrtscope-apply`, optional |

- A device without the second login, or with `changes = "never"`, cannot be changed. This is
  the default, so using wrtscope only to observe stays possible.
- The scheduled job uses only the read-only login.
- rpcd limits writes by config file, not by option (Sourced). A login that can set the channel
  could also set the Wi-Fi password. The option-level limit is therefore wrtscope's own code,
  and the write login needs stronger protection than the read login. Keep it in the OS
  keychain, never in the environment of a scheduled job.

## Data sources

Everything here is read through ubus. "Base" means a normal image with LuCI.

| Source | Call | Gives | Availability |
|---|---|---|---|
| Identity | `system.board`, `system.info` | Model, board name, release, kernel, uptime, clock, memory | Base |
| Config | `uci.configs`, `uci.get` | Declared settings. Allow-list: `wireless`, `network`, `system`, `dhcp`, `firewall`, `usteer`, `dawn`, `mwan3`, `sqm`, `wifi_schedule` | Base |
| Radio state | `network.wireless.status`, `iwinfo.info` | Interface-to-radio map, channel, center channel, power, noise, HT mode | Base. Over HTTPS on 25.12 also `rpcd-mod-luci` |
| Power limits | `iwinfo.txpowerlist` | Highest permitted power | Base |
| Airtime | `iwinfo.survey` | Active, busy, rx and tx time, noise per frequency | Base, from 23.05 to 25.12. Driver-dependent |
| Clients | `iwinfo.assoclist` | Signal, average signal, noise, rates, packets, retries, connected time, mesh link state | Base |
| BSS state | `hostapd.<if>.get_status`, `get_clients` | Real channel, channel utilization, CAC state, 802.11k/v counters, client capabilities, rx and tx airtime per client | Base. Airtime is driver-dependent |
| Ports | `network.device.status` | Speed, carrier, error counters, modes supported locally and advertised by the peer | Base |
| Switch ports | `luci.getSwconfigPortState` | Speed and link of ports behind an older `swconfig` switch | Base with LuCI, on devices without DSA |
| Interfaces | `network.interface.dump` | WAN up, uptime, errors | Base |
| Kernel files | `file.read`, exact paths | `/proc/stat`, thermal and hwmon sensors, `carrier_changes`, bridge port state | Base. Sensors vary |
| Hostnames | DHCP leases file | Client names | The DHCP server only |
| Events | `log.read` | hostapd, netifd, kernel and login messages | Base |
| Steering | `dawn.get_hearing_map`, or `usteer.get_clients` with `usteer.remote_info` | Signal of one client at several APs at the same time | Optional: `dawn` (Measured) or `usteer` (Measured in a container) |
| Neighbors | `iwinfo.scan` | Nearby BSSs with channel, width and signal | Base, opt-in |
| PoE | `poe` ubus object, or `pse` in port status | Budget and per-port power | Optional: `realtek-poe`. `pse` is in netifd's main branch, not 25.12 |
| WAN tracking | `mwan3.status` | State of each WAN interface, such as `online` or `offline` | Optional: `mwan3` (Sourced for 23.05, 24.10 and the main branch) |
| WAN latency | `file.exec` of one exact `ping` command | Round-trip time and loss | Opt-in |

`file.exec` ACLs can match the full command line, so the ACL permits that one `ping` and nothing
else. In a container with 25.12.7, another address, more options, `/bin/sh` and `/bin/cat` were
all refused (Measured).

### Traps in this data

Each needs a test.

1. **Unsupported counters look like zero.** `iwinfo` clears each entry and always emits
   every field, so an unsupported counter arrives as `0`, not as absent (Sourced). A counter
   that stays at zero across a whole series while traffic flows is "not supported".
2. **Survey noise is an unsigned byte.** `157` means -99 dBm (Measured). `0` means the
   frequency was not visited, not 0 dBm. The mt7915 radios always
   report `0`, even on the channel in use, so noise is `INDET` there (Measured).
3. **Retries and packets use different units.** The kernel counts `tx_packets` in MSDUs and
   `tx_retries` in MPDUs (Sourced). With aggregation, the quotient is an index and not a
   true percentage. uniscope's retry thresholds cannot be reused without calibration.
   One mt7622 client gained 17 retries for 6 packets. On mt7915, `retries` and `failed` are
   almost the same number for every client, so they cannot both mean what
   their names say (Measured).
4. **`rx_time` includes other networks' frames on some drivers.** Over 60 seconds, the
   ath9k radio reported 16.4% busy, 14.8% rx and 0.8% tx, with one nearly idle client, so
   that rx was almost all neighbors. The ath10k radio, with no clients, reported 10.4% busy and
   almost no rx (Measured). So `busy - rx - tx`, the direct translation of uniscope's
   formula, reads near zero on a radio surrounded by neighbors. Use
   `busy - tx - (rx airtime of our own clients)`, with the last term from
   `hostapd.get_clients`. Two more limits (Measured):
   - On mt7622, rx was **larger than busy** (39% and 23%). Never subtract survey rx.
   - On mt7915, per-client **tx** airtime added up to seven to nine times the radio's own tx
     time. Always take tx from the survey, never from the clients.
5. **Counters reset.** Discard an interval if the device rebooted, the frequency changed,
   any counter went down, or the client reassociated (`connected_time` is too small).
6. **Anonymous UCI sections have unstable names.** `cfg033579` contains the section's
   position and a content hash (Sourced: `uci/list.c`). Use the section name if it is set,
   otherwise a natural key: device, network and SSID for a `wifi-iface`, MAC for a DHCP
   host, name for a firewall rule. Otherwise use the index, and say so in the output.
7. **The network port may not be the cable.** On `swconfig` devices, `eth0` is the internal
   link to the switch chip. It always reads `1000F`, with an empty peer list, whatever the
   cable does (Measured). Treat an empty peer list as `INDET` and read the switch instead.
   On the device sampled, `getSwconfigPortState` also returned 29 stale rows before the 7 real
   ones, so keep the last row for each port. A device without such a switch answers
   `{"error": "No such switch"}` with ubus status 0 (Measured in a container).
8. **Staged edits are invisible.** rpcd keeps uncommitted changes per session. wrtscope sees
   committed config only.
9. **"Up" may be false.** On one device a radio failed to load its firmware at boot and sent
   nothing. `network.wireless status` still reported `up: true`, `iwinfo` still gave a
   channel, and the survey active time still advanced (Measured). The proof was the missing
   `hostapd.<if>` object. Decide "on air" from hostapd, never from netifd.
   hostapd can be wrong too. After firmware crashes, one ath10k radio sent nothing for days
   while hostapd still reported `ENABLED`, and the active and busy times still advanced
   (Measured). The transmit time stood still. Healthy radios used at least 0.3% of the active
   time to transmit, because beacons never stop. `ap_health.radio_silent` checks this.
   A neighbor scan can cause it: an ath10k radio (QCA988x, OpenWrt 25.12.7) stopped in the
   moment of its first scan, with no line in the log (Measured). `wifi down` and `wifi up` for
   this one radio repaired it. So `collect --neighbors` looks at the transmit time after each
   scan. When it stands still, it prints a warning with these commands and scans nothing more.
10. **Roams cross clocks.** A roam is a disconnect on one device and a connect on another.
    Correct for the recorded skew, and refuse to order events closer together than the
    remaining error.

11. **An ACL needs the target of a symbolic link too.** rpcd allows a read of
    `/sys/class/net/eth0/carrier_changes` only with a permission for that path and for the
    path that it points to, such as `/sys/devices/virtual/net/eth0/carrier_changes`
    (Measured in a container). The target is different on each model, so the ACL has a
    pattern: `/sys/devices/*/net/eth0/carrier_changes`.
12. **`network.wireless.status` fails over HTTPS on 25.12.** `uhttpd` adds `ubus_rpc_session` to the
    arguments of each call. netifd of 25.12.7 answers an argument that it does not know with
    "invalid argument" (Measured in a container and on one access point). 23.05.5 accepts it.
    wrtscope then calls `luci-rpc.getWirelessDevices` of `rpcd-mod-luci`, which gives the same reply
    and an `iwinfo` part (Measured). Of the other calls, the ones to `system`, `network.*`, `log`,
    `iwinfo`, `hostapd.*` and `dawn` accept the argument there. An ACL from before this
    does not permit the second call, and the error text says so. The SSH bridge does not add the
    argument, so it hides this.

## Rules: all 36 mapped

- **Port**: same logic and default, new decoder.
- **Adapt**: same question, but the inputs, wording or threshold must change.
- **Conditional**: works only with an optional package or flag, and is `INDET` without it.
- **Drop**: no OpenWrt equivalent.

Rule ids stay the same, so uniscope's explainers and habits carry over.

### Governance and WLAN (14)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 1 | `governance.channel_auto` | Adapt | UCI `channel` is `auto` or unset. hostapd selects when the radio starts, not nightly, so rewrite the explanation. Keep the mesh and uplink exception | 2 |
| 2 | `governance.channel_not_in_effect` | Port | UCI `channel` against `hostapd.get_status`. Attach radar events once Phase 4 exists. A client-mode interface on the radio also forces the channel. An enabled AP interface with no hostapd object is **not on air**, which is a Warn and not `INDET` (trap 9) | 2 |
| 3 | `governance.width_not_in_effect` | Port | UCI `htmode` against operating width. `INDET` during CAC. Name `noscan` and 20/40 coexistence as causes on 2.4 GHz | 2 |
| 4 | `governance.tx_power_auto_or_max` | Adapt | UCI `txpower` unset, or operating power at the top of `txpowerlist`. Only with two or more APs | 2 |
| 5 | `governance.tx_power_band_imbalance` | Port | `iwinfo` power per band. Antenna gain is usually unknown, so use uniscope's conducted-power fallback and say so | 2 |
| 6 | `governance.band_2g_overlap_risk` | Port | Operating channel and width. Name the 1/5/9/13 plan when the country allows it | 2 |
| 7 | `governance.min_rssi_active` | Adapt | UCI `rssi_reject_assoc_rssi` and `rssi_ignore_probe_request`. These refuse entry and do not kick, so rewrite the explanation | 2 |
| 8 | `governance.wlan_roaming_assistant_active` | Adapt | DAWN's `kicking` mode (3, both methods, when it is not set: Sourced) and RSSI settings, or `usteer` thresholds such as `min_snr`. This is where kicks happen on OpenWrt. Silent when neither is installed | 2 |
| 9 | `governance.wlan_protocol_hygiene` | Adapt | All five checks: SSIDs per radio, 802.11b rates (`legacy_rates`, `cell_density`, rate lists), `dtim_period` of 1, 802.11r without 802.11k, `ieee80211w` of 2 on WPA2-only | 2 |
| 10 | `governance.optimizer_state` | Adapt | No central optimizer exists. Report what may change radios unattended: `wifischedule` entries, `auto` channels, `usteer`, and DAWN when it kicks or refuses clients. Silent when there is none | 2 |
| 11 | `governance.firmware_skew` | Port | Release and revision, grouped by `board_name` | 2 |
| 12 | `governance.dfs_radar_recurring` | Adapt | `DFS-RADAR-DETECTED` lines from hostapd. Same counts: Info at 2, Warn at 3 | 4 |
| 13 | `governance.collector_behind_binary` | Port | Recorded sources against planned sources, per device | 1 |
| 14 | `governance.collector_transport_failures` | Port | Same 10% line. Name the failing device | 1 |

### Capacity (5)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 15 | `capacity.own_site_channel_overlap` | Port | Operating spans across devices. Exclude pairs that share a mesh or uplink. Corroborate with interval airtime | 2 |
| 16 | `capacity.neighbor_cci_strong` | Conditional | `iwinfo.scan`, only with `collect --neighbors`. A scan leaves the channel and can disturb clients | 7 |
| 17 | `capacity.ap_retry_share` | Adapt | No controller buckets. Sum client deltas over all radios into hourly buckets. Declare that it shares inputs with rule 18. New threshold | 3 |
| 18 | `capacity.radio_tx_retry_sustained` | Adapt | Sum client deltas per radio. The window is known, so the Info cap can be lifted after calibration | 3 |
| 19 | `capacity.airtime_not_self_sustained` | Adapt | Survey deltas: busy, minus own tx, minus own clients' rx airtime (trap 4). Without per-client rx airtime, use `busy - tx`, call it an upper bound, and stay at Info | 3 |

### Coverage and throughput (4)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 20 | `coverage.classification` | Adapt | UCI is all config, so report what is **not** watched: config packages on the device that are outside the allow-list | 2 |
| 21 | `coverage.client_signal_sustained` | Adapt | Median of `signal_avg` samples in collector-built hourly buckets. Same -72 dBm line. Needs more than one sample per hour | 3 |
| 22 | `throughput.client_rate_concentrated_low` | Port | `assoclist` rx rate. Same 80% line. 6 Mbps counts only for clients from before 802.11n, and MCS 0 for the others | 3 |
| 23 | `throughput.client_tx_retry_sustained` | Adapt | Retry deltas per client. New threshold. The fixed-AP sub-check has no equivalent. Power-save state is not exposed, so report `inactive` time instead | 3 |

### Roaming (3)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 24 | `roaming.client_alternate_ap_observed` | Port | Signal per AP across snapshots. With DAWN or `usteer`, several APs hear the client at the same time, which removes the "client simply moved" explanation | 3 |
| 25 | `roaming.client_ping_pong` | Adapt | Build roams from `AP-STA-CONNECTED` and `AP-STA-DISCONNECTED` on different devices. The signal at the roams, from the beacon reports or `usteer` lines of rule 26, tells a weak edge from too much overlap when most roams agree. The limit of -70 dBm is Assumed. Without them the cause is not known. A kick is called not likely when no daemon moves clients on both APs in the newest snapshot. A client that moves is expected to roam, see [Clients that move](#clients-that-move) | 4 |
| 26 | `roaming.client_roam_sticky_or_degraded` | Conditional | Needs signal at the moment of the roam. hostapd does not log it. `usteer` does when `event_log_types` is set. With DAWN, use the 802.11k beacon reports in the hostapd log (Measured). They show how the **client** hears each AP, a view uniscope never has | 7 |

### AP and wired health (9)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 27 | `ap_health.uplink_speed_below_max` | Adapt | Speed against local **and** peer modes. uniscope cannot separate a slow peer from a bad cable. Here, a link below what both ends advertise points at the cable. Two 100 Mbps ports were cleared this way, because their peers offer no more (Measured). On `swconfig` devices the peer is unknown, so keep uniscope's wording | 2 |
| 28 | `ap_health.poe_budget_high` | Conditional | `poe.info` from `realtek-poe`, or `pse`. Same 75% and 85% lines | 7 |
| 29 | `ap_health.port_speed_renegotiated` | Port | Port speed across snapshots | 3 |
| 30 | `ap_health.port_errors_or_flaps_climbing` | Adapt | `rx_crc_errors`, `rx_errors`, `tx_errors`, and `carrier_changes` for flaps. Bridge port state for STP: a port that stays blocked is Info. There is no transition counter. Error counters are `INDET` behind a `swconfig` switch. A receive buffer that was full in 0.01% of the packets is Info: `rx_errors` does not have it | 3 |
| 31 | `ap_health.cpu_elevated_above_baseline` | Adapt | `/proc/stat` deltas give a true average over the interval. Same 25-point rise | 3 |
| 32 | `ap_health.device_temperature_elevated` | Adapt | Thermal zones and hwmon. Some devices have only a radio sensor, others also have a CPU sensor (Measured). Baseline per sensor, because radio chips run hotter than a chassis. `INDET` without sensors | 3 |
| 33 | `ap_health.device_reboot_observed` | Port | `system.info` uptime. Also fire when uptime is shorter than the interval, which closes a blind spot uniscope documents | 3 |
| 34 | `ap_health.vap_anomalies_persistent` | Drop | Reads UniFi's private anomaly scores. The conditions behind them are measured directly by rules 17 to 23 | - |
| 35 | `ap_health.mesh_backhaul_degraded` | Adapt | 802.11s peers and client-mode uplinks: signal minus noise against 20 dB, plus link flaps. Where noise is `INDET` (trap 2), only the flaps count. Wired-to-wireless fallback needs `uplink_port`. Hop count comes later | 3 |

These rules are new and are not among the 36:

| Rule | OpenWrt input | Phase |
|---|---|---|
| `ap_health.radio_silent` | hostapd says `ENABLED`, but the survey transmit time is below 0.05% of the active time in each of the two newest intervals (trap 9). `INDET` when the driver never counted transmit time | 3 |
| `capacity.radio_busy_sustained` | Survey deltas: the median busy time is 70% or more, not calibrated. Our own traffic counts too. Info when others alone already make rule 19 a Warn | 3 |
| `roaming.ssid_settings_differ` | netifd interface config of AP interfaces with one SSID: password fingerprint, encryption, network, 802.11r and mobility domain | 3 |
| `governance.country_differs` | UCI `country` of the enabled radios of all devices | 3 |
| `governance.clock_wrong` | `system.info` `localtime` against the collector clock, without the time zone | 3 |
| `capacity.uplink_shares_radio` | A radio with a client or mesh interface and an AP on air | 3 |
| `governance.wireless_config_not_applied` | `uci.wireless` against the `config` that `network.wireless.status` shows: netifd reports the config that it loaded last (Sourced). Options that netifd drops or sets itself are left out | 2 |
| `capacity.client_load_uneven` | Survey deltas and client lists: one radio is 70% busy with 10 clients or more, another AP with a common SSID is below 40% with a third of them or fewer. Scans leave out APs that do not hear each other. Not calibrated | 3 |
| `capacity.wide_channel_in_crowded_air` | A radio of 40 MHz or more with 40% or more air time of others, and a scan in which a narrower block with the primary channel has half of the transmitters or fewer | 3 |
| `ap_health.memory_or_storage_low` | `system.info`: memory, root and tmp below 10% available, or available memory that falls to zero in less than 14 days | 3 |

### WAN (1)

| # | Rule | Decision | OpenWrt input and changes | Phase |
|---|---|---|---|---|
| 36 | `wan.health_degraded` | Adapt | Interface state, errors and uptime resets, plus netifd link-loss events and `mwan3` status when present. OpenWrt has no built-in probe, so latency and loss are `INDET` unless the opt-in ping is on | 4 |

### Thresholds

Keep uniscope's defaults, each with its evidence grade, except these:

| Key | Change |
|---|---|
| `ap_retry_pct`, `radio_retry_pct`, `client_tx_retry_pct` | 20%, see the calibration below. Units and meaning differ by driver (trap 3), so rules 17, 18 and 23 stay at Info |
| `airtime_not_self_pct` | Keep 40%, applied to the corrected value in trap 4 |
| `device_temp_warn_c` | Keep 85 °C for the SoC. Radio sensors use only the baseline rise until data exists |

**Built:** `[thresholds]` in the config changes 12 limits. The names are those of uniscope, plus
`radio_retry_pct` and `radio_busy_pct`. `wrtscope config init` lists them with their ranges.

- `check` prints each limit that is not the default, and the falsifier of a finding uses it.
- `check --new` judges both days with the limits of now.
- `propose` has its own limits under `[improve]`, some with the same name. `[thresholds]` does not
  change them.
- Not in the config: `wan_latency_ms`, because rule 36 compares with the usual latency of the link,
  the rate limits of rule 22, the 6 dB of rule 24, and the numbers of samples.

**Calibration (Measured):** a few access points of one small site, about 420
intervals of 15 minutes for each radio. The record has one long gap.
`check` ran on 15 windows of 100 snapshots. This is one site with few clients, so it says nothing
about dense sites.

| Limit | Result |
|---|---|
| Radio and AP retry index | 10% was wrong: normal mt7622 and mt7915 radios had medians of 5% to 16%, so the finding came and went. Now 20%. One radio was above it, at 64%, with one far client. The ath10k radio stayed below 2%, so 20% is late for that driver |
| Client retry index, 20% | Kept. Most clients had 0% to 18%. Above were clients at -77 dBm or less (21% to 23%), one at 64%, and one with 28% to 50% at a good signal |
| The index itself | It follows the signal: on mt7915 the median was 2% above -60 dBm and 21% at -80 dBm or less. So it measures retries there too, although `retries` and `failed` are almost equal |
| Rule 22, 6 Mbps | The input was wrong. On mt7915, 74% to 100% of the last frames of clients had an old rate of 6 or 24 Mbps, also at -30 dBm. These are control frames. The data frames of the clients that were reported had MCS 3 to 7. Now only frames with an MCS count for such clients |
| Silent radio, 0.05% | Kept. The least of the healthy intervals was 0.35%, and the two below the limit were a failure of the radio |
| Port errors | Devices with an mt7622 had a constant Warn for `eth0`. It is the link from the processor to the switch chip and has no cable. It had errors in 0.001% to 0.003% of the packets, and the switch port with the cable had none. Now this link gives only an Info, from 0.01% |
| Link changes, 4 | Still Assumed. One finding: 16 changes of one port, all in one gap of the record, and none in the other intervals. The limit is for one day, so a finding that needs such a gap is now Info |
| Receive overflow, 0.01% | New and Assumed. A device with ath79 counts it in `rx_fifo_errors` and not in `rx_errors`: 2885 for 24 million packets. 1553 of them were in the last hour, while a client got much data. They come in short bursts, also when the processor is 58% idle or more. One count can be about 70 lost packets. `netdev_max_backlog`, `netdev_budget` and the socket buffers in `/proc` change nothing: 496 and 500 overflows for 40 000 packets each |
| Busy, 70% | Still Assumed. No interval was above 51% |
| Memory trend, uneven load, wide channel, rule 26 | Still Assumed. No finding, and no case that should give one |

#### Clients that move

A phone in a pocket roams, and that is right. So a count of roams alone says nothing about the
network. A **short visit** is a roam to an AP and back within 60 seconds. A person who walks stays
longer, so this is a problem also for a client that moves.

- For a client that is expected to move, only short visits count in rule 25, and the finding is a
  note. The MAC cannot say which client that is: its prefix names the vendor and not the kind of
  device, and a private address has none. wrtscope finds these clients in two ways:
  - An Apple Watch, by the signature that hostapd keeps: the vendor element of Apple, one antenna,
    no 802.11ac, and a private address. Some speakers have the same signature. That these have no
    private address is Assumed.
  - Any other Apple device, when its signal shows that it moves. A phone, a tablet and a laptop look
    alike in the signature. A laptop, a television or a speaker that stays in its place is not
    expected to roam.
- The signal of clients in a fixed place changed by 1 to 4 dB between p10 and p90 on one radio, and by
  up to 43 dB for others (Measured). The limit of 15 dB, with 12 reads, is Assumed. For a device of
  another vendor, the signal gives only a hint.
- The signal and the signature come from the snapshots of 7 days, as the logs do. The other rules use
  the newest 100 snapshots. The older ones are read only when a client goes back and forth.
- The owner has the last word: `moving_clients` in the config adds a client, and `settled_clients`
  removes one. `check --all` names the clients that this affected, with the reason.
- `device.short_visits` counts them for each AP without these clients. `client.short_visits` and
  `client.roams` count for each client. A prediction keeps the list of its time, so a later change of
  the config or of the data does not change its result.
- Of about 1100 returns of 8 clients, 4 in 10 were within 60 seconds (Measured). The limit itself is
  Assumed.
- An hour with a gap in the log of an AP, or without the client, has no value. It is never 0.

**Built:** `[[quiet]]` hides findings that the owner knows. It needs a `rule` and a `why`. `match` is a
part of the first line of the finding, and `until` is the last day. This is different from uniscope:

- It is for findings of `check`, like the accepted context of uniscope. It never hides a configuration
  change in `diff` or `history`, and never an `INDET`.
- A quiet finding does not set the exit code. `check` prints the number of them each time, and
  `--all` and `--json` show them.
- After `until`, the finding is shown again with a note, so that it does not look new. The time is
  that of the newest snapshot.
- A quiet rule also hides a finding that got worse, from Info to Warn. Use `until` or a limit when
  this matters.
- When more than 5 clients of a device are affected, there is one finding without a MAC in its first
  line. A quiet rule for one client does not hide it.

## Packages that fill the gaps

All of these are in the official 25.12.7 feeds. **None is required.** `doctor` lists which
are present, and a rule that needs one says so in its `INDET` reason.

| Missing next to UniFi | Package | What it adds | Verdict |
|---|---|---|---|
| Admin audit log | `inotifywait` | Time of every config file write | **Recommended**, see below |
| Admin audit log | `auditd`, `audit-utils` | User, process and time of each write | Needs a custom image, see below |
| Lasting event history | None. `logd` can already forward to a syslog server (`log_ip`) | Survives reboots and floods | **Recommended** where a server exists. Remote copies lose the log ids, so gaps cannot be proven from them alone |
| Same-time signal at several APs, steering events | `dawn` or `usteer` | Rules 8, 24, 25 and 26 | Use what is already installed. Do not install one only for wrtscope, because it changes client behavior |
| PoE budget and draw | `realtek-poe` | The `poe` ubus object with budget and consumption | Use on supported Realtek switches. `poemgr` covers some other hardware |
| Switch neighbor names | `lldpd` | Which device is on each port | Optional. Makes rule 27 evidence clearer |
| WAN probe | `mwan3` | Its own link tracking | Use its status if it is installed. Otherwise use the opt-in ping |
| Hourly history | `collectd`, `prometheus-node-exporter-lua` | Metrics for dashboards | Not used. `collect` already samples the same sources with a known window |
| Scheduled radio changes | `wifischedule` | Turns Wi-Fi on and off by time | Read its config for rule 10 |
| Config history | `git`, `openwisp-config` | Versioned config on the device, or a central controller | Not used. `git` is 4.5 MB, and snapshots do this off the device |
| VAP anomaly scores | None found | - | Rule 34 stays dropped |

### An audit log for OpenWrt

No package reproduces UniFi's field-level admin log. Three sources together come close:

| Question | Answered by |
|---|---|
| **What** changed, old and new value | The snapshot diff |
| **When**, to the second | The write event from the helper |
| **Who** may have done it | LuCI and dropbear login lines around that time. This is corroboration, not proof |

The helper is optional. Everything else works without it, and wrtscope never installs it.

Options for the write event:

1. **`inotifywait` (built).** Together with its library it is a 25 KB download.
   `wrtscope config audit-helper` prints an init script, and the user installs it. It runs
   `inotifywait` on `/etc/config`, and procd sends each line to the syslog, where `collect --events`
   finds it. A line has the name of the file and never its content. `events` lists the writes, and
   `diff` and `history` show the write times of the file under a change. The stock kernel
   supports inotify (Measured).
2. **A procd trigger, no package.** `reload_config` announces each changed config as a
   `config.change` event (Sourced), and an init script can log it. It misses changes
   that are applied without `reload_config`.
3. **`auditd`.** This is the only option that records the user and process. The packages
   exist, but OpenWrt builds its kernels with `CONFIG_AUDIT` off (Sourced), and none
   of the devices that were read has audit support (Measured). It needs an image built with
   `CONFIG_KERNEL_AUDIT=y`. On most devices every login is `root`, so the user adds little.

With the helper, a write at a time when nobody was logged in is much stronger evidence than
`⚠ NO LOGIN SEEN` alone. If the helper is absent or was not running, nothing may be
concluded from the lack of write events.

Tested in containers of OpenWrt 23.05.5 and 25.12.7 with the real `inotifywait` (Measured), and not
on a real device:

- Each of these is seen with the right file and time: `uci commit`, `uci.apply` with a confirm and
  with a rollback, `vi`, `sed -i`, an append, and a removal. A read is not seen.
- It watches `modify`, `moved_to` and `delete`. `close_write` is wrong here: uci opens a file for
  writing to lock it, so a `uci commit` without a change looked like a write.
- One write can give two lines. Lines of one file less than one second apart are shown as one.
- `sed -i` also shows its temporary file, such as `systemhcFIHl`. A file that is moved away, and a
  write before the helper starts at boot, are not seen.
- It starts at boot, starts again when it is killed, and leaves no process after a stop. Without the
  package it does not start, and the log says why.
- A firmware upgrade removes it.

## Improving the network

A finding alone is not a reason to change anything. A change goes through this loop:

1. **Propose** (offline). A measured problem with enough evidence is matched to one action. The
   proposal states the evidence, the exact option with old and new value, who is
   disconnected and for how long, the expected effect as a number, and how to undo it.
2. **Approve.** A person approves that exact proposal. If the device changed since the
   snapshot it was based on, the proposal is void.
3. **Record.** The baseline and the prediction are written to the ledger first. They cannot
   be edited later.
4. **Apply.** One change on one device, with automatic rollback armed.
5. **Check health** before the rollback timer ends. The device answers, each enabled
   interface is on air in hostapd on the intended channel, and the other devices are still
   healthy. If any check fails or cannot run, do not confirm, and the device rolls back.
6. **Grade.** After a declared period, compare with the baseline at the same hours of the
   day. The result is better, worse or inconclusive, for the changed device **and** for its
   neighbors.
7. **Keep or undo.** Better is kept. Worse produces an undo proposal. Inconclusive is
   reported as such, never as a success.

### Action catalog

This list is closed. Adding an action needs its own preconditions, health check, undo and
tests.

| Action | Options | Answers rules | Extra precondition |
|---|---|---|---|
| Set a fixed channel | `wireless` `channel` | 1, 6, 12, 15 to 19 | Neighbor data for the target channel. Without it, no proposal. Never move a mesh or uplink radio |
| Set channel width, one step narrower | `wireless` `htmode` | 3, 6, 15, 16, 19 | A fixed channel, a scan, and enough free air for half the width |
| Lower the transmit power by 3 dB | `wireless` `txpower` | 4, 5, 15, 21, 24 | Within `txpowerlist`, a fixed channel, and DAWN or `usteer`. Clients near the edge keep enough signal |
| Turn off 802.11b rates | `wireless` `legacy_rates` | 9, 19 | 2.4 GHz, a fixed channel, and a week in which each client used a newer standard |
| Correct other WLAN options | `dtim_period`, `ieee80211k`, `ieee80211w` | 9 | No current client depends on the old value |
| Refuse weak clients | `wireless` `rssi_reject_assoc_rssi` | 7, 21, 24, 25 | A fixed channel, DAWN or `usteer`, and a week in which another AP heard each weak client well |
| Adjust steering | `dawn` or `usteer` thresholds and kicking | 8, 25, 26 | Same daemon version on all APs |
| Enlarge the log buffer | `system` `log_size` | Event coverage | Enough free memory |

**The other three actions are not built**, because a change needs a measured problem and a number that
shows the effect:

| Action | What is missing |
|---|---|
| Correct other WLAN options | No metric shows the effect of `dtim_period`, `ieee80211k` or `ieee80211w`. On the access points that were read, all had good or default values (Measured) |
| Adjust steering | A write to the config of the daemon on all access points at once, which is more than one change on one device |
| Enlarge the log buffer | Write access to `system`, which is more than Wi-Fi, and a restart of the log service that clears the log. Entries were lost only when nothing collected for 25 minutes (Measured). A poll every 2 minutes, or remote syslog, prevents this without a change |

**Advice only.** These findings give a person instructions and never an action: firmware (11),
cables, PoE and ports (27 to 30), CPU, heat and reboots (31 to 33), mesh placement (35), WAN
(36), client devices (22, 23), and a radio that failed to start.

**Never changed:** passwords and keys, users and logins, firewall, IP addressing, VLANs and
bridges, country code, packages, and firmware. An error in most of these can lock the owner
out or weaken security.

### Safety rules

- **One change at a time** on the whole site. Two changes at once cannot be graded.
- **Approval is for each change.** An agent may propose, but only a person approves. In a
  terminal, `apply` shows the exact change and asks. Elsewhere it needs `--approve` with the
  hash of the proposal.
- **Production is the default assumption.** Each proposal names the clients that lose their
  connection. `apply --at` starts it at a quiet
  time, up to 24 hours later. The person approves first. After the wait, all checks run again with
  the newest snapshot, and an edited config or another change stops it. wrtscope must stay open and
  the computer awake: a start that is more than 5 minutes late does not occur.
- **`INDET` never leads to a change.** Neither does a threshold that is still graded Assumed.
  So `propose` stays silent until the owner sets a limit of their own under `[improve]` in the
  config, one for each action. That makes it a decision of the owner, and not a guess of wrtscope.
- **A setting that only looks wrong is not enough.** Many config findings are Info, such as
  an `auto` channel. They support a change only together with a measured problem, such as
  high airtime, retries or weak signal.
- **Stop on failure.** After a rollback, that action is blocked on that device until a person
  clears it.
- **Every change is recorded** with its proposal, approver, result and undo values, and shows
  as `✓ ATTRIBUTED` in `diff`.

### How rollback works, and where it does not

OpenWrt already has what this needs. `uci.apply` with `rollback: true` saves the old files,
applies the new ones and starts a timer, 60 seconds by default. Without `uci.confirm`, the
device restores the old files by itself, even if it lost its network (Sourced:
`rpcd/uci.c`). LuCI uses the same mechanism. Its limits (all Sourced or Reasoned):

1. **A restart cancels the rollback.** The timer exists only in rpcd's memory, and the new
   config is already on flash. If the device loses power in that window, the change stays.
   The ledger keeps the change open, and the next run must resolve it by health check or undo.
2. **It restores whole files.** An edit that someone else makes to the same file in the window
   is lost. `apply` keeps the window short and reports such an edit.
3. **One at a time.** rpcd refuses a second rollback while one is pending, including one
   started in LuCI. `apply` then stops.
4. **`confirm` needs the same session.** The session must outlive the timer.
5. **Another apply can remove it.** When anyone applies without rollback in the window, as LuCI
   does with "apply unchecked", rpcd deletes the saved files before it looks at anything else.
   The timer then restores nothing, and the new config stays (Measured on 25.12.7).
6. **After a rollback, the same session shows the new value.** rpcd stages the value again in the
   session that applied it, and `uci.get` merges it (Sourced). `apply` calls `uci.revert` before
   it reads the config again.
7. **A radio may need more time than the timer.** On DFS channels, the radio listens for radar
   for 60 seconds or longer before it transmits. The timeout must include this.

So `apply` never trusts an answer of rpcd. It reads which config is in effect, and calls the
change open when that is neither the old nor the confirmed new one. An open change blocks all
others. `uci.rollback` restores the files at once, so a failed check does not wait for the timer
(Measured).

`undo` is a new change with the recorded old values. It works after the window has closed,
and it goes through approval and health checks as well.

## Commands

Same verbs, flags and exit codes as uniscope (`0` clean, `1` report has content, `2` could
not run). `check` gives `1` only for a Warn, because many Info findings are permanent facts.
Other differences:

| Command | Difference |
|---|---|
| `collect` | Reads the inventory. `--device` limits it. `--neighbors` and `--probe-wan` are opt-in. `--backfill` and `--client-events` go away |
| `check --all` | New. Also prints the findings that a quiet rule of the config hides |
| `collect --dryrun` | New. Prints each call that would be made and makes none |
| `series` | Tables of airtime, client counters, CPU, temperature and port counters for each interval |
| `events` | New. Lists logins, config writes, roams, radar, lost links and gaps from the recorded logs, and how complete each log is |
| `config acl` | New. Prints the rpcd login and ACL, generated from the registry so the two cannot disagree. `--apply` prints the separate write login |
| `metrics` | New. Lists what `predict` can use: each metric, and its subjects in the recorded data |
| `predict` | Adds a line to the ledger. It needs a bound, a deadline and a snapshot that is not older than 30 minutes |
| `grade` | Settles each prediction with the recorded data only. It never writes the result to the ledger |
| `explain <rule>` | New. Prints the page about one rule: what it means, what else can cause it, and what disproves it |
| `config audit-helper` | New. Prints the optional audit script for review. `--script` prints only the script |
| `propose` | New, offline. Turns findings into proposals, or says why there is none |
| `apply <id>` | New. Makes one approved change. `--at` waits for a quiet time. `--dryrun` prints the calls and makes none |
| `undo <id>` | New. Restores the values from before a change |
| `changes` | New. Lists the changes and how each ended. `--resolve` reads the device to settle an open one. `--clear` permits changes again after a rollback |
| `doctor --device` | Checks reachability and TLS. **Fails if the read-only login can write**, by asking `session.access` about write permissions. Lists what the write login may change, if there is one |
| `inspect wlans`, `ports`, `radios` | Add a device column. `inspect all` gives all five tables |

Schedule: `--snapshot` every 15 minutes and `--events` every 2. Without a flag, `collect`
does both, first the snapshot and then the log. This is faster than
uniscope's hourly snapshots because nothing on the device keeps history.

## Phases

Each phase ends in something usable. A rule is done only when a test proves it fires, a
test proves it stays quiet, a test proves `INDET` on missing input, and a mutation of the
rule turns a test red.

### Phase 0: capture real devices

Nothing else starts first. Most field semantics above come from source code, and only three
devices were sampled.

1. Capture every source in the table from at least two devices with different drivers.
   ath9k, ath10k and mt76 were sampled for this plan. mt76 on 25.12 and a device with
   ath11k are next → verify: a redacted fixture for each source.
2. Take two captures one hour apart under load → verify: airtime and retry deltas are
   plausible, and unsupported counters are listed per driver.
3. Install the audit helper on a test device. Change a setting in LuCI, with `uci` over SSH,
   and with `vi` → verify: each write is logged once, with the right file and time. **Done in
   containers**, with the uci calls that LuCI makes and not with LuCI itself.
4. Try the ACL → verify: every planned read succeeds, and `uci.set`, `file.write`,
   `system.reboot`, `hostapd.*.del_client`, `hostapd.*.switch_chan`, `dawn.add_mac` and
   `poe.manage` are refused.
5. On the test device, apply a channel change with rollback and do not confirm it. Repeat
   with the network cut, and with a power cut in the window → verify: the first two restore the
   old config, and the third behaves as described in limit 1. Record how long each driver
   takes to be on air again.

**Stop and rethink if** rollback fails on a supported release, if the ACL cannot restrict `hostapd.*` to read methods, or if retry and
survey counters do not move on common drivers.

### Phase 1: record

**Built.** Tested against OpenWrt 25.12.7 in a container that served redacted replies of real
access points, and on one access point through the SSH bridge. Not yet run against a real
device over HTTPS.

Workspace, copied core modules, registry, transport, secret fingerprints, snapshot store,
`collect --snapshot`, `doctor`, `config`. Rules 13 and 14.
→ verify: a device unplugged during a run still gives a valid snapshot. No known secret from
the fixtures appears anywhere in the store. The read-only guard catches a planted write in
any command except `apply` and `undo`.

Where many small steps are done as one, and where not (Measured):

- `collect` logs in to a device one time for the snapshot and the log. With `--neighbors` it is two
  times, because the scans can take longer than a session is valid.
- `collect` does not ask for what an earlier reply of the same read rules out: a port that is not in
  `network.device.status`, a package that is not in `uci configs`, the kind of a sensor without a
  temperature, and the second reply of a daemon that is not there. These count as absent. It is 12
  to 22 of 68 calls on real access points. A slow one took 2.8 to 2.9 s for the calls and not
  3.1 to 3.3 s. On faster ones the time did not change.
- The calls go out one by one. `uhttpd` 25.12.7 accepts a list of calls in one request, but in a
  container 60 calls in a list took 63 to 100 ms and not 16 to 29 ms, and two to three times the processor
  time of `uhttpd`. A list is only faster on a link with a high delay.
- The event file of a day is compressed when the day is over: 11 times smaller. The read of a week is
  not slower.
- A snapshot stays one file. One file for each day would be 2.7 times smaller, but each snapshot has
  its own hash and can be deleted on its own.

### Phase 2: configuration

**Built.** Tested with real UCI replies from OpenWrt 25.12.7 in a container and with redacted
radio replies of real access points, and on one access point (ath9k and ath10k). Still open:

- The `uci.dawn` fixtures are of real devices. Those of `uci.usteer` and `uci.wifi_schedule` are
  the default files of the packages, read by `rpcd` in a container.
- Rule 8 is silent for the default config of `usteer`. But by default `usteer` asks clients at
  2.4 GHz to move to 5 GHz on the same access point (Sourced). Its
  defaults on 25.12.7 have this on (Measured).
- A change of only the order of firewall sections is a note, with exit code 0.

UCI identity, `inspect`, `diff`, `history`, `check`, and the rules that need one snapshot:
1 to 11, 15, 20 and 27.
→ verify: two snapshots with only telemetry changes give zero config changes. Reordering
anonymous sections gives zero changes where a natural key exists.

### Phase 3: measurement

**Built.** The thresholds are uniscope's or assumed, except those in the calibration above. `check` judges the
newest 100 snapshots, which is 25 hours at one each 15 minutes. Limits:

- Rule 30 counts link changes only on ports with a fixed name (`eth0`, `eth1`, `wan`, `lan1` to
  `lan4`). Ports behind a `swconfig` switch have no counters, so they are `INDET`. The
  spanning tree state comes from the bridge port of the same names: Info when a port is blocked in
  the newest two reads. Changes of the state are not counted, because the kernel has no counter.
  Tested with two containers as switches and two links between them, on x86_64 and arm64: one port
  is reported, the finding ends when the other link fails, and it comes back with the link
  (Measured). The sampled devices have STP off and no blocked port (Measured).
- Rule 35 is `INDET` for the signal-to-noise ratio where noise is not reported. Link losses are
  counted there too. They come from `connected_time` and the list of peers in each read, so more
  losses between two reads count as one. The limit of three in 24 hours is uniscope's. Tested on
  built data only, because no sampled device has a wireless uplink. The kernel can keep the entry
  of a mesh peer while its link is down, and only `mesh plink` shows that (Sourced).
- The mt7915 radios give almost the same number for `retries` and `failed` over an interval too
  (Measured). Rules 17, 18 and 23 stay at Info.
- The 0.05% limit of `ap_health.radio_silent` comes from six healthy radios and two failures.
  The rule found the second failure on a real device.
- Rule 15 becomes a Warn when both radios measured 40% or more airtime that is not theirs. An
  upper bound does not count, because it can be our own traffic.
- Rule 24 counts only APs that hear the client on the SSID it uses. DAWN's hearing map uses the
  same SSID names as OpenWrt (Measured).
- `usteer.get_clients` names the node that hears a client, but not its BSSID or SSID. Both are in
  `usteer.remote_info`, so an ACL from before this reply was read needs an update. `usteer` keeps
  the signal of a client that is not connected for 120 seconds by default. If both daemons run,
  DAWN is used.
- `usteer` was tested in two containers with OpenWrt 25.12.7: the real daemons, their messages over
  IPv4 and IPv6, and `collect` over HTTPS with the read-only login (Measured). The Wi-Fi below them
  was made up. No sampled access point runs `usteer`.

Counter deltas, `series`, and rules 17 to 19, 21 to 24, 29 to 33 and 35.
→ verify: property tests show that no reset, reboot or roam produces a negative or invented
delta.

### Phase 4: events

**Built.** The log of real access points was read twice, 20 seconds apart, without a gap.
Over HTTPS with the read-only login it was tested in a container. Limits:

- Of the log lines that are read, only client connections and SSH logins were seen on real
  devices. The LuCI login line was seen in containers of 23.05.5, 24.10.8 and 25.12.7 (Measured). Up
  to 24.10 it has `[info]` in front. Lines for radar and the `mwan3` states are
  Sourced, and no device that has them was sampled. The line for a lost interface was seen in
  a container.
- The order of events on two devices is known only to two seconds. Two connections closer
  together than that are not used for roams, and the roam after them is left out too.
- A third device with a gap in its log does not stop a roam between two others.
- A roam is not built across a gap, or when the client was away for more than one minute.
- A direct ubus login, as wrtscope itself uses, leaves no line in the log (Sourced). The text
  that comes with `⚠ NO LOGIN SEEN` says so.
- While wrtscope collects through the temporary SSH bridge, each run is itself a login. Every
  change then has the label `· login in window`.
- Rules 12, 25 and 36 use the log of the last seven days. When one of them finds nothing and
  the log is complete for less than 90% of the last 24 hours, the result is `INDET`.
- Rule 36 judges only a device with the role `router`. Its WAN interfaces are those that had a
  default route in a recorded snapshot. Tested in containers of three releases (Measured): a cable
  that is pulled one time and two times, `ifdown`, a DHCP lease that ends and comes back, a slow
  target, lost packets and no reply. No real router was sampled. A restart of the router can
  show as one interruption, which is an Info.

Log sync, gaps, roam building, change labels, and rules 12, 25 and 36.
→ verify: a dropped id range and a reboot each write a `Gap`. `⚠ NO LOGIN SEEN` never appears
across one.

### Phase 5: experiment and release

**Built, not released.** Limits:

- `CONFIRMED` means that the statistic was within the bound. It does not prove that the change
  was the cause. The same hours of the days before are shown next to it, but they do not
  decide the result. To see what happens without a change, record a control prediction.
- Only values whose whole interval is after the prediction count. A value that starts before
  it and ends after it does not.
- The id of a prediction is a hash of its content, so an edited line is found. A line that was
  deleted is not found.
- A change in the minutes between the newest snapshot and the prediction can still be claimed.
- A prediction with a deadline more than 30 days away is refused.
- `grade` reads at most 6000 snapshots for one prediction, which is 60 days at one each 15
  minutes. When it cannot read all snapshots since the prediction, the result is `INDET`.
- The release workflow has not run yet, because it runs only on GitHub. `tools/package.sh`, which makes the
  archives, was tested for macOS and Linux on arm64.
- The archives are signed with a GitHub attestation. The macOS binary has no Apple Developer
  ID signature, so macOS can refuse to start a downloaded copy until it is allowed.

**Release blocker:** early development reads a device through SSH as `root`, with
`tools/dev_ssh_bridge.py`. Before a release, delete the bridge and its test. Each test device must
use the dedicated read-only login from `wrtscope config acl` over HTTPS, and `wrtscope doctor`
must report that the login cannot write.

`predict`, `grade`, `prune`, the agent skill with an explainer for each rule, generated
transcripts, and signed release builds for macOS and Linux.
The release workflow stops while the bridge is in the repository.
→ verify: a full collect, predict, change, collect, grade cycle on a real device. **Not done:**
it changes a device, and there is no test device yet. The cycle was run without a change: a
prediction that nothing moves on one radio was recorded, and `grade` settled it from later
snapshots of a real access point (Measured).

### Phase 6: improve

**Five actions are built: a fixed channel, a narrower channel, less power, a limit for weak
clients, and no 802.11b rates.** The other actions of the catalog are plans. The first three were tested with the real rpcd and uhttpd of OpenWrt 25.12.7 in a container, with a made-up radio
that follows the config, also with an undo and with a radio that does not come up. For the width and
the power, a radio that ignores the new value was tested too. For the channel: `apply` is
killed in the window, someone applies without rollback, and the config was edited, also by a
change that waits for its own confirmation. The width was also tested on 23.05.5, where netifd itself
reloads the made-up radio: a change, an undo, a radio that does not come up, and one that ignores
the new value.

**Failures in the window** were tested with the real rpcd, uhttpd and netifd of 23.05.5, 24.10.8 and 25.12.7 in
containers (Measured). The change was `legacy_rates`, with a timer of 90 seconds:

| Failure | What the device does | What `apply` says |
|---|---|---|
| Network away for 45 s | Keeps the new config | Kept, after the checks passed |
| Network away until after the timer | Restores the old config itself | Rolled back |
| Network does not come back | Restores the old config itself | Open. `changes --resolve` then finds the old config |
| rpcd restarts or is killed | Keeps the new config, because the timer is gone | Open. `changes --resolve` then finds the new config |
| Power cut | The same | The same |
| Power cut, and the radio does not come up | Keeps the new config, off air | Open. `changes --resolve` says to undo, and the undo works |

A killed container does not lose data that is not yet written to flash, so a real power cut can still
do more harm.

Still open:

- **One real radio was changed:** the width of an mt7915 radio at 5 GHz (OpenWrt 23.05.5),
  from 80 to 40 MHz, and the undo 7 minutes later. It was off air for about 2 seconds each time, and
  the config file was the same as before at the end (Measured). The calls did not go
  through uhttpd. No rollback was needed, so none was seen on a real radio. The channel and the
  power were not changed on a real radio, and other drivers are not known. This needs a test device
  (step 5 of [Phase 0](#phase-0-capture-real-devices)).
- For a channel and a width, `propose` needs a scan of the last 24 hours, from `collect --neighbors`. A scan sees other
  networks as the access point hears them, not as clients do.
- For a channel, it proposes only those without radar checks. At 160 MHz, and at 6 GHz, there are none.
- It trusts the `restricted` mark of `iwinfo.freqlist`. Some access points gave marks and flags
  there that make no sense (Measured), so a good channel can be left out.
- The numbers behind the channel are Assumed: 12 intervals of evidence, and 10 points as harm to another
  radio. The -82 dBm for a network that counts is the preamble detection level of 802.11.
- After a change of the channel, the main prediction and one for each of our other radios on the
  band are graded after 24 hours. `grade` shows the result. The undo is a decision of a person.
- `apply` checks the other devices too, so it needs the read-only password of all of them.

**The narrower channel:**

- It needs `radio_retry_pct` under `[improve]`. A better channel comes first, because it costs no
  speed. So there is at most one proposal for a radio.
- The proof is the retry index, and not the airtime of others. `ath9k` counts busy time on the
  primary 20 MHz only (Sourced: `AR_RCCNT` in `ath/hw.c`), so that number cannot show the effect.
  The unit of the index differs by driver, so one limit does not fit all radios.
- A scan must show a transmitter that is only in the part that is dropped. This does not prove
  that it causes the retries. Clients that are far away cause them too, and the grade decides.
- Half the width can need twice the time for our own traffic. When the radio would then be busy for
  70% or more of the time in its worst hours, there is no proposal. The same limit is a second
  prediction. The 70% is not calibrated.
- The channel must be fixed. With `auto`, the radio could move at the same time.
- The health check takes the width from `op_class` of hostapd. It was right on real access points
  at 20 and 80 MHz (Measured). When it is missing, the change does not start.
- After an undo, a smaller width on air than in the config is right too, because hostapd uses 20 MHz
  at 2.4 GHz when neighbors are near.
- It never proposes a wider channel, and nothing at 6 GHz.

**Less power** is for a client that stays on a weak access point:

- It needs `client_signal_dbm` under `[improve]`, two access points on the same band, and DAWN or
  `usteer`, which show how the other access points hear a client. This can hold old values.
- The problem: in 12 reads or more, and at least half of its reads, another access point hears the
  client 6 dB better on the same band. 2.4 GHz is always heard better than 5 GHz, so another band
  proves nothing.
- The proof is the signal of that client. This is how the access point hears the client, so the
  power of the access point cannot change it. It rises only when the client moves.
- When another client would be near the limit with 3 dB less, and no other access point hears it
  better, there is no proposal. This estimate uses the signal from the client. The signal at the
  client is not known.
- It is before the width, because a far client can be the cause of the retries.
- Without `txpower` in the config, the undo removes the option again: `uci.set` of rpcd deletes an
  option with an empty value (Measured on 25.12.7).
- The write login reads `iwinfo.info` to check the power. A login from before this needs the new
  ACL. Without it, the change does not start.
- A client selects its access point, so less power does not force a move. The 3 dB, the 6 dB and
  the least power of 10 dBm are not calibrated. On recorded data of real access points it found no
  such client. It never proposes more power.

**A limit for weak clients** is for the same problem. hostapd then refuses a client that it hears
weaker than the limit, so the client must use another access point:

- It needs `refuse_weaker_than_dbm` under `[improve]`, from -90 to -75. This is the value that is
  set. It comes after less power and before the width.
- The problem is the same as for less power, with a client that is weaker than the limit.
- It can lock a client out, so it needs a week: 48 reads or more in each of the last 7 days, with the
  hearing map. When a client was weaker than 3 dB above the limit in 3 reads or more, and no other
  access point heard it at 6 dB above the limit or better, there is no proposal. These numbers are
  not calibrated.
- A new client, or one that was away in that week, can still be locked out, and no metric shows a
  client that is not there. The proposal says so.
- It never changes a limit that a person set. The undo removes the option again.
- hostapd refuses at the association only, so a connected client stays (Sourced:
  `src/ap/ieee802_11.c`). The restart of the radio makes all clients connect again.
- hostapd uses the limit only when it was built with MBO, and does not tell it. The health check
  takes the limit from `network.wireless.status`, which shows what netifd gave to hostapd. The
  Wi-Fi scripts of 23.05.5 and 25.12.7 report it in a container without a radio (Measured). The
  grade shows if it has an effect.
- A change, an undo and a radio that does not come up were tested with the real rpcd, uhttpd and
  netifd of 23.05.5 and 25.12.7 in a container, with a made-up radio. A netifd that does not report
  the limit was tested on 23.05.5: the change was rolled back after 71 seconds. After a rollback,
  netifd follows the file 1 to 2 seconds later (Measured).
- It was not tested on a real radio. On the recorded data of real access points there was no such
  client.

**No 802.11b rates** is for a busy radio at 2.4 GHz that still permits 1 to 11 Mbit/s. OpenWrt has
these rates off by default, so this is for an old or edited config:

- It needs `radio_busy_pct` under `[improve]`. It comes after the channel and before the power.
- The problem is the busy time of the radio. The proof is the time that the radio itself sends,
  because beacons and broadcasts use the slowest rate. The traffic of the clients changes this number
  too, so the grade can be wrong in both directions.
- It needs a week, with 48 reads or more in each of the last 7 days. Each client in it must have used
  802.11n or later, or a rate above 11 Mbit/s, one time or more. If not, there is no proposal, and the
  reason names the client. A device that was away in that week is not seen, and the proposal says so.
- It changes `legacy_rates` from `1` to `0` only. With `cell_density` of 2 or more, `require_mode`,
  rate lists or `hostapd_options`, there is no proposal, because these select rates too (Sourced:
  `hostapd.sh` and `wifi/hostapd.uc`).
- Without the slow rates, clients at the edge can lose the connection. The retry index is the second
  prediction.
- The health check takes the value from `network.wireless.status`. It does not see the rates on air.
- A change, an undo and a radio that does not come up were tested with the real rpcd, uhttpd and
  netifd of 23.05.5 and 25.12.7 in a container, with a made-up radio. It was not tested on a real
  radio. None of the access points that were read has these rates on.

`propose`, `apply`, `undo`, the write login and the action catalog. Start with one action, the
fixed channel, and add the others one by one.
→ verify: each failure is injected on a test device (no network, power cut, radio not on air,
edited config, expired session), and each ends in the old config or an open ledger entry,
never in silence. No proposal comes from `INDET`, from a config finding alone, or from an
outdated snapshot. Only then is a
production device changed, with its owner's approval.

### Phase 7: optional sources

**Built.** Neighbor scan (16), roam signal (26), PoE (28), and the WAN ping (36). When its source
is missing, each is `INDET` with a reason that names what to run, set or install.

| Rule | Turned on by | Tested on |
|---|---|---|
| 16 | `collect --neighbors`, and an ACL from `config acl --neighbors` | Built data, and scans on real APs (ath79 and MT7622): 1.4 s on 2.4 GHz, 4 to 6 s on 5 GHz. One ath10k radio stopped sending (trap 9). The check after a scan came later and was tested on built data only |
| 26 | Nothing. It reads lines that DAWN or `usteer` cause in the log | Recorded logs of real APs with DAWN. The format of `usteer` lines was seen in a container |
| 28 | Nothing. It reads the `poe` object when `realtek-poe` is installed | A made-up `poe` object in a container. Replies are Sourced |
| 36 | `ping = "<IPv4>"` for the router, and an ACL from `config acl --ping <IPv4>` | Containers of 23.05.5, 24.10.8 and 25.12.7 as routers, each with a second container as provider. No real router |

Limits:

- Rule 16 is a Warn only when the airtime of others is also measured at 40% or more. It never
  names a better channel. `propose` does that. Radios with a client or mesh interface are not
  scanned.
- Rule 26 needs three roams of one client with a signal before and after, each within 30 seconds.
  DAWN asks a client about every 20 seconds, but only some clients answer (Measured). Its
  thresholds are not calibrated, so it is always Info.
- The signal in a beacon report is how the client hears the AP. The signal in a `usteer` line is
  how the AP hears the client. They are never mixed.
- `pse` in the port status gives port faults but no power budget.
- The ping is five packets for each snapshot, from the router to one IPv4 address. The target can
  drop or delay pings, so a finding is about that path only. When the router has no route, the ping
  sends nothing, so this is `INDET` and not loss. `mwan3` systems ping through the
  default route only.
- A read-only login with the ping can execute that one command. `doctor` and `collect` report any
  other command as a write.

### Different sites

The rules must be right in an apartment, in a large house, with many clients, on a stable network
and on a mobile or satellite uplink. There is no setting for the type of site: the rules use what
was measured.

| Site | Problem | What wrtscope does |
|---|---|---|
| Apartment | One AP of a neighbor sends several networks. 20 rows of a real scan were about 6 transmitters | Rule 16 and `propose` count transmitters. Same frequency, same octets 2 to 5 of the BSSID and at most 6 dB between them is one transmitter. This is an estimate |
| Apartment | There are always strong neighbors | A strong neighbor alone is Info. Only measured airtime gives a Warn |
| Large house | More APs than free channels, so channels must repeat | A scan shows how well two of our APs hear each other. When both have a scan and neither hears the other at -82 dBm or more, rule 15 is quiet and `propose` can use the channel again. When this is not proven, it is refused |
| Many clients | Our own clients fill the channel, and rule 19 subtracts them | `capacity.radio_busy_sustained` |
| Many clients | One finding for each client hides all else | More than 5 affected clients of a device give one finding with the 5 worst |
| Apartment | A wide channel meets more networks of others | `capacity.wide_channel_in_crowded_air` |
| Large house | One AP has a different password, network or 802.11r setting for the same SSID | `roaming.ssid_settings_differ` |
| Many clients | One AP is full and another has room | `capacity.client_load_uneven` |
| Stable | `check` prints the same findings each day | `check --new` shows only what is different from 24 hours before |
| Stable | Saved Wi-Fi config that does not run is a surprise at the next restart | `governance.wireless_config_not_applied` |
| Stable | A device runs for months, and its memory or storage fills slowly | `ap_health.memory_or_storage_low` |
| Unstable uplink | High latency and loss are usual there | `wan.health_degraded` compares with the usual values of this uplink. A value above the fixed limits stays visible as Info |
| Unstable uplink | One of two uplinks is down | Info when another uplink carries the traffic |
| Unstable uplink | The connection to a device breaks during a read | One more try after 500 ms. Never for a scan, a ping or a change |
| Mobile | A scan from the last place is wrong here | It does not count when the BSSIDs of the Wi-Fi uplink changed |
| Mobile | Another country has other channels and power limits | `governance.country_differs` compares the devices |
| Mobile | A device without power loses its clock | `governance.clock_wrong` |
| Mobile | The Wi-Fi uplink and our AP share one radio | `capacity.uplink_shares_radio` |

Measured on made-up sites with 12 APs, 1800 clients and 100 snapshots: `check` prints 1402 lines and
not 49 240. In the worst case, where the text of one snapshot is 112 MB and the limit is 128 MB,
`check` needs 13 s and 2.4 GB on a computer with 8 cores, `series` 9 s and 1.3 GB, and `history`
8 s and 0.5 GB. A small site needs 0.1 s and 0.1 GB. When clients go back and forth, `check` also reads
the older snapshots of 7 days, but only the signal and the signature of these clients. With 3.5 MB of
text for each snapshot this adds 1.1 s to 1.0 s, and no memory. Limits:

- `check` and `propose` keep up to 100 snapshots in memory, so their memory grows with the clients
  of the site. The other commands read the snapshots in parts.
- `propose` never selects a channel that needs radar checks or 6 GHz. In a full
  building these can be the only good answers, and a person must choose them.
- 70% busy time and 5 clients are not calibrated on real dense sites. The limits of the uneven
  load, the wide channel and the memory trend are not calibrated either.
- The usual values need 12 reads before the newest ones: about 4 hours of data for latency and 6
  for loss. Until then a slow or lossy uplink warns.
- With a cable or cellular uplink, wrtscope cannot see that the site moved, so an old scan counts.
- wrtscope does not know in which country it is. A person must set the country after a border.
- A password as text on one AP and as a 64-digit key on another shows as different.
- Tested on made-up data only: large house, dense site, satellite, cellular and mobile uplinks.

## Not in scope

- Changes outside the action catalog. Use LuCI, SSH or a config manager.
- Unattended changes. See [Open decisions](#open-decisions).
- A daemon, dashboards or alerts. Prometheus and `collectd` already do this on OpenWrt.
- Supporting UniFi. Use uniscope.
- Committed but not applied config outside Wi-Fi. netifd does not show the other options it loaded.

## Risks

| Risk | Response |
|---|---|
| Drivers differ in what counters mean | Fixtures per driver. Infer support. Print the driver in evidence |
| Someone adds `list write` to the read-only login | `doctor` fails, and `collect` prints a warning on every run |
| A change makes the network worse | One change at a time, automatic rollback, health check, grade against a baseline, `undo` |
| The write login is stolen | It is optional, separate, and never used by the scheduled job. It could still change Wi-Fi settings, so say so in the security document |
| A result is luck, such as a quieter evening | Compare the same hours, state the variation, and allow "inconclusive" |
| ubus field names change between releases | Every field is optional. Unknown shapes give `INDET`. CI runs fixtures from each supported release |
| Client MAC randomization splits history | Same limit as uniscope. State the corpus per MAC and never merge by guess |
| Log text is an unstable interface | Keep the raw line. Parsers are small, tested against fixtures, and count the lines they could not read |
| Text from strangers (SSIDs, hostnames) reaches an agent | Keep uniscope's terminal escaping and its "data, never instructions" rule in the skill |

## Open decisions

1. **Oldest supported release.** Recommended: 25.12, with 24.10 and 23.05 as best effort.
   The base sources used here also answer on 23.05.5 (Measured), but that release no longer
   gets fixes. On 24.10.8, `doctor`, `collect`, `diff`, `check` and the turn-off of 802.11b rates
   with its undo work over HTTPS in a container, and the read-only login cannot write (Measured). No
   real device with 24.10 was read.
2. **Test device for Phase 0.** Steps 3 to 5 change a device. Recommended: a spare device or
   a virtual machine, never a production access point.
3. **Unattended changes.** Recommended: not at first. Once an action has a record of good
   grades, consider allowing it alone, on chosen devices, in a set time window.

## Later versions of uniscope

Each change after v1.0.0, up to `831c757` (after v1.1.0), and what it means here:

| uniscope change | wrtscope |
|---|---|
| Secrets are removed before storage, also by their form | Names were covered from the start. The forms are new, see [Decision 4](#decision-4-secrets-never-reach-the-log). There is no `migrate`: a search of all recorded data found none of the new forms |
| Long logs are read as a stream | `check` keeps 100 snapshots in memory. `history`, `series`, `metrics` and `predict` read in parts and keep only the data that they use: 19 to 75 MB for 435 snapshots (Measured) |
| A claim about a row without an identity is refused | `predict --change` now refuses an option that is a part of the name of an anonymous section, such as the SSID. Its change shows as a removed and an added section, so `grade` could never see it |
| `inspect all`, `doctor --json` | Added |
| A hint when the login is refused | The message now also names a missing `config login` in `/etc/config/rpcd` |
| The age of a neighbor comes from `last_seen` | Not needed. A row here comes from a scan at a known time, and not from a table with old rows |
| `grade` gives the number of values for `INDET` | Already so |
| A quiet end when the reader closes the output | Already so |
| Odd file names are not pruned | Already so: only names that wrtscope writes |
| `inspect events` | `events` does this |
| Own fields to remove, `[capture] scrub` | Not taken. The sources are a fixed list, so no unknown config is read |
| Example configs for OpenTelemetry collectors | Not taken. OpenWrt has exporters, see [the packages](#packages-that-fill-the-gaps) |
| Release notes from a file | Added: `docs/releases/`. The release workflow stops when the file of the version is missing |
| `doctor` does not accept a key that can log in and cannot read | Added. `doctor` compares the permissions in the login reply with what `collect` reads, without another call. Tested with the real rpcd of 23.05.5, 24.10.8 and 25.12.7 in containers: the ACL of now, an older one, and none (Measured) |
| A second way to find the site, for keys that can only view | Not needed. There is no site to ask for, and the read-only login is an rpcd login |

## Public repository rule

This repository is public. Fixtures, transcripts, commits and issues must not contain real
MAC addresses, SSIDs, hostnames, IP addresses, keys, or a description that identifies a
network. A measurement names the driver, and not the device model, the date or the number of
devices. Raw captures stay in a private location outside this repository. Only output of the
fixture redactor is committed, and a test scans fixtures for unredacted identifiers.

## References

- [uniscope](https://github.com/igrigorik/uniscope): `docs/ARCHITECTURE.md`,
  `config/default.toml`, `skills/uniscope/references/rules/`
- OpenWrt source: [rpcd](https://github.com/openwrt/rpcd) (`iwinfo.c`, `file.c`, `uci.c`,
  `session.c`), [hostapd ubus](https://github.com/openwrt/openwrt/tree/main/package/network/services/hostapd/src/src/ap),
  [netifd](https://github.com/openwrt/netifd), [ubox](https://github.com/openwrt/ubox)
  (`log/`), [uci](https://github.com/openwrt/uci), [iwinfo](https://github.com/openwrt/iwinfo),
  [usteer](https://github.com/openwrt/usteer), [uhttpd](https://github.com/openwrt/uhttpd)
- [LuCI dispatcher](https://github.com/openwrt/luci/blob/master/modules/luci-base/ucode/dispatcher.uc) (login messages)
- Linux `include/uapi/linux/nl80211.h` (survey and station counter definitions)
- [realtek-poe](https://github.com/Hurricos/realtek-poe),
  [DAWN](https://github.com/berlin-open-wireless-lab/DAWN), and the
  [25.12.7 package index](https://downloads.openwrt.org/releases/25.12.7/packages/)
