# Commands

The output below comes from a synthetic site with two APs, `ap-one` and `ap-two`. A test
keeps it equal to the output of the binary. All times are UTC. Each command takes
`--config <PATH>` and `--verbose`. Most take `--json`.

Exit codes: `0` nothing to report, `1` the output has content, `2` could not run.

## config

`config path` prints the config file, `config init` writes a starter file, and `config acl`
prints the read-only login and the ACL that a person installs on each device.
`config acl --ping <IPv4>` also permits one exact `ping` command, for a router that has
`ping = "<IPv4>"` in the config. Each collect then sends 5 pings from that router.
`config audit-helper` prints an optional script that a person can install on a device. The log
then shows the time of each write to `/etc/config`. `--script` prints only the script.

```console
$ wrtscope config path --config example/config.toml
example/config.toml
```

```console
$ wrtscope config init --config example/config.toml
wrote example/config.toml
```

```console
$ wrtscope config acl
{
  "wrtscope": {
    "description": "Read-only access for wrtscope",
    "read": {
      "ubus": {
        "dawn": [
          "get_hearing_map",
          "get_network"
        ],
        "file": [
          "read"
        ],
        "hostapd.*": [
          "get_clients",
          "get_status"
        ],
        "iwinfo": [
          "assoclist",
          "freqlist",
          "info",
          "survey",
          "txpowerlist"
        ],
        "log": [
          "read"
        ],
        "luci": [
          "getSwconfigPortState"
        ],
        "luci-rpc": [
          "getWirelessDevices"
        ],
        "mwan3": [
          "status"
        ],
        "network.device": [
          "status"
        ],
        "network.interface": [
          "dump"
        ],
        "network.wireless": [
          "status"
        ],
        "poe": [
          "info"
        ],
        "session": [
          "access",
          "destroy"
        ],
        "system": [
          "board",
          "info"
        ],
        "uci": [
          "configs",
          "get"
        ],
        "usteer": [
          "get_clients",
          "remote_info"
        ]
      },
      "uci": [
        "wireless",
        "network",
        "system",
        "dhcp",
        "firewall",
        "usteer",
        "dawn",
        "mwan3",
        "sqm",
        "wifi_schedule"
      ],
      "file": {
        "/proc/stat": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone0/temp": [
          "read"
        ],
        "/sys/devices/*/thermal_zone0/temp": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone0/type": [
          "read"
        ],
        "/sys/devices/*/thermal_zone0/type": [
          "read"
        ],
        "/sys/class/hwmon/hwmon0/temp1_input": [
          "read"
        ],
        "/sys/devices/*/hwmon0/temp1_input": [
          "read"
        ],
        "/sys/class/hwmon/hwmon0/name": [
          "read"
        ],
        "/sys/devices/*/hwmon0/name": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone1/temp": [
          "read"
        ],
        "/sys/devices/*/thermal_zone1/temp": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone1/type": [
          "read"
        ],
        "/sys/devices/*/thermal_zone1/type": [
          "read"
        ],
        "/sys/class/hwmon/hwmon1/temp1_input": [
          "read"
        ],
        "/sys/devices/*/hwmon1/temp1_input": [
          "read"
        ],
        "/sys/class/hwmon/hwmon1/name": [
          "read"
        ],
        "/sys/devices/*/hwmon1/name": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone2/temp": [
          "read"
        ],
        "/sys/devices/*/thermal_zone2/temp": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone2/type": [
          "read"
        ],
        "/sys/devices/*/thermal_zone2/type": [
          "read"
        ],
        "/sys/class/hwmon/hwmon2/temp1_input": [
          "read"
        ],
        "/sys/devices/*/hwmon2/temp1_input": [
          "read"
        ],
        "/sys/class/hwmon/hwmon2/name": [
          "read"
        ],
        "/sys/devices/*/hwmon2/name": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone3/temp": [
          "read"
        ],
        "/sys/devices/*/thermal_zone3/temp": [
          "read"
        ],
        "/sys/class/thermal/thermal_zone3/type": [
          "read"
        ],
        "/sys/devices/*/thermal_zone3/type": [
          "read"
        ],
        "/sys/class/hwmon/hwmon3/temp1_input": [
          "read"
        ],
        "/sys/devices/*/hwmon3/temp1_input": [
          "read"
        ],
        "/sys/class/hwmon/hwmon3/name": [
          "read"
        ],
        "/sys/devices/*/hwmon3/name": [
          "read"
        ],
        "/sys/class/net/eth0/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/eth0/carrier_changes": [
          "read"
        ],
        "/sys/class/net/eth1/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/eth1/carrier_changes": [
          "read"
        ],
        "/sys/class/net/wan/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/wan/carrier_changes": [
          "read"
        ],
        "/sys/class/net/lan1/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/lan1/carrier_changes": [
          "read"
        ],
        "/sys/class/net/lan2/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/lan2/carrier_changes": [
          "read"
        ],
        "/sys/class/net/lan3/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/lan3/carrier_changes": [
          "read"
        ],
        "/sys/class/net/lan4/carrier_changes": [
          "read"
        ],
        "/sys/devices/*/net/lan4/carrier_changes": [
          "read"
        ],
        "/sys/class/net/eth0/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/eth0/brport/state": [
          "read"
        ],
        "/sys/class/net/eth1/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/eth1/brport/state": [
          "read"
        ],
        "/sys/class/net/wan/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/wan/brport/state": [
          "read"
        ],
        "/sys/class/net/lan1/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/lan1/brport/state": [
          "read"
        ],
        "/sys/class/net/lan2/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/lan2/brport/state": [
          "read"
        ],
        "/sys/class/net/lan3/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/lan3/brport/state": [
          "read"
        ],
        "/sys/class/net/lan4/brport/state": [
          "read"
        ],
        "/sys/devices/*/net/lan4/brport/state": [
          "read"
        ]
      }
    }
  }
}

Add to /etc/config/rpcd (there is no write list):

config login
	option username 'wrtscope'
	option password '$p$wrtscope'
	list read 'wrtscope'

Manual steps on each device. wrtscope does not install any of them.
1. Install uhttpd-mod-ubus if it is missing.
2. Put the JSON above in /usr/share/rpcd/acl.d/wrtscope.json.
3. Add the login section to /etc/config/rpcd.
4. Set the password. '$p$wrtscope' uses the password of a system user named wrtscope.
   To have no system user, replace it with the hash that `uhttpd -m <password>` prints.
5. Run: /etc/init.d/rpcd restart
```

## collect

Reads the devices and adds a snapshot and the new log entries to the local record.
`--snapshot` or `--events` does one part only. `--dryrun` prints each call and makes none.
Ask the owner before you use `--neighbors`: each radio leaves its channel to scan, and this disturbs clients.

```console
$ wrtscope collect --events --device ap-one --dryrun
ap-one https://192.0.2.2/
  session login
  system info {}
  network.device status {}
  log read {"lines":1000000,"stream":false}
  session destroy
```

## doctor

Checks the config, the key, the store, each login and the log buffer. It fails when the login
can write. It connects to the devices and uses the clock, so no output is shown here. Each
line starts with `ok`, `warn` or `FAIL`. Exit `1` for a `warn` or `FAIL` line. `--json` gives
`ok` and the list `checks`.

```sh
wrtscope doctor --device ap-one
```

## check

Runs all rules. Exit `1` only when there is a `WARN`.

The config can change limits (`[thresholds]`) and hide findings that the owner knows
(`[[quiet]]`). Then the report ends with these lines:

| Line | Meaning |
|---|---|
| `N findings are quiet` | They are not printed and do not set the exit code. `--all` prints them with the reason of the owner. With `--json` they are in `quiet` |
| `limit from the config` | The rule used this limit and not the default |
| `a quiet rule for this ended` | Under a finding: it is shown again, so it is not new |

`--new` shows only what is different from the state 24 hours before the newest snapshot:

```sh
wrtscope check --new
```

| Line | Meaning |
|---|---|
| `NEW` | A finding that was not there |
| `WORSE` | A finding that was `INFO` and is `WARN` now |
| `GONE` | A finding that is not there now |
| `NOT KNOWN NOW` | Not found now, but the rule or a device cannot be judged. Never call it gone |
| `INDET` | Only the reasons that are new. The others still apply |

Exit `1` only for a new or worse `WARN`, so use `check` to see the warnings that stay. Without a
snapshot that is 24 hours older, it is an error (exit `2`).

```console
$ wrtscope check
INFO governance.channel_auto: ap-two radio0: the channel is automatic
  UCI channel is auto or not set
  operating channel: 36
  hostapd selects the channel when the radio starts, not each night
  falsifier: A committed UCI config with a channel number disproves this.
INFO governance.optimizer_state: ap-two: radios can change without a person
  radio0: the channel is automatic
  falsifier: No schedule, fixed channels and no active steering daemon disprove this.
INFO governance.firmware_skew: ap-one, ap-two: firmware differs on board example,ap
  25.12.7 r1: ap-one
  25.12.7 r2: ap-two
  falsifier: The same version and revision on all these devices disproves this.
WARN capacity.own_site_channel_overlap: ap-one radio0: the channel overlaps ap-two radio0
  ap-one radio0: channel 36, 80 MHz wide, 5170-5250 MHz
  ap-two radio0: channel 36, 80 MHz wide, 5170-5250 MHz
  ap-one radio0: median air time used by others 44.0% in 12 intervals
  ap-two radio0: median air time used by others 44.0% in 12 intervals
  threshold for both: 40.0%
  how well they hear each other is not known: no scan of both
  falsifier: Frequency ranges of these two radios that do not overlap disprove this.
INFO coverage.classification: ap-one: 1 config packages are not watched
  not collected: dropbear
  changes there are not seen
  falsifier: A device whose config packages are all collected disproves this.
INFO coverage.classification: ap-two: 1 config packages are not watched
  not collected: dropbear
  changes there are not seen
  falsifier: A device whose config packages are all collected disproves this.
WARN ap_health.uplink_speed_below_max: ap-two lan1: the link is slower than both ends offer
  both ends offer 1000 Mbit/s, the link runs at 100 Mbit/s
  suspect the cable or connector
  falsifier: A link at the highest common speed disproves this.
WARN capacity.airtime_not_self_sustained: ap-one radio0: others use much of the air time
  median air time used by others 44.0% of 12 intervals at 5180 MHz, 80 MHz wide, threshold 40.0%
  median busy 50.0%, median own tx 5.0%
  sample window: 2026-01-01T00:15:00Z to 2026-01-01T03:00:00Z
  possible causes: neighbor networks, our other APs on the same channel, non-Wi-Fi sources
  falsifier: Later intervals on this channel with a median below 40% disprove this.
WARN capacity.airtime_not_self_sustained: ap-two radio0: others use much of the air time
  median air time used by others 44.0% of 12 intervals at 5180 MHz, 80 MHz wide, threshold 40.0%
  median busy 50.0%, median own tx 5.0%
  sample window: 2026-01-01T00:15:00Z to 2026-01-01T03:00:00Z
  possible causes: neighbor networks, our other APs on the same channel, non-Wi-Fi sources
  falsifier: Later intervals on this channel with a median below 40% disprove this.
WARN coverage.client_signal_sustained: ap-two 02:00:00:00:00:0a: the signal of this client stays weak
  median of the hourly medians -76.0 dBm, 12 samples in 3 settled UTC hours, threshold -72 dBm or less
  hour window: 2026-01-01T00:00:00Z to 2026-01-01T02:00:00Z
  this is how the AP hears the client, not how the client hears the AP
  possible causes: distance, walls, the antenna or transmit power of the client
  falsifier: Later hours with a median signal above -72 dBm disprove this.
INDET governance.tx_power_band_imbalance: no device has radios on air in both 2.4 and 5 GHz
INDET capacity.neighbor_cci_strong: ap-one radio0: no scan of the last 24 hours at this place: ask the owner, then run `wrtscope collect --neighbors`
INDET capacity.neighbor_cci_strong: ap-two radio0: no scan of the last 24 hours at this place: ask the owner, then run `wrtscope collect --neighbors`
INDET capacity.wide_channel_in_crowded_air: ap-one radio0: no scan of the last 24 hours at this place
INDET capacity.wide_channel_in_crowded_air: ap-two radio0: no scan of the last 24 hours at this place
INDET ap_health.poe_budget_high: no device reports PoE; a switch with a supported Realtek PoE chip needs the package realtek-poe
INDET roaming.ssid_settings_differ: ap-one/radio0 SSID "example": cannot compare the password
INDET roaming.ssid_settings_differ: ap-two/radio0 SSID "example": cannot compare the password
INDET governance.wireless_config_not_applied: ap-one radio0: the running config is not reported
INDET governance.wireless_config_not_applied: ap-two radio0: the running config is not reported
INDET roaming.client_alternate_ap_observed: ap-one: needs DAWN or usteer
INDET roaming.client_alternate_ap_observed: ap-two: needs DAWN or usteer
INDET ap_health.port_errors_or_flaps_climbing: ap-one lan1: link changes are not collected
INDET ap_health.port_errors_or_flaps_climbing: ap-two lan1: link changes are not collected
INDET ap_health.memory_or_storage_low: ap-one: not reported, or a total of 0: memory, root, tmp
INDET ap_health.memory_or_storage_low: ap-two: not reported, or a total of 0: memory, root, tmp
INDET wan.health_degraded: no device with the role router is recorded
INDET roaming.client_roam_sticky_or_degraded: no log shows the signal at a roam: DAWN with 802.11k beacon reports, or usteer with event_log_types, gives it. Do not install one only for this
```

## explain

Prints what one rule looks at. A unique part of the id is enough. Without a rule, it lists
all ids.

```console
$ wrtscope explain ping_pong
## roaming.client_ping_pong

- Looks at: connects and disconnects in the logs of two or more APs, and the signal and kind of the
  client in 7 days. A reversal is a roam A to B and back. Order is known only to 2 s.
- Info: 4 or more reversals in one hour, and a log has a gap in that time. Or the client is expected
  to move, and then only visits of 60 s or less count: `moving_clients` in the config lists it, it is
  an Apple Watch, or it is an Apple device whose signal on one radio changes by 15 dB or more. Or
  another client has such a signal, and fewer than 4 of the visits were that short.
- Warn: 4 or more reversals in one hour, the logs of all APs are complete in that time, and movement
  does not explain it.
- INDET: no finding and a log is complete for less than 90% of the last 24 hours, or
  connections that cannot be put in order could make 4.
- Causes: a weak edge (most roams with both APs at -70 dBm or lower), too much overlap (most with both
  higher), a daemon that kicks. The finding has the levels if 3 roams have them, as in the rule below.
- Next: `wrtscope events --since 1d`, `wrtscope series clients`, `wrtscope inspect radios`.
- A person can: change power or steering thresholds, one change at a time. List another client that
  is expected to move in `moving_clients`, and one that is not in `settled_clients`. Ask the owner.
  `check --all` names the clients that are expected to move, with the reason.
- Wrong if: complete logs show fewer than 4 reversals in each hour.
```

```console
$ wrtscope explain retry
error: "retry" matches more than one rule:
capacity.ap_retry_share
capacity.radio_tx_retry_sustained
throughput.client_tx_retry_sustained
```

## diff

Changes between the newest snapshot and the one before, or `--since WHEN`.

```console
$ wrtscope diff
older snapshot: 2026-01-01T02:45:00Z
newer snapshot: 2026-01-01T03:00:00Z
ap-one:
  ~ wireless.radio0.txpower: "20" -> "17"
    ✓ ATTRIBUTED p-b9443e1853a2
```

## history

Each recorded change, oldest first. `--match TEXT` filters on `package.section.option`.

```console
$ wrtscope history
between 2026-01-01T00:45:00Z and 2026-01-01T01:00:00Z
ap-two:
  ~ system.main.hostname: "ap-two" -> "hall"
    ⚠ NO LOGIN SEEN
    /etc/config/system written at 2026-01-01T00:52:00Z
between 2026-01-01T02:45:00Z and 2026-01-01T03:00:00Z
ap-one:
  ~ wireless.radio0.txpower: "20" -> "17"
    ✓ ATTRIBUTED p-b9443e1853a2
note: a session that was open before, a script, an upgrade, and a direct ubus login leave no login line
```

## events

Logins, roams, radar, lost links and gaps from the recorded logs, then how complete each log
is. The default is 24 hours before the newest read. Lines of the kind `write` need the optional
audit helper on the device. When there are none, conclude nothing.

```console
$ wrtscope events --since 4h
2026-01-01T00:52:00Z  ap-two  write    /etc/config/system written
2026-01-01T01:00:00Z  ap-two  radar    phy0-ap0 5500 MHz
2026-01-01T01:40:00Z  ap-one  roam     02:00:00:00:00:09 from ap-two
2026-01-01T02:50:00Z  ap-one  login    SSH root from 192.0.2.7
ap-one: log complete for 100% of the time since 2025-12-31T23:00:00Z, 0 gaps
ap-two: log complete for 100% of the time since 2025-12-31T23:00:00Z, 0 gaps
```

## inspect

Tables from the newest snapshot: `radios`, `wlans`, `clients`, `ports`, `devices`. `all` gives
these five in one call.

```console
$ wrtscope inspect radios
snapshot: 2026-01-01T03:00:00Z
DEVICE  RADIO   BAND   CONFIG     NOW    TXPOWER  AIR  SSIDS
ap-one  radio0  5 GHz  36/HE80    36/80  17/23    on   example
ap-two  radio0  5 GHz  auto/HE80  36/80  20/23    on   example
```

## series

Values over the snapshots: `airtime`, `clients`, `cpu`, `temperature`, `ports`.

```console
$ wrtscope series airtime --since 30m
TIME                  DEVICE  RADIO   MHZ   BUSY%  TX%  OWN-RX%  NOT-SELF%
2026-01-01T02:45:00Z  ap-one  radio0  5180  50.0   5.0  1.0      44.0
2026-01-01T02:45:00Z  ap-two  radio0  5180  50.0   5.0  1.0      44.0
2026-01-01T03:00:00Z  ap-one  radio0  5180  50.0   5.0  1.0      44.0
2026-01-01T03:00:00Z  ap-two  radio0  5180  50.0   5.0  1.0      44.0
```

## skills install

Adds this skill to `DIR/wrtscope/`. It touches no other skill and no other file. A file of this
skill that differs is kept and shown as `kept, differs`, and the exit code is `1`. Only `--force`
replaces it. It refuses symbolic links below `DIR`.

```console
$ wrtscope skills install skills --dryrun
would write skills/wrtscope/SKILL.md
would write skills/wrtscope/references/rules.md
would write skills/wrtscope/references/experiments.md
would write skills/wrtscope/references/commands.md
```

## metrics

Each metric and subject that has values, with the number of values, p10, median, p90, unit
and the time of the newest value. `--since` is 7 days by default. See
[Experiments](experiments.md).

```console
$ wrtscope metrics --device ap-one
METRIC               SUBJECT                                                     VALUES  P10   MEDIAN  P90   MEAN  UNIT       LAST
airtime.busy         ap-one/radio0                                               12      50.0  50.0    50.0  50.0  %          2026-01-01T03:00:00Z
airtime.tx           ap-one/radio0                                               12      5.0   5.0     5.0   5.0   %          2026-01-01T03:00:00Z
airtime.not_self     ap-one/radio0                                               12      44.0  44.0    44.0  44.0  %          2026-01-01T03:00:00Z
radio.retry_index    ap-one/radio0                                               12      5.7   5.7     5.7   5.7   %          2026-01-01T03:00:00Z
radio.clients        ap-one/radio0                                               13      1.0   1.0     1.0   1.0   clients    2026-01-01T03:00:00Z
device.short_visits  ap-one                                                      3       0.0   0.0     0.0   0.0   per hour   2026-01-01T03:00:00Z
device.cpu           ap-one                                                      12      10.0  10.0    10.0  10.0  %          2026-01-01T03:00:00Z
device.temperature   ap-one//sys/class/thermal/thermal_zone0/temp (cpu-thermal)  13      52.0  52.0    52.0  52.0  degrees C  2026-01-01T03:00:00Z
```

## predict

Records a prediction before a change. It needs a snapshot of at most 30 minutes. `--dryrun`
shows it and records nothing. Exit `2` when the prediction is refused. `--change` cannot name an
option that is a part of the name of its section, such as the `ssid` in
`@wifi-iface[radio0, lan, example]`.

```sh
wrtscope predict --hypothesis "channel 149 lowers others' airtime" \
  --metric airtime.not_self --subject ap-one/radio0 --below 30 --by 24h \
  --change ap-one:wireless.radio0.channel --dryrun
```

## grade

Grades each prediction, oldest first, or one with `--id`. Exit `1` when one is `REFUTED` or
was edited.

```console
$ wrtscope grade
REFUTED p-b9443e1853a2 less power lowers the airtime of others
  median 44.0 % of 4 values, predicted below 30 %
  same hours before: not enough values
  change ap-one:wireless.radio0.txpower was seen between 2026-01-01T02:45:00Z and 2026-01-01T03:00:00Z
  due 2026-01-01T03:00:00Z
0 confirmed, 1 refuted, 0 INDET, 0 pending
```

## propose

The changes that the evidence supports, and for each other radio the reason for none. It reads
the record only. Exit `1` when there is a proposal.

```console
$ wrtscope propose
no proposal
site: no limit is set. The limits of `check` are not calibrated, so they do not lead to a change. Set airtime_not_self_pct, client_signal_dbm, refuse_weaker_than_dbm, radio_busy_pct or radio_retry_pct under [improve] in the config
```

## apply

Makes one proposed change, after a person approved it. `--dryrun` shows the calls and sends
none. Without a terminal, `--approve` with the same id is the approval of the person. Exit `0`
when the change was kept, `1` when it was rolled back or is open, `2` when nothing was sent.

`--at` waits until a quiet time in the next 24 hours: `90m`, `6h` or a UTC time. The approval comes
first. After the wait, the proposal must still be there, and the newest snapshot must not be older
than 30 minutes, so `wrtscope collect` must run during the wait. The computer must stay awake.
Ctrl-C stops the wait, and nothing is changed.

```sh
wrtscope apply c-0123456789ab --dryrun
wrtscope apply c-0123456789ab --at 2026-01-02T03:00:00Z
```

## undo

Puts back the value from before a change. It needs an approval too.

```sh
wrtscope undo c-0123456789ab@1767225600000 --dryrun
```

## changes

The changes that wrtscope made, and how each one ended. `--resolve` reads the device to settle an
open change. `--clear` permits new changes on a radio after a rollback, and is for a person.
Exit `1` while a change is open.

```console
$ wrtscope changes
no change is recorded
```

## prune

Lists the old snapshots and log files that would be deleted. `--keep` is at least `7d`. Only
`--apply` deletes them, so ask the owner first. Data that a prediction needs is kept. `diff`
and `history` cannot show changes from deleted time.

```console
$ wrtscope prune --keep 90d
would delete (nothing is deleted without --apply), data before 2025-10-03T03:00:00Z
snapshots: 0 files, 0 bytes
log files: 0 files, 0 bytes
kept for p-b9443e1853a2: from 2025-12-31T02:00:00Z to 2026-01-01T03:00:00Z
diff and history cannot show changes from the deleted time any more
```
