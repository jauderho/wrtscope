# Experiments: predict and grade

A prediction says what will move, by how much and by when, before a change is made. It can
be wrong. `grade` then tests it against later snapshots. A prediction cannot be edited or
deleted.

## Order

1. `wrtscope collect`. The newest snapshot must be at most 30 minutes old.
2. `wrtscope metrics` to see each metric and subject, with count, p10, median and p90.
3. `wrtscope predict ... --dryrun`. Read each line. Nothing is written.
4. The same command without `--dryrun`.
5. The owner approves, and a person makes the change. One change only.
6. `wrtscope collect`, then `wrtscope diff` to see that only the planned option moved.
7. After the deadline, `wrtscope grade`.

A change that was made before the prediction cannot be graded. Describe it with
`wrtscope diff` and `wrtscope history`, and predict for the next one.

## Choose the metric, the subject and the bound

| Metric | Subject | Unit |
|---|---|---|
| `airtime.busy`, `airtime.tx`, `airtime.not_self` | `DEVICE/RADIO` | % |
| `radio.retry_index`, `radio.clients` | `DEVICE/RADIO` | %, clients |
| `client.retry_index`, `client.signal` | client MAC | %, dBm |
| `client.roams`, `client.short_visits` | client MAC | per hour |
| `device.short_visits` | `DEVICE` that was visited | per hour |
| `device.cpu` | `DEVICE` | % |
| `device.temperature` | `DEVICE/SENSOR` | degrees C |

`airtime.not_self` has a value only when the driver reports client airtime.

Roaming has one value for each UTC hour, from the logs. An hour counts only when no AP log has a gap
in it and the client was there. A short visit is a roam to an AP and back within 60 s: a person who
walks stays longer, so use it to judge a change. `client.roams` also counts normal movement.
`device.short_visits` leaves out the clients that are expected to move, and the output names them. If
they make most of the short visits, judge a change by `client.short_visits` of one client.
Connections less than 2 s apart have no order and do not count. Use `--stat mean`: most hours are 0.

- Statistic (`--stat`): `median` (default) for the normal case. `p90` or `max` when the claim
  is about bad moments. `p10` or `min` for the low end, such as weak signal.
  `mean` for a count that is 0 most of the time.
- Bound: `--below X`, `--above X`, or both. Put it outside what the baseline already does,
  or an unchanged network confirms it. `predict` warns when the bound already holds.
- Time (`--by`): `30m`, `24h`, `7d`, at most 30 days. A day covers the daily pattern.
- `--min-samples N`: values needed to settle it (default 8).
- `--change DEVICE:package.section.option`: the setting that you expect to change. Take it
  from `wrtscope diff` or `wrtscope inspect wlans`. Always give it for a config change.

```sh
wrtscope predict --hypothesis "a narrower channel lowers others' airtime" \
  --metric airtime.not_self --subject ap-office/radio0 --below 30 --by 24h \
  --change ap-office:wireless.radio0.htmode --dryrun
```

## Control and guardrail

- **Control:** a second prediction that a subject that you do not touch stays in a band.
  Link it with `--control-of <ID>`. When the control also moves, something else changed.
- **Guardrail:** a prediction on what the change can harm, such as the signal of the weakest
  client after you lower power. Record it before the change too.
- Choose the band of a control from its normal spread. Do not widen it after the fact.

```sh
wrtscope predict --hypothesis "control: the other radio does not move" \
  --metric airtime.not_self --subject ap-hall/radio0 --below 40 --above 5 --by 24h \
  --control-of p-0123456789ab --dryrun
```

## Read the verdict

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | The statistic was within the bound. It does not prove the cause |
| `REFUTED` | It was outside. `grade` exits 1 |
| `PENDING` | The deadline is after the newest snapshot. Wait and collect |
| `INDET` | It cannot be settled: too few values, too many snapshots to read, or an edited or invalid entry. The detail says why |

Only values from intervals that lie fully between the prediction and the deadline count.
The line `same hours before` gives the same statistic some whole days earlier. A similar
value then means that the time of day can explain the result.

## Read the claim lines

| Line | Meaning |
|---|---|
| `change ... was seen between <time> and <time>` | The option changed. Check its value with `wrtscope history` |
| `change ... was NOT seen` | The experiment did not run. The result says nothing about the idea |
| `change ... was not seen yet` | The deadline is in the future. The change can still be made |
| `change ... is not known` | Some snapshots do not show the option. The reason follows |
| `control of <id>` | This is the control for that prediction |

A confirmation with `NOT seen` is not support for the idea. After a refutation, check that
the change was made before you drop the idea.

## When a fix costs money

Name the measurement that justifies a new cable or device, and the cause that it fixes. Try
the cheapest action with a falsifier first.
