# deploy/ — Stories 9, 10, 11 (Abdullahi)

| File | Story | What |
|---|---|---|
| `detector_service.py` | 9 | Live service: tails the monitor's event log, scores each window with `model/output/model.joblib`, writes alerts |
| `install_service.sh` | 9 | Installs the monitor and detector as systemd services (start at boot, restart on crash) |
| `heldout_attack.py` | 10 | Final held-out attack simulation; shares no code with `data/attack_script.py` |
| `validate_live.py` | 11 | Runs Story 10 + the normal patterns against the live service; writes the confusion matrix and latency |

Everything runs on the VM from the repo root, using the same `data/.venv`.
The model needs the pinned versions: `data/.venv/bin/pip install -r contracts/requirements.txt`.

## Story 9: the service

```
sudo data/.venv/bin/python data/monitor.py          # terminal 1
data/.venv/bin/python deploy/detector_service.py     # terminal 2
```

or as background services: `bash deploy/install_service.sh` (remove with `--remove`).

The model scores each window once, when it is complete (an event after its end has
arrived, or 0.2 s after its end), exactly like the training windows. A window alerts when
its score is at or above the threshold in `model_meta.json`, or at once when a canary file
is touched (canary trip rule, `canary_override`). Each alerting window is one line in
`alerts_path` (`data/logs/alerts.jsonl`): time, window, score, reason (`model`, `canary`
or both), the processes and files involved, the features, `delay_ms` (window complete, or
canary event, to alert written) and `inference_ms`.

Alerts less than 10 s apart are one incident. Once per incident the service can
send a desktop notification (`--notify`) and run a command (`--on-alert CMD`, alert JSON on
stdin). `--on-alert` is the hook for a containment step.

`detector_status.json` (next to the alerts file) is refreshed every second while the service runs.

Other options: `--threshold`, `--no-canary-rule`, `--from-start`, `--poll`,
`--replay EVENTS_FILE` (score an old log without waiting).

## Story 10: held-out attack

```
data/.venv/bin/python deploy/heldout_attack.py --list
data/.venv/bin/python deploy/heldout_attack.py
```

Eight scenarios. Differences from the training script: other file types and sizes
(1 KB to 150 KB text, zip, gzip), nested folders, a different suffix, and different
orderings and speeds (copy-then-delete, rename first, first 4 KB only, one file every
1 to 2.5 s, bursts with pauses, canaries only).

It is a simulation: it only changes files it created in `lab-watch/heldout_run/`, and
"encrypting" is overwriting with random bytes. `tree_walk` and `canary_probe` overwrite
the canary files and restore the original bytes before the run ends, so
`place_canaries.py --check` still passes.

## Story 11: live validation

With the monitor and detector running:

```
data/.venv/bin/python deploy/validate_live.py              # 1 round: 8 attack + 10 normal runs
data/.venv/bin/python deploy/validate_live.py --rounds 3
```

Output in `deploy/results/`:

| File | What |
|---|---|
| `live_results.json` | Confusion matrix, recall, false-positive rate, runs detected, time to detect, pipeline delay |
| `live_confusion_matrix.png` | The matrix as an image |
| `live_runs.csv` | One row per run: detected or not, seconds to first alert |
| `live_windows.csv` | One row per window: features, label, alerted |
| `live_events.jsonl`, `live_manifest.jsonl`, `live_alerts.jsonl` | The raw logs of the test period |

Windows are labelled with the Story 6 code (`features.build_dataset`), so the live numbers
are comparable with `model_meta.json`. The result also has a post-hoc threshold table
(the same windows re-scored offline at other thresholds). It is for discussion only:
picking a threshold from it and quoting that row would be tuning on the test set.

`--report-only --since <UTC time>` rebuilds the report from logs without running anything.

## Fixes after the first VM test (Nov 29)

- **Monitor fell behind (up to 41 s).** The process lookup re-ran `ausearch` over the last
  ten minutes of audit records, which got slower as the test went on. It now follows
  `/var/log/audit/audit.log` and reads only new lines (`audit_reader.AuditTail`).
- **False alarms from half-filled windows.** The detector re-scored windows while they were
  still filling up. It now scores complete windows only; replaying the training log gives
  exactly the same alerts as offline scoring.
