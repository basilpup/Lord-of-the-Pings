"""Story 11: live end-to-end validation.

Runs the held-out attack scenarios (Story 10) and the normal-behaviour
patterns (Story 4) against the running monitor + detector service (Story 9),
then compares the service's alerts with the run manifest and reports

  - the live confusion matrix (per window) and recall / false-positive rate,
  - per run: was it detected, and how long after it started,
  - pipeline latency: newest event in the window -> alert written (target < 500 ms),
  - model inference time.

Before starting, in two other terminals (or use deploy/install_service.sh):
    sudo data/.venv/bin/python data/monitor.py
    data/.venv/bin/python deploy/detector_service.py

Then, from the repo root:
    data/.venv/bin/python deploy/validate_live.py              # 1 round, about 10-15 min
    data/.venv/bin/python deploy/validate_live.py --rounds 3
    data/.venv/bin/python deploy/validate_live.py --report-only --since 2026-11-14T18:00:00Z

Results go to deploy/results/.
"""
import argparse
import csv
import json
import random
import statistics
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "data"))
sys.path.insert(0, str(REPO / "deploy"))

from config_paths import load_config                      # noqa: E402
from features import build_dataset, load_jsonl, parse_ts  # noqa: E402
from detector_service import DEFAULT_MODEL_DIR, status_path_for   # noqa: E402

RESULTS = REPO / "deploy" / "results"
TARGET_MS = 500.0


def now_ts():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def file_size(path):
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def preflight(cfg):
    """Stop early if the monitor or the detector is not running."""
    status = status_path_for(cfg["alerts_path"])
    try:
        age = time.time() - parse_ts(json.loads(status.read_text(encoding="utf-8"))["ts"])
    except (OSError, ValueError, KeyError):
        age = None
    if age is None or age > 5:
        sys.exit("The detector service is not running (no fresh detector_status.json).\n"
                 "Start it:  data/.venv/bin/python deploy/detector_service.py")
    before = file_size(cfg["events_path"])
    probe = Path(cfg["watch_root"]) / "_validation_probe.txt"
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(f"probe {now_ts()}\n", encoding="utf-8")   # left in place: a delete can alert
    time.sleep(2.0)
    if file_size(cfg["events_path"]) == before:
        sys.exit(f"The monitor is not running (nothing was written to {cfg['events_path']}).\n"
                 "Start it:  sudo data/.venv/bin/python data/monitor.py")
    print("Monitor and detector are live.")


def run_test(args, cfg):
    import heldout_attack
    rng = random.Random(args.seed)
    jobs = [("attack", n) for n in heldout_attack.SCENARIOS]
    if not args.no_normal:
        import normal_script
        if args.seed is not None:
            random.seed(args.seed)
        jobs += [("normal", n) for n in normal_script.PATTERNS]
    total, done, t0 = args.rounds * len(jobs), 0, time.time()
    for r in range(1, args.rounds + 1):
        order = jobs[:]
        rng.shuffle(order)
        for kind, name in order:
            done += 1
            print(f"\n=== round {r}/{args.rounds}, run {done}/{total} "
                  f"({(time.time() - t0) / 60:.1f} min elapsed) ===")
            if kind == "attack":
                heldout_attack.run_scenario(name, rng, touch_canaries=not args.no_canaries)
            else:
                normal_script.run_activity(name, normal_script.PATTERNS[name])
            time.sleep(args.gap)
    time.sleep(2.0)     # let the last events and alerts reach disk


def rates(tn, fp, fn, tp):
    div = lambda a, b: round(a / b, 4) if b else None
    return {"tn": tn, "fp": fp, "fn": fn, "tp": tp, "recall": div(tp, tp + fn),
            "false_positive_rate": div(fp, fp + tn), "precision": div(tp, tp + fp)}


def threshold_sweep(windows, model_dir=DEFAULT_MODEL_DIR):
    """Post-hoc only: re-score the finished windows offline at other thresholds.
    Shows what a different threshold WOULD have done on this test. Choosing a
    threshold from this table and then quoting its numbers would be tuning on
    the test set, so the headline result stays the live one."""
    try:
        import joblib
        import pandas as pd
        meta = json.loads((model_dir / "model_meta.json").read_text(encoding="utf-8"))
        model = joblib.load(model_dir / "model.joblib")
    except Exception as error:      # missing model or libraries: the sweep is optional
        print(f"threshold sweep skipped: {error}")
        return []
    frame = pd.DataFrame(windows)[meta["feature_columns"]].astype(float)
    scores = model.predict_proba(frame)[:, 1]
    canary = (frame["n_canary_touched"] > 0) & bool(meta.get("canary_override"))
    labels = [int(w["label"]) for w in windows]
    table = []
    for th in sorted({0.5, 0.6, 0.7, 0.8, 0.9, float(meta["threshold"])}):
        c = [0, 0, 0, 0]
        for label, s, k in zip(labels, scores, canary):
            c[label * 2 + bool(s >= th or k)] += 1
        table.append(dict(threshold=th, **rates(*c)))
    return table


def spread(values):
    if not values:
        return None
    v = sorted(values)
    pick = lambda q: round(v[min(len(v) - 1, int(q * len(v)))], 2)
    return {"p50": pick(0.50), "p95": pick(0.95), "max": round(v[-1], 2), "n": len(v)}


def evaluate(cfg, since, until, out_dir):
    out_dir.mkdir(parents=True, exist_ok=True)
    lo, hi = parse_ts(since), parse_ts(until)
    events = [e for e in load_jsonl(cfg["events_path"]) if lo <= parse_ts(e["ts"]) <= hi]
    manifest = [r for r in load_jsonl(cfg["manifest_path"])
                if parse_ts(r["start_ts"]) >= lo and parse_ts(r["end_ts"]) <= hi]
    alerts = [a for a in load_jsonl(cfg["alerts_path"]) if lo <= parse_ts(a["window_start"]) <= hi] \
        if Path(cfg["alerts_path"]).exists() else []
    if not events or not manifest:
        sys.exit(f"No events or no runs between {since} and {until}.")

    # Label the windows exactly as the training set was labelled (Story 6 code).
    for name, rows in (("live_events.jsonl", events), ("live_manifest.jsonl", manifest),
                       ("live_alerts.jsonl", alerts)):
        with open(out_dir / name, "w", encoding="utf-8") as f:
            f.writelines(json.dumps(r) + "\n" for r in rows)
    windows_csv = out_dir / "live_windows.csv"
    build_dataset(out_dir / "live_events.jsonl", out_dir / "live_manifest.jsonl", windows_csv,
                  cfg["window_seconds"], cfg["step_seconds"])
    with open(windows_csv, encoding="utf-8") as f:
        windows = list(csv.DictReader(f))

    by_window = {a["window_start"]: a for a in alerts}
    counts = {"all": [0, 0, 0, 0], "model": [0, 0, 0, 0]}        # tn, fp, fn, tp
    per_run = {r["run_id"]: {"alerts": [], "windows": 0} for r in manifest}
    for w in windows:
        alert = by_window.get(w["window_start"])
        label = int(w["label"])
        w["alerted"] = int(alert is not None)
        w["score"] = alert["score"] if alert else ""
        w["reason"] = alert["reason"] if alert else ""
        counts["all"][label * 2 + (alert is not None)] += 1
        counts["model"][label * 2 + (alert is not None and "model" in alert["reason"])] += 1
        per_run[w["run_id"]]["windows"] += 1
        if alert:
            per_run[w["run_id"]]["alerts"].append(alert)
    with open(windows_csv, "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(windows[0].keys()))
        wr.writeheader()
        wr.writerows(windows)
    scored = {w["window_start"] for w in windows}
    outside = [a for a in alerts if a["window_start"] not in scored]

    runs = []
    for r in manifest:
        got = per_run[r["run_id"]]["alerts"]
        first = min((parse_ts(a["ts"]) for a in got if a.get("ts")), default=None)
        runs.append({
            "run_id": r["run_id"], "label": r["label"], "script": r.get("script"),
            "pattern": r.get("pattern"),
            "duration_s": round(parse_ts(r["end_ts"]) - parse_ts(r["start_ts"]), 2),
            "windows": per_run[r["run_id"]]["windows"], "alert_windows": len(got),
            "alerted": bool(got),
            "time_to_detect_s": round(first - parse_ts(r["start_ts"]), 3) if first else "",
            "first_reason": min(got, key=lambda a: a["window_start"])["reason"] if got else "",
        })
    with open(out_dir / "live_runs.csv", "w", newline="", encoding="utf-8") as f:
        wr = csv.DictWriter(f, fieldnames=list(runs[0].keys()))
        wr.writeheader()
        wr.writerows(runs)

    attack = [r for r in runs if r["label"] == 1]
    normal = [r for r in runs if r["label"] == 0]
    ttd = [r["time_to_detect_s"] for r in attack if r["alerted"] and r["time_to_detect_s"] != ""]
    delays = [a["delay_ms"] for r in attack for a in per_run[r["run_id"]]["alerts"]
              if a.get("delay_ms") is not None]
    result = {
        "test_window": {"since": since, "until": until},
        "events": len(events), "windows": len(windows),
        "window": rates(*counts["all"]),
        "window_model_only": rates(*counts["model"]),
        "run": {
            "attack_runs": len(attack),
            "attack_runs_detected": sum(r["alerted"] for r in attack),
            "missed_attack_runs": [r["run_id"] for r in attack if not r["alerted"]],
            "normal_runs": len(normal),
            "normal_runs_with_false_alarm": sum(r["alerted"] for r in normal),
            "time_to_detect_median_s": round(statistics.median(ttd), 3) if ttd else None,
            "time_to_detect_max_s": round(max(ttd), 3) if ttd else None,
            "detected_within_500ms_of_start": sum(t <= TARGET_MS / 1000 for t in ttd),
        },
        "event_to_alert_ms": spread(delays),
        "event_to_alert_within_500ms": (round(sum(d <= TARGET_MS for d in delays) / len(delays), 4)
                                        if delays else None),
        "inference_ms": spread([a["inference_ms"] for a in alerts]),
        "alerts_outside_any_run": len(outside),
        "post_hoc_threshold_sweep": threshold_sweep(windows),
    }
    meta_path = DEFAULT_MODEL_DIR / "model_meta.json"
    if meta_path.exists():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        result["model"] = {k: meta.get(k) for k in ("model_type", "threshold", "canary_override")}
        result["training_held_out_for_comparison"] = (
            meta.get("held_out_with_canary_rule") or meta.get("held_out") or {}).get("window")
    (out_dir / "live_results.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    plot(counts["all"], result, out_dir / "live_confusion_matrix.png")
    report(result, runs, out_dir)
    return result


def plot(counts, result, path):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed - skipped the confusion matrix image.")
        return
    tn, fp, fn, tp = counts
    grid = [[tn, fp], [fn, tp]]
    fig, ax = plt.subplots(figsize=(5, 4.4))
    ax.imshow(grid, cmap="Blues")
    ax.set_xticks([0, 1], ["no alert", "alert"])
    ax.set_yticks([0, 1], ["normal", "attack"])
    ax.set_xlabel("Live service")
    ax.set_ylabel("Actual")
    top = max(max(row) for row in grid) or 1
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(grid[i][j]), ha="center", va="center", fontsize=16,
                    color="white" if grid[i][j] > top / 2 else "black")
    w, r = result["window"], result["run"]
    ax.set_title(f"Live test, per window (held-out attacks)\nrecall {w['recall']}, "
                 f"false-positive rate {w['false_positive_rate']}, "
                 f"runs detected {r['attack_runs_detected']}/{r['attack_runs']}", fontsize=10)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def report(result, runs, out_dir):
    w, m, r = result["window"], result["window_model_only"], result["run"]
    print("\n================ LIVE VALIDATION RESULT ================")
    print(f"windows: {result['windows']}   events: {result['events']}")
    print(f"                 no alert   alert\n"
          f"actual normal    {w['tn']:8} {w['fp']:7}\n"
          f"actual attack    {w['fn']:8} {w['tp']:7}")
    print(f"recall {w['recall']}  false-positive rate {w['false_positive_rate']}  "
          f"precision {w['precision']}   (model score only: recall {m['recall']})")
    print(f"attack runs detected: {r['attack_runs_detected']}/{r['attack_runs']}   "
          f"normal runs with a false alarm: {r['normal_runs_with_false_alarm']}/{r['normal_runs']}")
    print(f"time from attack start to first alert: median {r['time_to_detect_median_s']} s, "
          f"max {r['time_to_detect_max_s']} s")
    d = result["event_to_alert_ms"]
    if d:
        print(f"event -> alert latency: p50 {d['p50']} ms, p95 {d['p95']} ms, max {d['max']} ms "
              f"({result['event_to_alert_within_500ms']:.0%} within {TARGET_MS:.0f} ms)")
    print(f"alerts outside any labelled run (e.g. attack setup): {result['alerts_outside_any_run']}")
    if result["post_hoc_threshold_sweep"]:
        print("\npost-hoc threshold sweep (offline re-scoring of these windows; not the live result):")
        for row in result["post_hoc_threshold_sweep"]:
            print(f"  threshold {row['threshold']:<7} recall {row['recall']}  "
                  f"false-positive rate {row['false_positive_rate']}")
    print("\nper attack scenario:")
    for run in runs:
        if run["label"] == 1:
            print(f"  {run['pattern'] or run['run_id']:20} "
                  f"{'DETECTED' if run['alerted'] else 'MISSED  '} "
                  f"{run['alert_windows']:3}/{run['windows']:<3} windows  "
                  f"first alert after {run['time_to_detect_s'] or '-'} s  {run['first_reason']}")
    print(f"\nFiles written to {out_dir}/")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--gap", type=float, default=3.0, help="quiet seconds between runs")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--no-normal", action="store_true", help="attack scenarios only")
    ap.add_argument("--no-canaries", action="store_true", help="never touch the canary files")
    ap.add_argument("--report-only", action="store_true",
                    help="don't run anything; evaluate what is already in the logs")
    ap.add_argument("--since", help="start of the period to evaluate (ISO time, UTC)")
    ap.add_argument("--until", help="end of the period to evaluate (default: now)")
    ap.add_argument("--out", default=str(RESULTS))
    args = ap.parse_args()
    cfg = load_config()
    if args.gap <= cfg["window_seconds"]:
        ap.error("--gap must be larger than window_seconds")
    if args.report_only:
        if not args.since:
            ap.error("--report-only needs --since")
        since = args.since
    else:
        preflight(cfg)
        time.sleep(args.gap)
        since = now_ts()
        run_test(args, cfg)
    evaluate(cfg, since, args.until or now_ts(), Path(args.out))


if __name__ == "__main__":
    main()
