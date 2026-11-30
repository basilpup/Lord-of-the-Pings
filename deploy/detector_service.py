"""Story 9: live detection service.

Tails the monitor's event log (config["events_path"]), groups events into the
same sliding windows used for training, scores each window with the trained
model and writes an alert line to config["alerts_path"] when a window looks
like an attack.

A window alerts when
  - the window is complete and its model score is >= the threshold in
    model_meta.json (the model only ever sees complete windows, as in training), or
  - a canary file was touched (canary trip rule; only if model_meta.json has
    "canary_override": true). This fires at once, without waiting for the window.

Features come from data/features.py, the same code that built the training
set, so live features cannot drift from training features.

Usage (from the repo root, with the monitor already running):
    data/.venv/bin/python deploy/detector_service.py
    data/.venv/bin/python deploy/detector_service.py --notify --on-alert ./contain.sh
    data/.venv/bin/python deploy/detector_service.py --replay data/datasets/raw/events/events.jsonl

Run it permanently with:  bash deploy/install_service.sh
"""
import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "data"))

from config_paths import load_config                                   # noqa: E402
from features import extract_features, format_ts, parse_ts, windows_for  # noqa: E402

DEFAULT_MODEL_DIR = REPO / "model" / "output"
KEEP_SECONDS = 5.0        # how long events stay in memory (late lines can still join a window)
INCIDENT_GAP_SECONDS = 10.0   # alerts closer together than this are one incident
GRACE_SECONDS = 0.2           # a quiet window is complete this long after its end


def iso(seconds):
    return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat(
        timespec="milliseconds").replace("+00:00", "Z")


def load_model(model_dir):
    """Load model.joblib + model_meta.json (Contract C)."""
    import joblib
    import sklearn
    model_dir = Path(model_dir)
    meta = json.loads((model_dir / "model_meta.json").read_text(encoding="utf-8"))
    model = joblib.load(model_dir / "model.joblib")
    if meta.get("sklearn_version") and meta["sklearn_version"] != sklearn.__version__:
        print(f"[detector] WARNING: model was saved with scikit-learn {meta['sklearn_version']}, "
              f"this is {sklearn.__version__}. Install contracts/requirements.txt.")
    if meta.get("placeholder"):
        print("[detector] WARNING: this is the placeholder (dummy) model.")
    return model, meta


class Detector:
    """Scores windows. No file or clock access of its own, so live and replay share it.

    The model only scores COMPLETE windows, exactly like the training data.
    (The first version re-scored windows while they were still filling up;
    half-filled windows look like nothing the model was trained on and caused
    most of the false alarms in the first VM test.) A window is complete when
    an event after its end has arrived, or GRACE_SECONDS after its end.
    The canary trip rule does not wait: a canary event alerts at once.
    """

    def __init__(self, model, meta, window_seconds, step_seconds):
        import pandas as pd
        self._pd = pd
        self.model = model
        self.columns = meta["feature_columns"]
        self.threshold = float(meta["threshold"])
        self.canary_rule = bool(meta.get("canary_override", False))
        self.window = window_seconds
        self.step = step_seconds
        self.buffer = []          # recent events
        self.pending = set()      # window starts waiting to be complete
        self.done = set()         # window starts already scored (or alerted)
        self.watermark = 0.0      # newest event time seen
        self.events_seen = 0
        self.windows_scored = 0
        self.alerts = 0
        self.incident = 0
        self.last_alert_window = None
        self.score([{c: 0 for c in self.columns}])   # warm up, so the first real call is fast

    def score(self, feature_rows):
        frame = self._pd.DataFrame(feature_rows, columns=self.columns)
        return self.model.predict_proba(frame)[:, 1]

    def _trim(self):
        """Forget old events, only after every window that needs them was scored."""
        oldest_needed = min(self.pending, default=self.watermark)
        keep_from = min(self.watermark - KEEP_SECONDS, oldest_needed)
        self.buffer = [e for e in self.buffer if parse_ts(e["ts"]) >= keep_from]
        self.done = {st for st in self.done if st >= self.watermark - 60}

    def process(self, new_events, now=None, flush=False):
        """Add new events (may be empty); return an alert dict for every window that alerts.

        Call it regularly even with no new events, so quiet windows still complete.
        `now` is the wall-clock time (None in replay); `flush` scores everything left.
        """
        canary_starts = set()
        if new_events:
            self.events_seen += len(new_events)
            self.buffer.extend(new_events)
            self.watermark = max(self.watermark, max(parse_ts(e["ts"]) for e in new_events))
            touched = set(windows_for(new_events, self.window, self.step))
            self.pending |= touched - self.done
            if self.canary_rule:
                canaries = [e for e in new_events if e.get("is_canary")]
                canary_starts = set(windows_for(canaries, self.window, self.step)) - self.done

        ready = {st for st in self.pending
                 if flush or st + self.window <= self.watermark
                 or (now is not None and now >= st + self.window + GRACE_SECONDS)}
        todo = sorted(ready | (canary_starts & self.pending))
        if not todo:
            self._trim()
            return []
        windows = windows_for(self.buffer, self.window, self.step)
        todo = [(st, windows[st]) for st in todo if st in windows]
        self.pending -= ready
        self.done |= ready
        if not todo:
            self._trim()
            return []
        feats = [extract_features(evs, self.window) for _, evs in todo]
        t0 = time.perf_counter()
        scores = self.score(feats)
        inference_ms = (time.perf_counter() - t0) * 1000.0
        self.windows_scored += len(todo)

        alerts = []
        self._trim()
        for (start, evs), f, s in zip(todo, feats, scores):
            complete = start in ready
            by_model = complete and s >= self.threshold
            by_canary = self.canary_rule and f["n_canary_touched"] > 0
            if not (by_model or by_canary):
                continue
            self.pending.discard(start)
            self.done.add(start)
            new_incident = (self.last_alert_window is None
                            or start - self.last_alert_window > INCIDENT_GAP_SECONDS)
            if new_incident:
                self.incident += 1
            self.last_alert_window = max(start, self.last_alert_window or start)
            self.alerts += 1
            last_event = max(parse_ts(e["ts"]) for e in evs)
            # delay: from the moment the alert became possible (window closed, or
            # the canary event) to the alert being written
            ready_at = start + self.window if complete else last_event
            procs = sorted({f"{e.get('process_name')}:{e['pid']}" for e in evs if e.get("pid") is not None})
            alerts.append({
                "ts": iso(now) if now is not None else None,
                "window_start": format_ts(start),
                "score": round(float(s), 4),
                "threshold": self.threshold,
                "reason": "+".join(n for n, hit in (("model", by_model), ("canary", by_canary)) if hit),
                "complete_window": complete,
                "incident": self.incident,
                "new_incident": new_incident,
                "last_event_ts": format_ts(last_event),
                "delay_ms": round(max(0.0, now - ready_at) * 1000.0, 1) if now is not None else None,
                "inference_ms": round(inference_ms, 2),
                "processes": procs,
                "canaries": sorted({e["path"] for e in evs if e.get("is_canary")}),
                "paths": sorted({e["path"] for e in evs})[:5],
                "features": f,
            })
        return alerts


class Tail:
    """Read new complete lines from a file that another process appends to.
    Survives the file not existing yet, being truncated or being replaced."""

    def __init__(self, path, from_start=False):
        self.path = Path(path)
        self.f = None
        self.inode = None
        self.rest = b""
        self.skip_existing = not from_start

    def _open(self):
        try:
            self.f = open(self.path, "rb")
        except OSError:
            self.f = None
            return
        self.inode = os.fstat(self.f.fileno()).st_ino
        self.rest = b""
        if self.skip_existing:
            self.f.seek(0, os.SEEK_END)
        self.skip_existing = False      # a file that appears later is read from its start

    def read(self):
        if self.f is None:
            self._open()
            if self.f is None:
                return []
        try:
            st = os.stat(self.path)
            if st.st_ino != self.inode or st.st_size < self.f.tell():
                self.f.close()
                self._open()
                if self.f is None:
                    return []
        except OSError:
            pass
        lines = (self.rest + self.f.read()).split(b"\n")
        self.rest = lines.pop()         # incomplete last line waits for the next read
        events = []
        for line in lines:
            if line.strip():
                try:
                    events.append(json.loads(line))
                except ValueError:
                    print("[detector] skipped a malformed event line")
        return events


def announce(alert):
    what = f"score {alert['score']:.3f}"
    if "canary" in alert["reason"]:
        what += f", canary touched: {', '.join(Path(p).name for p in alert['canaries'])}"
    who = f" by {', '.join(alert['processes'])}" if alert["processes"] else ""
    delay = f", {alert['delay_ms']:.0f} ms after the event" if alert["delay_ms"] is not None else ""
    print(f"[ALERT] incident {alert['incident']} window {alert['window_start']} ({what}){who}{delay}",
          flush=True)


def run_hooks(alert, notify, on_alert):
    """Once per incident: desktop notification and/or a containment command."""
    if notify and shutil.which("notify-send"):
        subprocess.Popen(["notify-send", "-u", "critical", "Canary detector: possible ransomware",
                          f"score {alert['score']} ({alert['reason']})"])
    if on_alert:
        try:
            p = subprocess.Popen(on_alert, shell=True, stdin=subprocess.PIPE,
                                 env=dict(os.environ, CANARY_ALERT=json.dumps(alert)))
            p.stdin.write(json.dumps(alert).encode())
            p.stdin.close()
        except OSError as error:
            print(f"[detector] --on-alert command failed: {error}")


def write_status(path, detector, started, meta):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps({
        "ts": iso(time.time()), "started": iso(started), "pid": os.getpid(),
        "events_seen": detector.events_seen, "windows_scored": detector.windows_scored,
        "alerts": detector.alerts, "incidents": detector.incident,
        "threshold": detector.threshold, "canary_rule": detector.canary_rule,
        "model_type": meta.get("model_type"),
    }), encoding="utf-8")
    os.replace(tmp, path)


def status_path_for(alerts_path):
    return Path(alerts_path).with_name("detector_status.json")


def live(args, config, detector, meta):
    alerts_path = Path(args.alerts or config["alerts_path"])
    alerts_path.parent.mkdir(parents=True, exist_ok=True)
    status_path = status_path_for(alerts_path)
    tail = Tail(config["events_path"], from_start=args.from_start)
    started = time.time()
    last_status = 0.0
    stop = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.append(1))
    print(f"[detector] reading {config['events_path']}\n[detector] alerts -> {alerts_path}\n"
          f"[detector] threshold {detector.threshold}, canary rule "
          f"{'on' if detector.canary_rule else 'off'}, polling every {args.poll}s", flush=True)
    with open(alerts_path, "a", encoding="utf-8") as out:
        while not stop:
            tick = time.monotonic()
            events = tail.read()
            for alert in detector.process(events, now=time.time()):
                out.write(json.dumps(alert) + "\n")
                out.flush()
                announce(alert)
                if alert["new_incident"]:
                    run_hooks(alert, args.notify, args.on_alert)
            if time.time() - last_status >= 1.0:
                write_status(status_path, detector, started, meta)
                last_status = time.time()
            time.sleep(max(0.0, args.poll - (time.monotonic() - tick)))
    write_status(status_path, detector, started, meta)
    print(f"[detector] stopped. {detector.events_seen} events, {detector.windows_scored} window "
          f"scores, {detector.alerts} alerts in {detector.incident} incidents.")


def replay(args, config, detector):
    """Score a finished event log in event-time order (no waiting)."""
    with open(args.replay, encoding="utf-8") as f:
        events = sorted((json.loads(line) for line in f if line.strip()), key=lambda e: e["ts"])
    out_path = Path(args.alerts or REPO / "deploy" / "results" / "replay_alerts.jsonl")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    batch, key = [], None
    with open(out_path, "w", encoding="utf-8") as out:
        def flush():
            for alert in detector.process(batch):
                out.write(json.dumps(alert) + "\n")
        for e in events:
            k = int(parse_ts(e["ts"]) / config["step_seconds"])
            if key is not None and k != key:
                flush()
                batch = []
            key = k
            batch.append(e)
        flush()
        for alert in detector.process([], flush=True):
            out.write(json.dumps(alert) + "\n")
    print(f"[detector] replayed {detector.events_seen} events: {detector.alerts} alerting windows "
          f"in {detector.incident} incidents -> {out_path}")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR),
                    help="folder with model.joblib and model_meta.json")
    ap.add_argument("--alerts", help="alerts file (default: alerts_path from data/config.json)")
    ap.add_argument("--poll", type=float, default=0.1,
                    help="seconds between reads of the event log (default 0.1)")
    ap.add_argument("--threshold", type=float, help="override the threshold in model_meta.json")
    ap.add_argument("--no-canary-rule", action="store_true", help="model score only")
    ap.add_argument("--from-start", action="store_true",
                    help="also score events already in the log (default: only new ones)")
    ap.add_argument("--notify", action="store_true", help="desktop notification per incident")
    ap.add_argument("--on-alert", metavar="CMD",
                    help="shell command run once per incident; alert JSON on stdin and in $CANARY_ALERT")
    ap.add_argument("--replay", metavar="EVENTS", help="score an existing events file and exit")
    args = ap.parse_args()

    config = load_config()
    model, meta = load_model(args.model_dir)
    if args.threshold is not None:
        meta["threshold"] = args.threshold
    if args.no_canary_rule:
        meta["canary_override"] = False
    detector = Detector(model, meta, config["window_seconds"], config["step_seconds"])
    if args.replay:
        replay(args, config, detector)
    else:
        live(args, config, detector, meta)


if __name__ == "__main__":
    main()
