"""Story 10: final held-out attack simulation.

Written separately from data/attack_script.py (Story 5) and shares no code with
it, so the final test measures the detector on behaviour it was not trained on:
different file types and sizes, different folder layout, different renaming,
different pacing and different orderings of the same basic operations.

SAFETY - this is a lab simulation, not ransomware:
  - It only changes files it created itself, inside
    <watch_root>/heldout_run/<scenario>/<run_id>/. Every write, rename and
    delete goes through Sandbox, which refuses any path outside that folder.
  - "Encrypting" a file means overwriting it with random bytes. There is no
    key and nothing to recover.
  - Two scenarios also touch the configured canary files. Their original
    bytes are kept in memory and written back before the run ends, so
    `place_canaries.py --check` still passes. (If the script is killed
    mid-run, `python data/place_canaries.py --reset` recreates them.)

Each run appends one line (label 1) to the run manifest (Contract D).

Usage (monitor running; from the repo root):
    python deploy/heldout_attack.py                    # every scenario once
    python deploy/heldout_attack.py --scenario slow_drip --scenario head_only
    python deploy/heldout_attack.py --list
"""
import argparse
import gzip
import io
import json
import os
import random
import sys
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "data"))

from config_paths import load_config   # noqa: E402

CONFIG = load_config()
BASE_DIR = Path(CONFIG["watch_root"]) / "heldout_run"
MANIFEST_PATH = Path(CONFIG["manifest_path"])
QUIET_AFTER_SETUP = 2.0     # must exceed window_seconds so setup and attack never share a window
TAG = ".hx-sim"             # marker suffix; deliberately not the one used in training

TEXT_TYPES = [".txt", ".html", ".xml", ".tsv", ".ini", ".eml", ".yaml", ".rtf"]
PACKED_TYPES = [".zip", ".gz", ".odt", ".epub"]
FOLDERS = ["Finance/2025", "Finance/2026", "HR/reviews", "Projects/alpha", "Projects/beta/drafts",
           "Shared/scans", "Mail"]
WORDS = ("invoice quarter review budget meeting client draft summary contract schedule "
         "report total approved pending notes update figures forecast staff project").split()


def now_ts():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Sandbox:
    """The only way this script changes victim files. Rejects paths outside the run folder."""

    def __init__(self, root):
        self.root = Path(root).resolve()

    def own(self, path):
        path = Path(path).resolve()
        if self.root not in path.parents:
            raise RuntimeError(f"refusing to touch a file outside this run: {path}")
        return path

    def scramble(self, path, head=None):
        """Overwrite with random bytes: the whole file, or only the first `head` bytes."""
        path = self.own(path)
        size = path.stat().st_size
        if head:
            with open(path, "r+b") as f:
                f.write(os.urandom(min(head, size)))
        else:
            path.write_bytes(os.urandom(max(size, 512)))

    def write(self, path, data):
        self.own(path).write_bytes(data)

    def move(self, path, new_path):
        self.own(path).rename(self.own(new_path))
        return Path(new_path)

    def remove(self, path):
        self.own(path).unlink()


class CanaryTouch:
    """Overwrite configured canary files and put the original bytes back afterwards."""

    def __init__(self, enabled=True):
        self.paths = [Path(p) for p in CONFIG["canary_paths"] if Path(p).is_file()] if enabled else []
        self.saved = {}

    def hit(self, path):
        if path not in self.saved:
            self.saved[path] = path.read_bytes()
        path.write_bytes(os.urandom(len(self.saved[path])))

    def restore(self):
        for path, data in self.saved.items():
            path.write_bytes(data)
        self.saved = {}


def make_victims(folder, count, rng):
    """Setup, not part of the attack: the 'user files' that already exist."""
    paths = []
    for _ in range(count):
        ext = rng.choice(TEXT_TYPES + PACKED_TYPES)
        text = "\n".join(" ".join(rng.choices(WORDS, k=rng.randint(6, 14)))
                         for _ in range(rng.randint(30, 1500))).encode()
        if ext in (".zip", ".odt", ".epub"):
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr("content.xml", text)
            data = buf.getvalue()
        elif ext == ".gz":
            data = gzip.compress(text)
        else:
            data = text
        path = folder / rng.choice(FOLDERS) / f"{rng.choice(WORDS)}_{uuid.uuid4().hex[:6]}{ext}"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        paths.append(path)
    return paths


def wait(rng, low, high):
    time.sleep(rng.uniform(low, high))


# ---- scenarios: fn(sandbox, files, rng, canaries) --------------------------------

def overwrite_then_tag(box, files, rng, canaries):
    """Fast: each file is overwritten and immediately renamed, one after another."""
    for p in files:
        box.scramble(p)
        box.move(p, p.with_name(p.name + TAG))
        wait(rng, 0.01, 0.04)


def copy_out_remove(box, files, rng, canaries):
    """Writes a scrambled copy next to each file, then deletes the original."""
    for p in files:
        box.write(p.with_name(p.stem + "_" + uuid.uuid4().hex[:4] + TAG), os.urandom(p.stat().st_size))
        box.remove(p)
        wait(rng, 0.02, 0.08)


def rename_wave(box, files, rng, canaries):
    """Renames everything to a random extension first; overwrites in a second pass."""
    ext = "." + uuid.uuid4().hex[:5]
    moved = []
    for p in files:
        moved.append(box.move(p, p.with_suffix(ext)))
        wait(rng, 0.005, 0.03)
    wait(rng, 0.3, 0.8)
    for p in moved:
        box.scramble(p)
        wait(rng, 0.01, 0.05)


def head_only(box, files, rng, canaries):
    """Overwrites only the first 4 KB of each file; names stay the same."""
    for p in files:
        box.scramble(p, head=4096)
        wait(rng, 0.03, 0.12)


def slow_drip(box, files, rng, canaries):
    """Human speed: one file every 1-2.5 seconds."""
    for p in files[:12]:
        box.scramble(p)
        box.move(p, p.with_name(p.name + TAG))
        wait(rng, 1.0, 2.5)


def burst_pause(box, files, rng, canaries):
    """Short bursts of 5 files separated by quiet gaps."""
    for i, p in enumerate(files):
        box.scramble(p)
        box.move(p, p.with_name(p.name + TAG))
        if i % 5 == 4:
            wait(rng, 1.5, 3.0)
        else:
            wait(rng, 0.01, 0.03)


def tree_walk(box, files, rng, canaries):
    """Folder by folder: drops a note, processes the folder, and hits the canaries half-way."""
    folders = sorted({p.parent for p in files})
    for n, folder in enumerate(folders):
        box.write(folder / "HOW_TO_RESTORE.sim.txt", b"Simulated ransom note. Lab test only.\n")
        for p in [f for f in files if f.parent == folder]:
            box.scramble(p)
            box.move(p, p.with_name(p.name + TAG))
            wait(rng, 0.02, 0.06)
        if n == len(folders) // 2:
            for c in canaries.paths:
                canaries.hit(c)
                wait(rng, 0.02, 0.06)


def canary_probe(box, files, rng, canaries):
    """Touches only the canaries, slowly. Tests the canary rule without any burst."""
    for c in canaries.paths:
        canaries.hit(c)
        wait(rng, 0.8, 1.6)


# name: (file-count range, function)
SCENARIOS = {
    "overwrite_then_tag": ((25, 45), overwrite_then_tag),
    "copy_out_remove":    ((15, 30), copy_out_remove),
    "rename_wave":        ((20, 40), rename_wave),
    "head_only":          ((20, 40), head_only),
    "slow_drip":          ((12, 12), slow_drip),
    "burst_pause":        ((20, 30), burst_pause),
    "tree_walk":          ((25, 40), tree_walk),
    "canary_probe":       ((0, 0),   canary_probe),
}
USES_CANARIES = {"tree_walk", "canary_probe"}


def run_scenario(name, rng=None, touch_canaries=True):
    """Run one scenario and append its manifest line. Returns the manifest record,
    or None if the scenario was skipped."""
    rng = rng or random.Random()
    (low, high), action = SCENARIOS[name]
    canaries = CanaryTouch(enabled=touch_canaries and name in USES_CANARIES)
    if name == "canary_probe" and not canaries.paths:
        print(f"Skipping {name}: no canary files found (run data/place_canaries.py) or --no-canaries.")
        return None
    run_id = f"heldout_{name}_{uuid.uuid4().hex[:10]}"
    folder = BASE_DIR / name / run_id
    folder.mkdir(parents=True, exist_ok=True)
    box = Sandbox(folder)

    files = make_victims(folder, rng.randint(low, high), rng)   # unlabelled setup
    time.sleep(QUIET_AFTER_SETUP)

    print(f"\nStarting held-out attack: {name}\nRun ID: {run_id}  files: {len(files)}")
    start_ts = now_ts()
    try:
        action(box, files, rng, canaries)
    finally:
        canaries_hit = len(canaries.saved)
        canaries.restore()          # inside the labelled run, so it is not scored as normal activity
        end_ts = now_ts()
    record = {"run_id": run_id, "script": "heldout_attack", "label": 1,
              "start_ts": start_ts, "end_ts": end_ts, "pattern": name,
              "params": {"files": len(files), "canaries_touched": canaries_hit}}
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    with MANIFEST_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    print(f"Completed held-out attack: {name}")
    return record


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--scenario", action="append", choices=list(SCENARIOS),
                    help="run only this scenario (repeatable); default: all")
    ap.add_argument("--rounds", type=int, default=1)
    ap.add_argument("--gap", type=float, default=3.0, help="quiet seconds between runs")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--no-canaries", action="store_true", help="never touch the canary files")
    ap.add_argument("--list", action="store_true", help="list scenarios and exit")
    args = ap.parse_args()
    if args.list:
        for name, (_, fn) in SCENARIOS.items():
            print(f"{name:20} {fn.__doc__.strip()}")
        return
    if args.gap <= CONFIG["window_seconds"]:
        ap.error("--gap must be larger than window_seconds")
    rng = random.Random(args.seed)
    for _ in range(args.rounds):
        for name in args.scenario or SCENARIOS:
            run_scenario(name, rng, touch_canaries=not args.no_canaries)
            time.sleep(args.gap)
    print("\nHeld-out attack runs completed.")


if __name__ == "__main__":
    main()
