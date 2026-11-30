import ast
import re
import subprocess
from pathlib import Path

AUDIT_KEY = "file_lab"
MATCH_TOLERANCE_SECONDS = 3.0


# Matches the timestamp and serial number in an audit event.
# Example: msg=audit(1793650000.123:456)
HEADER_PATTERN = re.compile(
    r"msg=audit\((\d+(?:\.\d+)?):(\d+)\)"
)


# Patterns for extracting fields from audit records.
FIELD_PATTERNS = {
    "pid": re.compile(r"\bpid=(\d+)"),
    "process_name": re.compile(
        r'\bcomm=("(?:\\.|[^"])*"|\S+)'
    ),
    "exe": re.compile(
        r'\bexe=("(?:\\.|[^"])*"|\S+)'
    ),
    "name": re.compile(
        r'\bname=("(?:\\.|[^"])*"|\S+)'
    ),
}


def extract_field(pattern, text):
    """Extracts the first matching field from an audit record."""

    match = pattern.search(text)

    if not match:
        return None

    value = match.group(1)

    # Decode quoted values, including escaped characters.
    if value.startswith('"'):
        try:
            value = ast.literal_eval(value)
        except (ValueError, SyntaxError):
            value = value.strip('"')

    return value


def read_audit_events(start=None):
    """
    Reads audit records using ausearch and groups records
    by their timestamp and serial number.

    start: optional ausearch -ts value, e.g. "recent" (last 10 minutes).
    Reading only recent records keeps each lookup fast as the log grows.
    """

    command = ["ausearch", "-k", AUDIT_KEY, "--raw"]
    if start:
        command += ["-ts", start]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=False
    )

    # ausearch exits with 1 when nothing matches; that is not an error.
    if result.returncode != 0 and "no matches" in (result.stderr + result.stdout).lower():
        return []

    if result.returncode != 0:
        raise RuntimeError(
            f"Couldn't read audit records: {result.stderr.strip()}"
        )

    events = {}

    for line in result.stdout.splitlines():

        # Extract the audit event ID.
        header = HEADER_PATTERN.search(line)

        if not header:
            continue

        timestamp = float(header.group(1))
        serial = header.group(2)

        event_id = (timestamp, serial)

        # Create a new event if it has not been seen before.
        if event_id not in events:
            events[event_id] = {
                "timestamp": timestamp,
                "serial": serial,
                "pid": None,
                "process_name": None,
                "exe": None,
                "paths": []
            }

        event = events[event_id]

        # Extract process information from SYSCALL records.
        if line.startswith("type=SYSCALL"):

            event["pid"] = extract_field(
                FIELD_PATTERNS["pid"], line
            )

            event["process_name"] = extract_field(
                FIELD_PATTERNS["process_name"], line
            )

            event["exe"] = extract_field(
                FIELD_PATTERNS["exe"], line
            )

        # Extract filenames from PATH records.
        elif line.startswith("type=PATH"):

            name = extract_field(
                FIELD_PATTERNS["name"], line
            )

            if name and name not in event["paths"]:
                event["paths"].append(name)

    return list(events.values())


def find_process_for_path(path, event_timestamp):
    """
    Finds the closest audit event matching a watchdog file event.
    Returns process information or None if no match is found.
    """
    return match_process(read_audit_events(start="recent"), path, event_timestamp)


def match_process(audit_events, path, event_timestamp):
    """Same as find_process_for_path, but searches an already-read list."""

    target_path = str(Path(path).resolve())

    matches = []

    for event in audit_events:

        # Check whether the audit event contains this file path.
        matching_path = False

        for audit_path in event["paths"]:
            if str(Path(audit_path).resolve()) == target_path:
                matching_path = True
                break

        if not matching_path:
            continue

        # A PID is required for a useful process match.
        if event["pid"] is None:
            continue

        # Calculate the difference between timestamps.
        difference = abs(
            event["timestamp"] - event_timestamp
        )

        if difference <= MATCH_TOLERANCE_SECONDS:
            matches.append((difference, event))

    if not matches:
        return None

    # Select the closest timestamp match.
    matches.sort(key=lambda item: item[0])

    best_match = matches[0][1]

    return {
        "pid": int(best_match["pid"]),
        "process_name": best_match["process_name"],
        "exe": best_match["exe"]
    }


if __name__ == "__main__":

    print("Reading audit events...")

    try:
        events = read_audit_events()

        events_with_paths = [
            event for event in events if event["paths"]
        ]

        print(f"Total audit events: {len(events)}")
        print(f"Events containing paths: {len(events_with_paths)}")

        print("\nSample events:")

        for event in events_with_paths[:5]:
            print(event)

    except (OSError, RuntimeError) as error:
        print(f"Audit reader error: {error}")


# ---------------------------------------------------------------------------
# Incremental reader (Nov 2026). `ausearch -ts recent` re-reads the last ten
# minutes of audit records on every call, so during a long test each lookup
# got slower and the monitor fell tens of seconds behind. AuditTail reads only
# the new lines of audit.log (the same raw format `ausearch --raw` prints)
# and keeps the last few seconds of matching events indexed by path.

AUDIT_LOG = "/var/log/audit/audit.log"
KEY_PATTERN = re.compile(r'\bkey=("(?:\\.|[^"])*"|\S+)')
CWD_PATTERN = re.compile(r'\bcwd=("(?:\\.|[^"])*"|\S+)')


class AuditTail:
    """Follow audit.log and index recent file_lab events by absolute path."""

    def __init__(self, path=AUDIT_LOG, keep_seconds=30.0):
        self.path = Path(path)
        self.keep = keep_seconds
        self.f = open(self.path, "rb")          # raises PermissionError without root
        self.f.seek(0, 2)                       # only events from now on
        self.inode = self.path.stat().st_ino
        self.rest = b""
        self.open_events = {}                   # serial -> partial event
        self.by_path = {}                       # absolute path -> [(timestamp, info)]
        self.newest = 0.0

    def _reopen_if_rotated(self):
        try:
            st = self.path.stat()
        except OSError:
            return
        if st.st_ino != self.inode or st.st_size < self.f.tell():
            self.f.close()
            self.f = open(self.path, "rb")
            self.inode = st.st_ino
            self.rest = b""

    def poll(self):
        """Read whatever was appended since the last call (cheap when idle)."""
        self._reopen_if_rotated()
        lines = (self.rest + self.f.read()).split(b"\n")
        self.rest = lines.pop()
        for raw in lines:
            line = raw.decode("utf-8", "replace")
            header = HEADER_PATTERN.search(line)
            if not header:
                continue
            ts, serial = float(header.group(1)), header.group(2)
            self.newest = max(self.newest, ts)
            ev = self.open_events.setdefault(serial, {
                "timestamp": ts, "pid": None, "process_name": None, "exe": None,
                "key": None, "cwd": None})
            if line.startswith("type=SYSCALL"):
                ev["pid"] = extract_field(FIELD_PATTERNS["pid"], line)
                ev["process_name"] = extract_field(FIELD_PATTERNS["process_name"], line)
                ev["exe"] = extract_field(FIELD_PATTERNS["exe"], line)
                ev["key"] = extract_field(KEY_PATTERN, line)
            elif line.startswith("type=CWD"):
                ev["cwd"] = extract_field(CWD_PATTERN, line)
            elif line.startswith("type=PATH"):
                # SYSCALL and CWD come before PATH, so the path can be indexed now
                name = extract_field(FIELD_PATTERNS["name"], line)
                if name and ev["key"] == AUDIT_KEY and ev["pid"] is not None:
                    self._index(ev, name)
        # forget events that have had time to finish
        for serial in [s for s, e in self.open_events.items() if self.newest - e["timestamp"] > 2.0]:
            del self.open_events[serial]
        self._prune()

    def _index(self, ev, name):
        p = Path(name)
        if not p.is_absolute() and ev["cwd"]:
            p = Path(ev["cwd"]) / p
        info = {"pid": int(ev["pid"]), "process_name": ev["process_name"], "exe": ev["exe"]}
        self.by_path.setdefault(str(p.resolve()), []).append((ev["timestamp"], info))

    def _prune(self):
        if self.newest - getattr(self, "_pruned_at", 0.0) < 1.0:
            return                      # at most once a second of audit time
        self._pruned_at = self.newest
        cutoff = self.newest - self.keep
        for path in list(self.by_path):
            hits = [h for h in self.by_path[path] if h[0] >= cutoff]
            if hits:
                self.by_path[path] = hits
            else:
                del self.by_path[path]

    def find(self, path, event_timestamp):
        """Closest matching event for `path` within MATCH_TOLERANCE_SECONDS, or None."""
        hits = self.by_path.get(str(Path(path).resolve()), [])
        best = min(hits, key=lambda h: abs(h[0] - event_timestamp), default=None)
        if best and abs(best[0] - event_timestamp) <= MATCH_TOLERANCE_SECONDS:
            return best[1]
        return None
