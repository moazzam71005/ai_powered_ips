"""Turns the engine's event stream into what the dashboard shows.

Pure logic, no Flask and no files, so it can be tested on any machine.
"""
import ipaddress
import json
import os
from collections import Counter, deque

HISTORY_SECONDS = 120   # length of the traffic chart
TIMELINE_LENGTH = 100   # events kept in the list on screen
OFFLINE_AFTER = 3.0     # seconds without a stats event before the engine counts as down


class State:
    def __init__(self):
        self.history = deque(maxlen=HISTORY_SECONDS)
        self.timeline = deque(maxlen=TIMELINE_LENGTH)
        self.last_stats = None
        self.mode = None
        self.fake = False
        self.block_details = {}   # src -> the block event that blocked it
        self.first_alert = {}     # src -> time of the first alert in the current incident
        self.totals = Counter()
        self.labels = Counter()   # blocks per attack type
        self.previous_dropped = None

    def apply(self, event):
        kind = event.get("type")
        now = event.get("time", 0)
        if event.get("started"):   # a new run: the file still holds the earlier ones
            self.__init__()
        self.fake = self.fake or bool(event.get("fake"))
        if kind == "stats":
            self._stats(event, now)
            return
        if kind == "mode":
            self.mode = event.get("mode", self.mode)
            self.first_alert.clear()   # time spent in detect-only mode is not a delay
        elif kind == "alert":
            self.totals["alerts"] += 1
            self.first_alert.setdefault(event.get("src"), now)
        elif kind == "block":
            self.totals["blocks"] += 1
            self.labels[event.get("label", "unknown")] += 1
            src = event.get("src")
            started = self.first_alert.pop(src, None)
            # How long the IPS watched the attack before cutting it off.
            event = {**event, "after_alert": round(now - started, 2) if started else None}
            self.block_details[src] = event
        elif kind == "unblock":
            self.block_details.pop(event.get("src"), None)
        elif kind == "error":
            self.totals["errors"] += 1
        self.timeline.appendleft(event)

    def _stats(self, event, now):
        dropped = event.get("dropped_total", 0)
        new_drops = 0 if self.previous_dropped is None else max(dropped - self.previous_dropped, 0)
        self.previous_dropped = dropped
        if self.last_stats:
            elapsed = max(now - self.last_stats["time"], 0.001)
            new_drops = new_drops / elapsed
        self.history.append({"time": now, "pps": event.get("pps", 0), "bps": event.get("bps", 0),
                             "dropped_ps": round(new_drops, 1),
                             "active": event.get("active_sources", 0)})
        self.last_stats = event
        self.mode = event.get("mode", self.mode)
        # Forget alerts for sources that went quiet without being blocked.
        self.first_alert = {s: t for s, t in self.first_alert.items() if now - t < 30}

    def snapshot(self, now):
        stats = self.last_stats or {}
        blocked = []
        for src, remaining in sorted((stats.get("blocked") or {}).items()):
            details = self.block_details.get(src, {})
            blocked.append({"src": src, "remaining": remaining,
                            "seconds": details.get("seconds"),
                            "label": details.get("label", "unknown"),
                            "confidence": details.get("confidence"),
                            "reasons": details.get("reasons", []),
                            "since": details.get("time")})
        return {
            "now": now,
            "online": bool(stats) and now - stats["time"] < OFFLINE_AFTER,
            "fake": self.fake,
            "mode": self.mode,
            "current": {k: stats.get(k, 0) for k in ("pps", "bps", "active_sources", "dropped_total")},
            "history": list(self.history),
            "blocked": blocked,
            "timeline": list(self.timeline),
            "totals": {"alerts": self.totals["alerts"], "blocks": self.totals["blocks"],
                       "errors": self.totals["errors"], "by_label": dict(self.labels)},
        }


class Tail:
    """Reads the new complete lines of a JSON-lines file that another program appends to."""

    def __init__(self, path):
        self.path = path
        self.position = 0

    def read(self):
        """Returns (events, restarted). restarted is True when the file was cleared."""
        restarted = False
        try:
            size = os.path.getsize(self.path)
            if size < self.position:
                self.position, restarted = 0, True
            if size == self.position:
                return [], restarted
            with open(self.path, "rb") as file:
                file.seek(self.position)
                data = file.read()
        except FileNotFoundError:
            return [], self.position > 0
        complete = data[:data.rfind(b"\n") + 1]   # leave a half-written line for next time
        self.position += len(complete)
        events = []
        for line in complete.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict) and "type" in event:
                events.append(event)
        return events, restarted


def make_command(body):
    """Checks a command from the browser and returns the exact line the engine will read.

    Raises ValueError with a message the user can understand.
    """
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    name = body.get("cmd")
    if name == "mode":
        if body.get("mode") not in ("block", "detect"):
            raise ValueError("mode must be 'block' or 'detect'")
        return {"cmd": "mode", "mode": body["mode"]}
    if name in ("block", "unblock"):
        try:
            src = str(ipaddress.IPv4Address(str(body.get("src", "")).strip()))
        except ValueError:
            raise ValueError("not a valid IPv4 address") from None
        return {"cmd": name, "src": src}
    raise ValueError("unknown command")
