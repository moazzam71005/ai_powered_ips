"""The two files shared with the dashboard, one JSON object per line."""
import json
import os
import sys


class EventLog:
    """Writes data/events.jsonl."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.file = open(path, "a", buffering=1, encoding="utf-8")

    def write(self, time, type, **fields):
        self.file.write(json.dumps({"time": round(time, 3), "type": type, **fields}) + "\n")
        if type != "stats":
            print(type.upper(), fields, file=sys.stderr, flush=True)


class CommandReader:
    """Reads new lines from data/commands.jsonl, ignoring ones from before startup."""

    def __init__(self, path):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        open(path, "a").close()
        self.position = os.path.getsize(path)

    def read(self):
        try:
            size = os.path.getsize(self.path)
            if size < self.position:   # the file was cleared
                self.position = 0
            if size == self.position:
                return []
            with open(self.path, "rb") as file:
                file.seek(self.position)
                data = file.read()
        except FileNotFoundError:
            self.position = 0
            return []
        complete = data[:data.rfind(b"\n") + 1]   # leave a half-written line for next time
        self.position += len(complete)
        commands = []
        for line in complete.splitlines():
            try:
                command = json.loads(line)
            except ValueError:
                command = None
            commands.append(command if isinstance(command, dict) else {"cmd": "invalid"})
        return commands
