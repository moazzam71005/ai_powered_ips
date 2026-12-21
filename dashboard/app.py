"""The dashboard web server.

    python -m dashboard.app                     # real engine, reads data/
    python -m dashboard.app --data data/fake    # with dashboard/fake_engine.py

Then open http://127.0.0.1:5000. It only listens on this computer by default,
because anyone who can open it can unblock an attacker.
"""
import argparse
import json
import os
import threading
import time

from flask import Flask, jsonify, request, send_from_directory

from .state import State, Tail, make_command

HERE = os.path.dirname(os.path.abspath(__file__))
READ_EVERY = 0.25


def create_app(data):
    app = Flask(__name__, static_folder=os.path.join(HERE, "static"), static_url_path="/static")
    events_path = os.path.join(data, "events.jsonl")
    commands_path = os.path.join(data, "commands.jsonl")
    lock = threading.Lock()
    shared = {"state": State()}
    tail = Tail(events_path)

    def refresh():
        events, restarted = tail.read()
        with lock:
            if restarted:
                shared["state"] = State()
            for event in events:
                shared["state"].apply(event)

    def follow():
        while True:
            try:
                refresh()
            except OSError as error:   # e.g. no permission; keep trying
                print("cannot read events:", error)
            time.sleep(READ_EVERY)

    refresh()
    threading.Thread(target=follow, daemon=True).start()

    @app.get("/")
    def index():
        return send_from_directory(os.path.join(HERE, "static"), "index.html")

    @app.get("/api/state")
    def state():
        with lock:
            snapshot = shared["state"].snapshot(time.time())
        snapshot["events_file"] = events_path
        return jsonify(snapshot)

    @app.post("/api/command")
    def command():
        try:
            line = make_command(request.get_json(silent=True))
        except ValueError as error:
            return jsonify(ok=False, error=str(error)), 400
        try:
            os.makedirs(data, exist_ok=True)
            with open(commands_path, "a", encoding="utf-8") as file:
                file.write(json.dumps(line) + "\n")
        except OSError as error:
            # The engine runs as root, so the file may be root's. See dashboard/README.md.
            return jsonify(ok=False, error=f"cannot write {commands_path}: {error.strerror}"), 500
        return jsonify(ok=True, sent=line)

    app.config["DATA"] = data
    return app


def main():
    parser = argparse.ArgumentParser(description="AI-powered IPS dashboard")
    parser.add_argument("--data", default="data", help="folder with events.jsonl and commands.jsonl")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    args = parser.parse_args()
    print(f"Reading {os.path.join(args.data, 'events.jsonl')}")
    print(f"Open http://{args.host}:{args.port}")
    create_app(args.data).run(host=args.host, port=args.port, threaded=True)


if __name__ == "__main__":
    main()
