"""Dashboard logic. No root, no network, runs on Windows too."""
import json

import pytest

from dashboard.state import State, Tail, make_command

ATTACKER, USER = "10.0.1.10", "10.0.1.20"


def stats(time, dropped=0, blocked=None, pps=100.0):
    return {"time": time, "type": "stats", "mode": "block", "pps": pps, "bps": 8000,
            "active_sources": 2, "dropped_total": dropped, "blocked": blocked or {}}


def test_block_shows_details_and_time_after_alert():
    state = State()
    state.apply(stats(100))
    state.apply({"time": 100.5, "type": "alert", "src": ATTACKER, "label": "portscan",
                 "confidence": 0.9, "reasons": ["unique_ports"]})
    state.apply({"time": 101.0, "type": "block", "src": ATTACKER, "label": "portscan",
                 "confidence": 0.95, "reasons": ["unique_ports"], "seconds": 60})
    state.apply(stats(102, dropped=500, blocked={ATTACKER: 59.0}))
    snap = state.snapshot(102.5)
    assert snap["online"]
    assert snap["blocked"] == [{"src": ATTACKER, "remaining": 59.0, "seconds": 60,
                                "label": "portscan", "confidence": 0.95,
                                "reasons": ["unique_ports"], "since": 101.0}]
    assert snap["timeline"][0]["type"] == "block"
    assert snap["timeline"][0]["after_alert"] == 0.5
    assert snap["totals"] == {"alerts": 1, "blocks": 1, "errors": 0, "by_label": {"portscan": 1}}
    assert snap["history"][-1]["dropped_ps"] == 250.0   # 500 drops over 2 s


def test_engine_counts_as_offline_when_stats_stop():
    state = State()
    state.apply(stats(100))
    assert state.snapshot(101)["online"]
    assert not state.snapshot(110)["online"]
    assert not State().snapshot(0)["online"]


def test_unblock_removes_source_and_stats_are_the_truth():
    state = State()
    state.apply({"time": 1, "type": "block", "src": ATTACKER, "label": "synflood", "seconds": 60})
    state.apply({"time": 2, "type": "unblock", "src": ATTACKER, "reason": "manual"})
    state.apply(stats(3))
    assert state.snapshot(3)["blocked"] == []
    assert [e["type"] for e in state.snapshot(3)["timeline"]] == ["unblock", "block"]


def test_fake_flag_and_mode():
    state = State()
    state.apply({"time": 1, "type": "mode", "mode": "detect", "fake": True})
    assert state.snapshot(1)["mode"] == "detect" and state.snapshot(1)["fake"]


def test_page_starts_fresh_when_the_ips_starts_again():
    state = State()
    state.apply({"time": 1, "type": "block", "src": ATTACKER, "label": "synflood", "seconds": 60})
    state.apply(stats(2, blocked={ATTACKER: 59.0}))
    state.apply({"time": 500, "type": "mode", "mode": "detect", "started": True})
    snap = state.snapshot(500)
    assert snap["mode"] == "detect" and snap["blocked"] == [] and snap["history"] == []
    assert snap["totals"]["blocks"] == 0
    assert [e["type"] for e in snap["timeline"]] == ["mode"]
    state.apply({"time": 501, "type": "mode", "mode": "block"})   # the switch keeps everything
    assert len(state.snapshot(501)["timeline"]) == 2


def test_time_in_detect_mode_does_not_count_as_delay():
    state = State()
    state.apply({"time": 1, "type": "alert", "src": ATTACKER, "label": "portscan"})
    state.apply({"time": 10, "type": "mode", "mode": "block"})
    state.apply({"time": 12, "type": "alert", "src": ATTACKER, "label": "synflood"})
    state.apply({"time": 12.5, "type": "block", "src": ATTACKER, "label": "synflood", "seconds": 60})
    assert state.snapshot(13)["timeline"][0]["after_alert"] == 0.5


def test_every_model_feature_has_words_on_the_page():
    from pathlib import Path
    from ips.features import FEATURES
    script = (Path(__file__).parents[1] / "dashboard/static/app.js").read_text(encoding="utf-8")
    words = script.split("const REASONS = {")[1].split("};")[0]
    assert [name for name in FEATURES if f"  {name}:" not in words] == []


def test_tail_reads_only_complete_lines_and_notices_a_cleared_file(tmp_path):
    path = tmp_path / "events.jsonl"
    tail = Tail(str(path))
    assert tail.read() == ([], False)
    path.write_text(json.dumps(stats(1)) + "\nnot json\n" + '{"type": "al')
    events, restarted = tail.read()
    assert [e["time"] for e in events] == [1] and not restarted
    with open(path, "a") as file:
        file.write('ert", "time": 2}\n')
    assert tail.read()[0] == [{"type": "alert", "time": 2}]
    path.write_text("")
    assert tail.read() == ([], True)


@pytest.mark.parametrize("body, expected", [
    ({"cmd": "mode", "mode": "detect"}, {"cmd": "mode", "mode": "detect"}),
    ({"cmd": "unblock", "src": " 10.0.1.10 "}, {"cmd": "unblock", "src": "10.0.1.10"}),
    ({"cmd": "block", "src": "10.0.1.10", "extra": 1}, {"cmd": "block", "src": "10.0.1.10"}),
])
def test_good_commands(body, expected):
    assert make_command(body) == expected


@pytest.mark.parametrize("body", [
    None, [], {"cmd": "mode", "mode": "off"}, {"cmd": "block", "src": "10.0.1"},
    {"cmd": "block", "src": "10.0.1.10; rm -rf /"}, {"cmd": "shutdown"},
])
def test_bad_commands(body):
    with pytest.raises(ValueError):
        make_command(body)


def test_api_writes_commands_the_engine_can_read(tmp_path):
    pytest.importorskip("flask")
    from dashboard.app import create_app
    from ips.events import CommandReader
    (tmp_path / "events.jsonl").write_text(json.dumps(stats(1)) + "\n")
    reader = CommandReader(str(tmp_path / "commands.jsonl"))
    client = create_app(str(tmp_path)).test_client()
    assert client.get("/api/state").get_json()["current"]["pps"] == 100.0
    assert client.post("/api/command", json={"cmd": "unblock", "src": ATTACKER}).status_code == 200
    assert client.post("/api/command", json={"cmd": "nope"}).status_code == 400
    assert reader.read() == [{"cmd": "unblock", "src": ATTACKER}]


def test_fake_engine_scenario_blocks_attackers_but_not_users(tmp_path):
    """Runs the simulated scenario faster than real time through the real Engine."""
    from dashboard import fake_engine as fake
    from ips.engine import Config, Engine
    from ips.main import Runner
    from ips.events import CommandReader

    events_path = tmp_path / "events.jsonl"
    events = fake.FakeEvents(str(events_path))
    clock = [1000.0]
    firewall = fake.FakeFirewall(clock=lambda: clock[0])
    detector = fake.ScriptDetector({})
    engine = Engine(detector, firewall, events, Config(block_seconds=30))
    runner = Runner(engine, CommandReader(str(tmp_path / "commands.jsonl")))
    traffic = fake.Traffic(engine, firewall, detector)
    start = clock[0]
    while clock[0] - start < fake.CYCLE:
        traffic.tick(clock[0], clock[0] - start)
        runner.periodic(clock[0])
        clock[0] += fake.TICK
    events.file.close()
    lines = [json.loads(l) for l in events_path.read_text().splitlines()]
    blocks = [e for e in lines if e["type"] == "block"]
    assert {(e["src"], e["label"]) for e in blocks} == {("10.0.1.10", "portscan"), ("10.0.1.66", "synflood")}
    assert all(e["fake"] for e in lines)
    assert not any(e.get("src") in fake.USERS for e in lines if e["type"] in ("alert", "block"))
    assert firewall.drops > 1000
