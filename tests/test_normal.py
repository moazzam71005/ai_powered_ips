"""The normal-traffic generators, run against the lab servers on 127.0.0.1. No root needed."""
import os
import socket
import subprocess
import sys
from types import SimpleNamespace

import pytest

from attacks import normal
from lab.services import ssh, udp, web

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def servers():
    started = SimpleNamespace(web=web.start("127.0.0.1", 0), udp=udp.start("127.0.0.1", 0),
                              ssh=ssh.start("127.0.0.1", 0, fail_delay=0.0))
    yield started
    for service in (started.web, started.udp, started.ssh):
        service.stop()


def go(servers, name, duration, **options):
    options.setdefault("think_scale", 0.05)
    return normal.run_activity(name, duration, "127.0.0.1", servers.web.port,
                               udp_port=servers.udp.port, ssh_port=servers.ssh.port, **options)


def page_loads(servers):
    return sum(1 for path in servers.web.requests if path.startswith("/page/"))


def test_browse_loads_pages_and_their_assets(servers):
    result = go(servers, "browse", 2, seed=1)
    assert result["errors"] == 0 and result["requests"] >= 4
    assert any(path.startswith("/static/") for path in servers.web.requests)
    assert result["activity"] == "browse"


def test_fast_clicks_load_far_more_pages_than_browsing(servers):
    go(servers, "browse", 2, seed=1, think_scale=1.0)
    slow = page_loads(servers)
    go(servers, "fast_clicks", 2, seed=1, think_scale=1.0)
    fast = page_loads(servers) - slow
    assert slow <= 2 and fast >= 5


def test_download_moves_a_lot_of_bytes(servers, monkeypatch):
    monkeypatch.setattr(normal, "DOWNLOAD_MB", (1, 1))
    monkeypatch.setattr(normal, "DOWNLOAD_RATE_MB", (1000, 1000))
    result = go(servers, "download", 1.5)
    assert result["bytes"] >= 3 * 1024 * 1024 and result["errors"] == 0


def test_download_is_paced_like_a_real_one(servers, monkeypatch):
    """Unpaced, a download over the lab's virtual cables would run at gigabytes per second."""
    monkeypatch.setattr(normal, "DOWNLOAD_MB", (1, 1))
    monkeypatch.setattr(normal, "DOWNLOAD_RATE_MB", (2, 2))
    result = go(servers, "download", 1.5)
    assert 1 * 1024 * 1024 <= result["bytes"] <= 4 * 1024 * 1024


def test_chatter_uses_udp_pings_and_ssh(servers):
    result = go(servers, "chatter", 3)
    assert result["udp"] >= 3 and result["ssh_logins"] >= 1 and result["errors"] == 0


def test_mixed_browses_and_chats_at_the_same_time(servers):
    result = go(servers, "mixed", 2)
    assert result["requests"] >= 4 and result["udp"] >= 1


def test_same_seed_same_pages(servers):
    go(servers, "browse", 1.5, seed=7)
    first = [p for p in servers.web.requests if p.startswith("/page/")]
    servers.web.requests.clear()
    go(servers, "browse", 1.5, seed=7)
    second = [p for p in servers.web.requests if p.startswith("/page/")]
    shortest = min(len(first), len(second))
    assert shortest >= 3 and first[:shortest] == second[:shortest]


def test_unreachable_server_is_counted_not_fatal():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed_port = sock.getsockname()[1]
    result = normal.run_activity("browse", 1, "127.0.0.1", closed_port, think_scale=0.05)
    assert result["errors"] >= 1 and result["requests"] == 0


def test_unknown_activity():
    with pytest.raises(KeyError):
        normal.run_activity("nope", 1)


def test_cli_exits_2_outside_lab():
    result = subprocess.run([sys.executable, "-m", "attacks.normal", "browse", "--duration", "1"],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 2 and "lab" in result.stderr.lower()
