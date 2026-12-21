"""Session plan, pcap validator and recorder. The recorder runs against a fake lab here;
tests/test_lab_live.py runs it for real. No root needed."""
import csv
import os
import socket
import struct
import sys
from collections import Counter

import pytest

from attacks import normal, profiles, record, sessions, validate
from attacks.sessions import by_id, scaled
from lab.config import ATTACKER, SERVER, USER

# ---- building pcap files ---------------------------------------------------

ETHERNET, LINUX_COOKED = 1, 113


def frame(src, dst, sport=40000, dport=80, flags=0x02, size=60):
    """An Ethernet frame holding an IPv4/TCP packet whose IP length is `size`."""
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size, 0, 0, 64, 6, 0,
                     socket.inet_aton(src), socket.inet_aton(dst))
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1000, 0, 0)
    return b"\0" * 12 + b"\x08\x00" + ip + tcp + b"\0" * (size - 40)


def make_pcap(path, packets, link=ETHERNET, snaplen=128, magic="pcap"):
    """packets: list of (src, dst) or (src, dst, dport)."""
    with open(path, "wb") as file:
        if magic == "pcapng":
            file.write(struct.pack("<IIIIII", 0x0A0D0D0A, 24, 0x1A2B3C4D, 0x00010000, 0, 24))
            return
        file.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, snaplen, link))
        for number, packet in enumerate(packets):
            src, dst, *rest = packet
            data = frame(src, dst, dport=rest[0] if rest else 80)
            file.write(struct.pack("<IIII", 1_700_000_000 + number // 1000, number % 1000 * 1000,
                                   min(len(data), snaplen), len(data)))
            file.write(data[:snaplen])


def traffic(attacker=250, user=30, server=60):
    return ([(ATTACKER, SERVER, 1000 + i) for i in range(attacker)]
            + [(USER, SERVER)] * user + [(SERVER, USER)] * server)


# ---- a fake lab for the recorder ------------------------------------------

class FakeHandle:
    def __init__(self, on_stop=None, returncode=0, stderr_tail=""):
        self.stopped = False
        self.returncode = returncode
        self.stderr_tail = stderr_tail
        self._on_stop = on_stop

    def stop(self):
        if not self.stopped:
            self.stopped = True
            if self._on_stop:
                self._on_stop()

    def wait(self, timeout=None):
        return self.returncode


class FakeEnv:
    def __init__(self, packets=None, ips=False, lab=True, attacker_rc=0, user_rc=0, interrupt_on=None,
                 link=ETHERNET, snaplen=128):
        self.packets = packets if packets is not None else traffic(attacker=1200)
        self.ips, self.lab = ips, lab
        self.attacker_rc, self.user_rc, self.interrupt_on = attacker_rc, user_rc, interrupt_on
        self.link, self.snaplen = link, snaplen
        self.handles, self.started, self.slept = [], [], []

    def ips_running(self):
        return self.ips

    def lab_up(self):
        return self.lab

    def sleep(self, seconds):
        self.slept.append(seconds)

    def start_capture(self, path):
        handle = FakeHandle(lambda: make_pcap(path, self.packets, self.link, self.snaplen))
        self.handles.append(handle)
        return handle

    def start(self, host, argv):
        if self.interrupt_on == host:
            raise KeyboardInterrupt
        self.started.append((host, argv))
        failing = self.attacker_rc if host == "att" and "attacks.run" in argv else 0
        failing = failing or (self.user_rc if host == "usr" else 0)
        handle = FakeHandle(returncode=failing, stderr_tail="tool exploded" if failing else "")
        self.handles.append(handle)
        return handle


# ---- session plan ----------------------------------------------------------

def test_session_plan_counts():
    assert Counter(s.label for s in sessions.SESSIONS) == {
        "normal": 8, "portscan": 6, "synflood": 6, "bruteforce": 6, "httpflood": 6}


def test_session_ids_unique_and_well_formed():
    ids = [s.id for s in sessions.SESSIONS]
    assert len(ids) == len(set(ids))
    for s in sessions.SESSIONS:
        number = int(s.id.rsplit("_", 1)[1])
        assert s.id == f"{s.label}_{number:02d}"


def test_every_attacker_profile_and_activity_exists():
    for s in sessions.SESSIONS:
        if s.label != "normal":
            assert profiles.get(s.label, s.attacker)
        assert s.user_activity in normal.ACTIVITIES
        assert s.attacker_activity is None or s.attacker_activity in normal.ACTIVITIES


def test_attack_sessions_have_no_second_traffic_source_on_the_attacker():
    assert all(s.attacker_activity is None for s in sessions.SESSIONS if s.label != "normal")


def test_each_attack_uses_at_least_four_different_profiles():
    for label in ("portscan", "synflood", "bruteforce", "httpflood"):
        assert len({s.attacker for s in sessions.SESSIONS if s.label == label}) >= 4


def test_scaled_has_six_second_floor():
    assert scaled(by_id("portscan_01"), 0.01).duration == 6.0
    assert scaled(by_id("normal_01"), 0.2).duration == 12.0


def test_by_id_unknown():
    with pytest.raises(KeyError):
        by_id("portscan_99")


# ---- pcap validator --------------------------------------------------------

def test_summarize_counts_sources(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, [(ATTACKER, SERVER)] * 3 + [(USER, SERVER)] * 2 + [(SERVER, USER)] * 5)
    summary = validate.summarize(path)
    assert summary.sources == {ATTACKER: 3, USER: 2, SERVER: 5}
    assert (summary.link_type, summary.snaplen, summary.packets) == (1, 128, 10)


def test_pcapng_rejected(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, [], magic="pcapng")
    with pytest.raises(validate.PcapError, match="pcapng"):
        validate.summarize(path)


def test_link_type_113_rejected(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(), link=LINUX_COOKED)
    with pytest.raises(validate.PcapError, match="-i any"):
        validate.summarize(path)


def test_garbage_and_empty_files_rejected(tmp_path):
    (tmp_path / "junk.pcap").write_bytes(b"this is not a pcap file at all, just text")
    (tmp_path / "empty.pcap").write_bytes(b"")
    for name in ("junk.pcap", "empty.pcap"):
        with pytest.raises(validate.PcapError):
            validate.summarize(tmp_path / name)


def test_truncated_last_packet_tolerated(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(attacker=10, user=0, server=0))
    path.write_bytes(path.read_bytes()[:-10])   # tcpdump killed mid-write
    assert validate.summarize(path).packets == 9


def test_check_session_accepts_a_good_recording(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(attacker=250))
    assert validate.check_session(validate.summarize(path), by_id("portscan_01")) == []


def test_check_session_flags_missing_attacker_traffic(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(attacker=5))
    problems = validate.check_session(validate.summarize(path), by_id("portscan_01"))
    assert any("attacker" in p for p in problems)


def test_check_session_flags_missing_user_traffic(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(attacker=250, user=2))
    problems = validate.check_session(validate.summarize(path), by_id("portscan_01"))
    assert any("normal user" in p for p in problems)


def test_check_session_flags_unknown_source(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic() + [("10.9.9.9", SERVER)])
    problems = validate.check_session(validate.summarize(path), by_id("portscan_01"))
    assert any("10.9.9.9" in p for p in problems)


def test_check_session_flags_wrong_snaplen(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(), snaplen=96)
    problems = validate.check_session(validate.summarize(path), by_id("portscan_01"))
    assert any("snaplen" in p for p in problems)


def test_check_session_for_normal_counts_both_clients(tmp_path):
    path = tmp_path / "a.pcap"
    make_pcap(path, traffic(attacker=0, user=150, server=10))
    assert validate.check_session(validate.summarize(path), by_id("normal_01")) == []
    make_pcap(path, traffic(attacker=0, user=60, server=10))
    assert validate.check_session(validate.summarize(path), by_id("normal_01"))   # under 100 client packets


# ---- recorder --------------------------------------------------------------

def test_attack_session_runs_the_guarded_commands_in_order(tmp_path):
    env = FakeEnv()
    record.record_session(by_id("portscan_01"), tmp_path, env=env)
    assert [host for host, _ in env.started] == ["usr", "att"]
    user_argv, attacker_argv = env.started[0][1], env.started[1][1]
    assert user_argv[:3] == [sys.executable, "-m", "attacks.normal"] and user_argv[3] == "browse"
    assert attacker_argv[:6] == [sys.executable, "-m", "attacks.run", "portscan", "syn_default", "--duration"]
    assert float(attacker_argv[6]) == 45.0


def test_normal_session_runs_activities_on_both_clients_without_attacks(tmp_path):
    env = FakeEnv(packets=traffic(attacker=100, user=100))
    record.record_session(by_id("normal_05"), tmp_path, env=env)
    assert sorted(host for host, _ in env.started) == ["att", "usr"]
    assert all("attacks.run" not in argv for _, argv in env.started)


def test_successful_session_leaves_pcap_and_manifest_row(tmp_path):
    row = record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv())
    assert (tmp_path / "portscan_01.pcap").exists()
    assert not list(tmp_path.glob(".*tmp*"))
    rows = list(csv.DictReader(open(tmp_path / "manifest.csv")))
    assert [r["session"] for r in rows] == ["portscan_01"]
    assert rows[0]["label"] == "portscan" and rows[0]["attacker_profile"] == "syn_default"
    assert int(rows[0]["packets"]) == row["packets"] == len(traffic(attacker=1200))


def test_manifest_keeps_other_sessions_and_replaces_a_rerun(tmp_path):
    record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv())
    record.record_session(by_id("portscan_02"), tmp_path, env=FakeEnv())
    record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(), force=True)
    assert sorted(r["session"] for r in csv.DictReader(open(tmp_path / "manifest.csv"))) == [
        "portscan_01", "portscan_02"]


def test_refuses_when_ips_running(tmp_path):
    with pytest.raises(record.RecordError, match="IPS"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(ips=True))
    assert list(tmp_path.iterdir()) == []


def test_refuses_when_lab_is_down(tmp_path):
    with pytest.raises(record.RecordError, match="lab.sh up"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(lab=False))


def test_refuses_to_overwrite(tmp_path):
    record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv())
    first = (tmp_path / "portscan_01.pcap").read_bytes()
    with pytest.raises(record.RecordError, match="exists"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(packets=traffic(attacker=1500)))
    assert (tmp_path / "portscan_01.pcap").read_bytes() == first
    record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(packets=traffic(attacker=1500)), force=True)
    assert (tmp_path / "portscan_01.pcap").read_bytes() != first


def test_failed_validation_leaves_no_final_file(tmp_path):
    with pytest.raises(record.RecordError, match="attacker"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(packets=traffic(attacker=3)))
    assert not (tmp_path / "portscan_01.pcap").exists()
    assert (tmp_path / "failed" / "portscan_01.pcap").exists()   # kept for diagnosis
    assert not (tmp_path / "manifest.csv").exists()


def test_wrong_link_type_is_a_record_error(tmp_path):
    with pytest.raises(record.RecordError, match="-i any"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(link=LINUX_COOKED))
    assert not (tmp_path / "portscan_01.pcap").exists()


def test_failing_attack_tool_is_reported_and_discarded(tmp_path):
    with pytest.raises(record.RecordError, match="tool exploded"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(attacker_rc=1))
    assert not (tmp_path / "portscan_01.pcap").exists()


def test_failing_normal_traffic_is_reported(tmp_path):
    with pytest.raises(record.RecordError, match="normal traffic"):
        record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv(user_rc=1))


def test_interrupt_cleans_up(tmp_path):
    env = FakeEnv(interrupt_on="att")
    with pytest.raises(KeyboardInterrupt):
        record.record_session(by_id("portscan_01"), tmp_path, env=env)
    assert env.handles and all(handle.stopped for handle in env.handles)
    assert list(tmp_path.glob("*.pcap")) == [] and list(tmp_path.glob(".*")) == []


def test_output_is_chowned_to_sudo_user(tmp_path, monkeypatch):
    monkeypatch.setenv("SUDO_UID", "1234")
    monkeypatch.setenv("SUDO_GID", "5678")
    calls = []
    monkeypatch.setattr(os, "chown", lambda path, uid, gid: calls.append((str(path), uid, gid)))
    out = tmp_path / "data" / "raw"
    record.record_session(by_id("portscan_01"), out, env=FakeEnv())
    chowned = {path for path, uid, gid in calls if (uid, gid) == (1234, 5678)}
    assert {str(out / "portscan_01.pcap"), str(out / "manifest.csv"), str(out), str(tmp_path / "data")} <= chowned


def test_not_chowned_when_not_run_through_sudo(tmp_path, monkeypatch):
    monkeypatch.delenv("SUDO_UID", raising=False)
    monkeypatch.setattr(os, "chown", lambda *a: pytest.fail("chown without sudo"))
    record.record_session(by_id("portscan_01"), tmp_path, env=FakeEnv())


def test_quick_scale_shortens_the_session(tmp_path):
    env = FakeEnv()
    record.record_session(by_id("portscan_01"), tmp_path, env=env, scale=0.2)
    attacker_argv = [argv for host, argv in env.started if host == "att"][0]
    assert float(attacker_argv[attacker_argv.index("--duration") + 1]) == 9.0


# ---- command line ----------------------------------------------------------

def test_main_list_shows_every_session(capsys):
    assert record.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert all(s.id in out for s in sessions.SESSIONS)


def test_main_needs_a_selection():
    with pytest.raises(SystemExit) as error:
        record.main([])
    assert error.value.code == 2


def test_main_unknown_session():
    with pytest.raises(SystemExit) as error:
        record.main(["--session", "portscan_99"])
    assert error.value.code == 2


def test_main_records_by_id_and_label(tmp_path, capsys):
    env = FakeEnv(packets=traffic(attacker=300, user=150))
    code = record.main(["--session", "portscan_01", "--label", "normal", "--out", str(tmp_path)], env=env)
    assert code == 0
    names = sorted(p.name for p in tmp_path.glob("*.pcap"))
    assert names == ["normal_%02d.pcap" % n for n in range(1, 9)] + ["portscan_01.pcap"]
    assert "recorded portscan_01" in capsys.readouterr().out


def test_main_continues_after_a_failed_session_and_reports_it(tmp_path, capsys):
    env = FakeEnv(packets=traffic(attacker=300, user=150))   # too few attacker packets for a flood
    code = record.main(["--session", "synflood_01", "--session", "portscan_01", "--out", str(tmp_path)], env=env)
    assert code == 1
    assert (tmp_path / "portscan_01.pcap").exists() and not (tmp_path / "synflood_01.pcap").exists()
    assert "FAILED synflood_01" in capsys.readouterr().out
