# Lab, Attacks and Recordings Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** One command starts a virtual network lab; scripted attacks and normal traffic run inside it; a recorder turns each run into a labelled `data/raw/<label>_<NN>.pcap` that Hassan's `ml.dataset` reads unchanged.

**Architecture:** `lab/lab.sh` builds persistent network namespaces with the same topology and addresses as Moazzam's `tests/test_live.py`. Python stdlib services (web, UDP, paramiko-based SSH) run in `aips-srv`. `attacks/` wraps real tools in named profiles behind a lab-only guard. `attacks/record.py` runs tcpdump on the IPS machine's server-side interface around each session, validates the pcap with Hassan's reader, and writes a manifest.

**Tech Stack:** Bash, iproute2, nftables, Python 3.12 (stdlib + paramiko), pytest, nmap (with nping), hping3, hydra, apache2-utils (`ab`), tcpdump.

**Spec:** [docs/lab_and_attacks.md](../../lab_and_attacks.md)

## Global Constraints

- Addresses: attacker `10.0.1.10`, normal user `10.0.1.20`, server `10.0.2.10`; IPS machine has bridge `br0` `10.0.1.1/24` and `10.0.2.1/24` towards the server; `ip_forward=1` in the IPS namespace.
- Namespaces: `aips-att`, `aips-usr`, `aips-ips`, `aips-srv`. Interface towards the server inside `aips-ips` is `srv`.
- Recording: `tcpdump -i srv -s 128 -w <file>` inside `aips-ips`; pcap (not pcapng); never `-i any`; IPS engine not running while recording.
- File names `data/raw/<label>_<NN>.pcap`; labels `normal`, `portscan`, `synflood`, `bruteforce`, `httpflood`; `NN` two digits.
- Session counts: `normal` 8, each attack 6 (the minimum agreed with Hassan is 4 per type).
- In attack recordings the attacker (`10.0.1.10`) does only the attack; only `10.0.1.20` is normal.
- Attack and normal-traffic scripts run only in `aips-att` / `aips-usr` and only target `10.0.2.0/24`; the guard enforces it.
- Only touch `lab/`, `attacks/`, `docs/lab_and_attacks.md`, `docs/superpowers/`, and new `tests/` files named below. Do not edit `ips/`, `ml/`, `dashboard/`, `scripts/`; in `TEAM.md` only tick the Ahmad checkboxes (Task 11).
- No commit steps: the user has not asked for commits. Work stays uncommitted on branch `ahmad/lab-and-attacks`. Never push. Recordings, wordlists and zips live under `data/` (git-ignored).
- Interpreters: `DEV_PY=~/.venvs/aips-dev/bin/python` for non-root unit tests; `ROOT_PY=/opt/aips-venv/bin/python` for anything run with `sudo`. Steps marked **(you run)** need root: Ahmad runs them in the Terminal panel and the agent reads the output with `read_terminal`.

## Review Focus

1. `lab.sh up` run twice, or `down`/`up` after a crash left a half-built lab: both must work (Task 2 `test_up_twice`, `test_recovers_from_partial_lab`).
2. Recording while Moazzam's IPS is running: the attacker would be blocked mid-recording and the file silently useless; the recorder must refuse (Task 7 `test_refuses_when_ips_running`).
3. An attack run from the wrong place or at the wrong target (host shell, IPS namespace, `8.8.8.8`, a hostname): refuse with a clear message, exit code 2 (Task 5 guard tests).
4. Ctrl-C or a failed attack mid-session: no stray tcpdump/nmap/hping3 processes, no leftover nft rule in `aips-att`, no half-written file under its final name (Task 7 `test_interrupt_cleans_up`, Task 5 `test_halfopen_rule_removed`).
5. Re-running a session id, and running under `sudo`: never overwrite silently; recordings end up owned by the user, not root (Task 7 `test_refuses_to_overwrite`, `test_output_is_chowned_to_sudo_user`).

---

### Task 1: Branch, config module and tool installer

**Files:**
- Create: `lab/__init__.py`, `lab/config.py`, `lab/setup.sh`, `attacks/__init__.py`, `tests/test_lab_config.py`

**Interfaces:**
- Produces `lab/config.py`: `NS: dict[str,str]` (`{"att":"aips-att","usr":"aips-usr","ips":"aips-ips","srv":"aips-srv"}`), `ATTACKER`, `USER`, `SERVER` (strings above), `LAB_SERVER_NET = "10.0.2.0/24"`, `SRV_IFACE = "srv"`, `CREDENTIALS = ("labuser", "labpass")`, `HTTP_PORT = 80`, `SSH_PORT = 22`, `UDP_PORT = 53`, `STATE_DIR = "/run/aips-lab"`, and `in_ns(host: str, *argv: str) -> list[str]` returning `["ip","netns","exec",NS[host],*argv]`.

- [ ] **Step 1: Create the branch and dev environment**

```bash
git switch -c ahmad/lab-and-attacks origin/hassan/features-model
python3 -m venv --system-site-packages ~/.venvs/aips-dev && ~/.venvs/aips-dev/bin/pip install -q pytest paramiko pandas
```
Expected: `git branch --show-current` prints `ahmad/lab-and-attacks`; `~/.venvs/aips-dev/bin/python -m pytest --version` works. The untracked `docs/` files carry over.

- [ ] **Step 2: Write the failing tests in `tests/test_lab_config.py`**

```python
def test_addresses_match_agreed_topology():
    assert (config.ATTACKER, config.USER, config.SERVER) == ("10.0.1.10", "10.0.1.20", "10.0.2.10")
def test_server_is_inside_lab_net():
    assert ipaddress.ip_address(config.SERVER) in ipaddress.ip_network(config.LAB_SERVER_NET)
def test_in_ns_builds_ip_netns_exec():
    assert config.in_ns("att", "ping", "-c1", "10.0.2.10") == ["ip","netns","exec","aips-att","ping","-c1","10.0.2.10"]
```

- [ ] **Step 3: Run** `$DEV_PY -m pytest tests/test_lab_config.py -q`. Expected: FAIL (no module `lab`).

- [ ] **Step 4: Implement `lab/config.py`** with the names above.

- [ ] **Step 5: Run the tests.** Expected: 3 passed.

- [ ] **Step 6: Write `lab/setup.sh`** (run with sudo; `set -e`): `apt-get install -y --no-install-recommends tcpdump nmap hping3 hydra apache2-utils python3-paramiko iproute2 nftables curl iputils-ping`, then check `command -v` for `tcpdump nmap nping hping3 hydra ab nft`, `python3 -c "import paramiko"`, print `lab tools ready`. Verify syntax with `bash -n lab/setup.sh`.

- [ ] **Step 7: (you run)** `sudo bash scripts/setup_ubuntu.sh && sudo bash lab/setup.sh`. Expected: the first ends with `Ready`, the second with `lab tools ready`; afterwards `ls /opt/aips-venv/bin/python` exists.

---

### Task 2: Namespace lab

**Files:**
- Create: `lab/lab.sh`, `tests/test_lab_live.py`
- Modify: `tests/test_lab_config.py` (one test)

**Interfaces:**
- Produces: `bash lab/lab.sh up|down|status|exec <att|usr|ips|srv> <cmd...>|shell <host>`. Needs root. `up` is idempotent. `down` works on any partial state and removes services (Tasks 3 and 4 add them). `status` prints one line per namespace and exits 0 only if all four exist and `usr` can ping the server. `exec` runs `ip netns exec aips-<host> <cmd>` from the current directory.

- [ ] **Step 1: Write the tests.** In `tests/test_lab_config.py`: `test_lab_sh_matches_config` reads `lab/lab.sh` and asserts every namespace name, the three addresses, `10.0.1.1`, `10.0.2.1` and `SRV_IFACE` appear in it. In `tests/test_lab_live.py` (module skips unless root; module fixture `lab` runs `up`, and runs `down` at the end only if the lab was not already up; helper `sh(cmd) -> CompletedProcess`):

```python
def test_up_twice(lab): assert sh("bash lab/lab.sh up").returncode == 0
def test_topology(lab):
    for host in ("att", "usr"): assert sh(f"bash lab/lab.sh exec {host} ping -c1 -W1 10.0.2.10").returncode == 0
    assert "10.0.1.1" in sh("bash lab/lab.sh exec ips ip -br addr").stdout
    assert "10.0.2.1" in sh("bash lab/lab.sh exec ips ip -br addr").stdout
    assert sh("bash lab/lab.sh exec ips sysctl -n net.ipv4.ip_forward").stdout.strip() == "1"
def test_status_exit_codes(lab): assert sh("bash lab/lab.sh status").returncode == 0
def test_recovers_from_partial_lab(lab):
    sh("ip netns del aips-usr")
    assert sh("bash lab/lab.sh status").returncode == 1
    assert sh("bash lab/lab.sh down").returncode == 0 and sh("bash lab/lab.sh up").returncode == 0
    assert sh("bash lab/lab.sh status").returncode == 0
def test_down_removes_everything_and_is_repeatable(lab):
    sh("bash lab/lab.sh down"); assert "aips-" not in sh("ip netns list").stdout
    assert sh("bash lab/lab.sh down").returncode == 0
    assert sh("bash lab/lab.sh up").returncode == 0     # leave the lab up for the tests after this one
```
`sh` runs with `cwd` = repo root. Later tasks add their tests above this one so it stays last in the file.

- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_lab_config.py -q` (FAIL: no `lab.sh`) and, **(you run)**, `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q` (FAIL).

- [ ] **Step 3: Implement `lab/lab.sh`** (`set -euo pipefail`, refuse without root, constants at the top, functions `up_net`, `down_net`, `is_up`). Build exactly the topology of `tests/test_live.py::Net.build` but with the fixed `aips-*` names: loopback up in each namespace; bridge `br0` `10.0.1.1/24` in `aips-ips`; veth pairs `eth0`↔`att`, `eth0`↔`usr` (ends in `aips-ips` enslaved to `br0`) and `eth0`↔`srv` (end in `aips-ips` gets `10.0.2.1/24`); default routes via `10.0.1.1` / `10.0.2.1`; `ip_forward=1` in `aips-ips`. `down` deletes the namespaces and ignores missing ones.

- [ ] **Step 4: Run both test commands again.** Expected: all pass.

---

### Task 3: Web and UDP services

**Files:**
- Create: `lab/services/__init__.py`, `lab/services/web.py`, `lab/services/udp.py`, `tests/test_lab_services.py`
- Modify: `lab/lab.sh` (start/stop services), `tests/test_lab_live.py`

**Interfaces:**
- Produces `lab/services/__init__.py`: `class Service` with `.port: int` (the bound port, so tests can use port 0) and `.stop() -> None`.
- Produces `web.start(host="0.0.0.0", port=HTTP_PORT) -> Service` with an extra attribute `.requests: collections.deque[str]` (paths served, `maxlen=10000`); `udp.start(host="0.0.0.0", port=UDP_PORT) -> Service`. Both run as `python3 -m lab.services.web|udp` (argparse `--host --port`, run until SIGTERM).
- Web routes: `GET /` (page linking `/page/1`..`/page/20`, `/search?q=`, `/login`, `/download/10mb.bin`); `GET /page/<1..20>` (HTML referencing `/static/style.css`, `/static/app.js` and 3 images `/static/img/<1..5>.png`; others 404); `/static/style.css` 4,000 bytes, `/static/app.js` 12,000 bytes, `/static/img/<k>.png` 30,000 bytes (deterministic filler); `GET /download/<N>mb.bin` for N in 1..200, streams exactly N MiB, else 404; `GET /search?q=<text>` small page echoing the HTML-escaped text; `GET /login` form; `POST /login` form fields `username`, `password`: 200 and `Welcome` for `CREDENTIALS`, otherwise 401 and `Invalid credentials`. HTTP/1.1 keep-alive; threaded; `request_queue_size = 256`; no per-request logging to stderr.
- UDP: replies to any datagram with its first two bytes (DNS-style transaction id) followed by 98 filler bytes (100 in total).
- `lab.sh up` starts both inside `aips-srv` (`ip netns exec aips-srv python3 -m lab.services.<name>`, cwd = repo root, `nohup`, pid and log files in `/run/aips-lab/<name>.pid|.log`); `down` stops them by pid file.

- [ ] **Step 1: Write the tests** in `tests/test_lab_services.py` (servers started in-process on `127.0.0.1`, port 0):

```python
def test_index_links_to_pages_and_assets(web): body = get(web, "/"); assert "/page/1" in body and "/download/10mb.bin" in body
def test_page_has_assets_and_bounds(web):
    assert get(web, "/page/7").count("/static/") >= 3
    assert status(web, "/page/0") == 404 and status(web, "/page/21") == 404
def test_asset_sizes(web): assert (len(raw(web, "/static/img/1.png")), len(raw(web, "/static/style.css")), len(raw(web, "/static/app.js"))) == (30000, 4000, 12000)
def test_download_exact_size_and_limits(web):
    assert len(raw(web, "/download/3mb.bin")) == 3 * 1024 * 1024
    assert status(web, "/download/0mb.bin") == 404 and status(web, "/download/201mb.bin") == 404
def test_login(web): assert post(web, "/login", "username=labuser&password=labpass") == (200, "Welcome") ; assert post(web, "/login", "username=labuser&password=x")[0] == 401
def test_search_escapes_html(web): assert "<script>" not in get(web, "/search?q=<script>") and "&lt;script&gt;" in get(web, "/search?q=<script>")
def test_keepalive_two_requests_one_connection(web): ...   # one http.client.HTTPConnection, two GETs, both 200
def test_survives_200_parallel_requests(web): ...           # 200 threads, all 200
def test_requests_are_recorded(web): get(web, "/page/2"); assert "/page/2" in web.requests
def test_udp_reply(udp): reply == tid + filler; len(reply) == 100
```
(`web`/`udp` are fixtures that start and stop the service.)

- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_lab_services.py -q`. Expected: FAIL (no module).
- [ ] **Step 3: Implement** the two services and `Service`: `http.server.ThreadingHTTPServer` with `protocol_version = "HTTP/1.1"`, `daemon_threads = True`; download streams a 64 KiB block repeatedly; UDP uses a plain socket loop in a thread.
- [ ] **Step 4: Run the tests.** Expected: all pass.
- [ ] **Step 5: Extend `lab.sh`** (`start_services`, `stop_services`, called from `up`/`down`; `up` twice must not start a second copy; `status` also reports each pid alive). Add live tests: `test_web_reachable_from_user` (`exec usr curl -s -o /dev/null -w %{http_code} http://10.0.2.10/` equals `200`) and `test_udp_reachable_from_attacker` (python one-liner via `exec att` gets 100 bytes back).
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q`. Expected: all pass.

---

### Task 4: SSH target

**Files:**
- Create: `lab/services/ssh.py`
- Modify: `tests/test_lab_services.py`, `lab/lab.sh`, `tests/test_lab_live.py`

**Interfaces:**
- Produces `ssh.start(host="0.0.0.0", port=SSH_PORT, fail_delay=0.2) -> Service`; `MAX_AUTH_TRIES = 6`. Runs as `python3 -m lab.services.ssh`. Accepts only `CREDENTIALS` by password; every failed attempt sleeps `fail_delay` seconds; after `MAX_AUTH_TRIES` failures on one connection the server closes it; announces `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`; logs `AUTH_FAIL <client ip> <user>` / `AUTH_OK <client ip> <user>` lines (logging to stderr, so `lab.sh` captures them in `/run/aips-lab/ssh.log`). Host key generated in memory per start. Interactive sessions are not needed: after a successful login the channel request is refused.

- [ ] **Step 1: Write the tests** (paramiko client against `ssh.start("127.0.0.1", 0)`):

```python
def test_correct_password_logs_in(ssh): client.connect(..., username="labuser", password="labpass", allow_agent=False, look_for_keys=False)
def test_wrong_password_rejected(ssh): pytest.raises(paramiko.AuthenticationException)
def test_closed_after_six_failures(ssh):   # six wrong auth_password calls on one Transport, then the seventh raises SSHException/EOFError or the transport is inactive
def test_failure_is_delayed(): ssh.start(..., fail_delay=0.3); one wrong attempt takes >= 0.3 s
def test_banner_looks_like_openssh(ssh): first line of the raw socket startswith b"SSH-2.0-OpenSSH"
def test_failures_are_logged(ssh, caplog): "AUTH_FAIL" in caplog.text
```
- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_lab_services.py -q -k "ssh or banner or six or delayed or logged or correct_password or wrong_password"`. Expected: FAIL.
- [ ] **Step 3: Implement `lab/services/ssh.py`** with `paramiko.ServerInterface` (`check_auth_password`, `get_allowed_auths` → `"password"`, `check_channel_request` → refused), one thread per connection, `Transport.local_version` set to the banner above, RSA 2048 key generated at start.
- [ ] **Step 4: Run the tests.** Expected: pass.
- [ ] **Step 5: Extend `lab.sh`** to start/stop `ssh` like the other services; add live test `test_ssh_banner_from_attacker` (python socket in `aips-att` reads a line starting `SSH-2.0-OpenSSH`).
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q`. Expected: pass.

---

### Task 5: Guard, portscan and synflood profiles, runner

**Files:**
- Create: `attacks/guard.py`, `attacks/profiles.py`, `attacks/run.py`, `tests/test_attacks.py`
- Modify: `tests/test_lab_live.py`

**Interfaces:**
- Produces `guard.LabGuardError(RuntimeError)`; `guard.current_netns() -> str | None` (name of the named namespace this process is in, found by comparing `/proc/self/ns/net` with the entries of `/run/netns`; `None` on the host); `guard.assert_in_lab(target: str) -> None` raising `LabGuardError` unless the namespace is `aips-att` or `aips-usr` **and** `target` is a literal IPv4 address inside `LAB_SERVER_NET`.
- Produces `profiles.Profile` (frozen dataclass: `label`, `name`, `tool`, `description`, `build: Callable[[str, float], list[str]]`, `suppress_rst: bool = False`; method `argv(target, duration) -> list[str]`); `profiles.PROFILES: dict[tuple[str,str], Profile]`; `profiles.get(label, name) -> Profile`; `profiles.names(label) -> list[str]`.
- Produces `run.RunResult` (NamedTuple `returncode: int, elapsed: float, capped: bool`), `run.ToolMissingError`, `run.run_command(argv: list[str], duration: float) -> RunResult` (kills the process group after `duration` seconds: SIGTERM, then SIGKILL after 2 s; `capped=True` if it had to), `run.run_profile(label, name, target=SERVER, duration=30.0) -> RunResult` (guard first; installs and always removes the nft rule when `suppress_rst`). CLI `python3 -m attacks.run <label> <profile> [--target IP] [--duration S]` prints one JSON line `{"label","profile","returncode","elapsed","capped"}`; exit code 2 on guard failure, 3 on missing tool.
- Profile table (all end with the target address; `T` = target):

| label | name | command |
|---|---|---|
| portscan | `syn_default` | `nmap -n -Pn -sS -T4 -p1-1024 T` |
| portscan | `syn_fast` | `nmap -n -Pn -sS --max-rate 3000 -p- T` |
| portscan | `syn_slow` | `nmap -n -Pn -sS --max-rate 60 -p1-2000 T` |
| portscan | `connect` | `nmap -n -sT --max-rate 500 -p1-2000 T` (host discovery left on) |
| portscan | `xmas` | `nmap -n -Pn -sX --max-rate 500 -p1-2000 T` |
| portscan | `udp` | `nmap -n -Pn -sU --max-rate 300 --max-retries 1 -p1-1000 T` |
| synflood | `hping_500` / `hping_2000` / `hping_8000` | `hping3 -S -p 80 -i u2000\|u500\|u125 -c <pps*duration> T` |
| synflood | `hping_closed_port` | as `hping_2000` but `-p 81` |
| synflood | `hping_halfopen` | as `hping_2000`, `suppress_rst=True` (drops the attacker's outgoing RSTs so connections stay half open) |
| synflood | `nping_5000` | `nping --tcp --flags syn -p 80 --rate 5000 -c <5000*duration> -H -N T` |

- [ ] **Step 1: Write the tests** in `tests/test_attacks.py`:

```python
def test_guard_refuses_host_shell(monkeypatch): monkeypatch.setattr(guard, "current_netns", lambda: None); pytest.raises(LabGuardError, assert_in_lab, "10.0.2.10")
def test_guard_refuses_ips_namespace(monkeypatch): ns "aips-ips" -> LabGuardError
@pytest.mark.parametrize("target", ["8.8.8.8", "192.168.1.1", "10.0.1.20", "localhost", "10.0.2.0/24"])
def test_guard_refuses_bad_targets(monkeypatch, target): ns "aips-att" -> LabGuardError
def test_guard_allows_attacker_to_server(monkeypatch): ns "aips-att", "10.0.2.10" -> no error
def test_every_profile_builds_argv_ending_in_target(label_name): argv[0] == tool and argv[-1] == "10.0.2.10" and all(isinstance(a, str))
def test_each_label_has_enough_profiles(): len(profiles.names("portscan")) >= 4 and len(profiles.names("synflood")) >= 4
def test_hping_count_matches_rate_times_duration(): "-c" value == "60000" for hping_2000 with duration 30
def test_only_halfopen_suppresses_rst(): {p.name for p in PROFILES.values() if p.suppress_rst} == {"hping_halfopen"}
def test_run_command_caps_long_commands(): run_command(["sleep","30"], 0.5) -> capped and elapsed < 4
def test_run_command_normal_exit(): run_command(["true"], 5) -> returncode 0, not capped
def test_run_command_missing_tool(): pytest.raises(ToolMissingError, run_command, ["no-such-tool-xyz"], 1)
def test_cli_exits_2_outside_lab(): subprocess `python -m attacks.run portscan syn_default` -> returncode 2, "lab" in stderr
```
- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_attacks.py -q`. Expected: FAIL (no module).
- [ ] **Step 3: Implement** `guard.py`, `profiles.py` (table above), `run.py`. Run children with `start_new_session=True` so the whole group can be killed. The nft rule for `suppress_rst` is `table ip aips_att_rst { chain out { type filter hook output priority 0; tcp flags rst drop } }`, added before and deleted in a `finally`.
- [ ] **Step 4: Run the tests.** Expected: all pass.
- [ ] **Step 5: Add live tests** (root): `test_each_profile_runs_in_lab` parametrised over every portscan/synflood profile: `exec att python3 -m attacks.run <label> <name> --duration 5` returns 0 and prints JSON with `capped` true or false; `test_halfopen_rule_removed`: after `hping_halfopen` finishes, `exec att nft list tables` has no `aips_att_rst`; the same holds after sending SIGTERM to a running `attacks.run` (so `run.py` turns SIGTERM into `KeyboardInterrupt` and its `finally` block runs); `test_guard_refuses_from_host`: `python3 -m attacks.run portscan syn_default` on the host exits 2.
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q -k "profile or halfopen or guard"`. Expected: pass. If `hping3` rejects an option, fix the profile and re-run; do not weaken the test.

---

### Task 6: Normal traffic generators

**Files:**
- Create: `attacks/normal.py`, `tests/test_normal.py`
- Modify: `tests/test_lab_live.py`

**Interfaces:**
- Consumes `web.start`, `udp.start`, `ssh.start` (Tasks 3 and 4) in tests.
- Produces `normal.ACTIVITIES: dict[str, Callable]` with keys `browse`, `fast_clicks`, `download`, `chatter`, `mixed`; `normal.DOWNLOAD_MB = (10, 50)` (range picked per download); `normal.run_activity(name: str, duration: float, target: str = SERVER, port: int = HTTP_PORT, seed: int | None = None, think_scale: float = 1.0, udp_port: int = UDP_PORT, ssh_port: int = SSH_PORT) -> dict` returning counts `{"activity", "requests", "bytes", "errors", "udp", "ssh_logins"}`. CLI `python3 -m attacks.normal <activity> --duration S [--seed N]` applies `guard.assert_in_lab` (exit 2) and prints the dict as JSON.
- Behaviour: `browse` loads a random `/page/N` plus its assets over up to 4 parallel connections, then waits 1 to 5 s × `think_scale`; `fast_clicks` is the same with 0.05 to 0.3 s waits; `download` fetches `/download/<N>mb.bin` back to back with `N` in `DOWNLOAD_MB`; `chatter` sends a UDP query every 1 to 3 s, one `ping -c1` every 5 s, one successful SSH login every 10 s (all × `think_scale`); `mixed` runs `browse` and `chatter` in threads for the full duration.

- [ ] **Step 1: Write the tests** (servers in-process on 127.0.0.1; `think_scale=0.05`, `normal.DOWNLOAD_MB` monkeypatched to `(1, 1)` in the download test):

```python
def test_browse_loads_pages_and_assets(): r = run_activity("browse", 2, "127.0.0.1", web.port, seed=1, think_scale=0.05); assert r["errors"] == 0 and r["requests"] >= 4 and any(p.startswith("/static/") for p in web.requests)
def test_fast_clicks_is_much_faster_than_browse(): fast >= 15 page loads in 2 s
def test_download_moves_bytes(): r["bytes"] >= 3 * 1024 * 1024
def test_chatter_uses_udp_and_ssh(): r["udp"] >= 3 and r["ssh_logins"] >= 1
def test_same_seed_same_requests(): two runs, same seed, same ordered list of page paths in web.requests
def test_cli_exits_2_outside_lab(): returncode 2
```
- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_normal.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement `attacks/normal.py`** with `http.client` and stdlib threads; paramiko for the SSH login (`allow_agent=False, look_for_keys=False`); seeded `random.Random`.
- [ ] **Step 4: Run the tests.** Expected: pass.
- [ ] **Step 5: Live test** `test_normal_activities_run_in_lab`: for each activity `exec usr python3 -m attacks.normal <name> --duration 5` returns 0 with `errors == 0`.
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q -k normal`. Expected: pass.

---

### Task 7: Session plan, pcap validator and recorder

**Files:**
- Create: `attacks/sessions.py`, `attacks/validate.py`, `attacks/record.py`, `tests/test_record.py`
- Modify: `tests/test_lab_live.py`

**Interfaces:**
- Consumes `profiles.names`, `run.run_profile`/CLI JSON, `normal.run_activity` CLI, `config.in_ns`, Hassan's `ml.dataset.read_pcap(path) -> Iterator[Packet]` (`Packet` fields `time, src, dst, proto, sport, dport, flags, size` from `ips/packet.py`).
- Produces `sessions.Session` (frozen dataclass: `id: str`, `label: str`, `attacker: str | None` (profile name), `attacker_activity: str | None`, `user_activity: str`, `duration: float`), `sessions.SESSIONS: list[Session]`, `sessions.by_id(id) -> Session`, `sessions.scaled(session, factor) -> Session` (duration `max(6.0, factor*duration)`). In this task `SESSIONS` holds `normal`, `portscan`, `synflood` (Task 9 appends the rest):
  - `normal_01..08` (60/45/60/60/60/45/45/60 s): user `browse`, `fast_clicks`, `download`, `mixed`, `browse`, `fast_clicks`, `download`, `mixed`; attacker activity none for 01 to 04, then `browse`, `download`, `fast_clicks`, `mixed` for 05 to 08.
  - `portscan_01..06`: profiles `syn_default, syn_fast, syn_slow, connect, xmas, udp`, 45 s cap; `synflood_01..06`: `hping_500, hping_2000, hping_8000, hping_closed_port, hping_halfopen, nping_5000`, 30 s; user activity cycles `browse, mixed, fast_clicks, download, browse, mixed`.
- Produces `validate.PcapError(ValueError)`, `validate.PcapSummary` (dataclass: `link_type: int`, `snaplen: int`, `packets: int`, `sources: dict[str,int]`), `validate.summarize(path) -> PcapSummary` (header parsed here; packets counted through `ml.dataset.read_pcap`; raises `PcapError` naming "pcapng" for pcapng magic, "-i any" for link type 113, "not a pcap file" for anything else; a last packet cut off mid-way is tolerated), `validate.check_session(summary, session) -> list[str]` (problems; empty means fine): link type must be 1; snaplen must be 128; sources must be a subset of the three lab addresses; user must have at least 20 packets whenever `user_activity` is set; attacker packets at least `{"portscan":200,"synflood":1000,"bruteforce":100,"httpflood":500}`; for `normal` the two clients together at least 100.
- Produces `record.RecordError(RuntimeError)`, `record.Environment` (protocol: `ips_running() -> bool`; `start_capture(path) -> Handle`; `start(host, argv) -> Handle`; `Handle.stop()`, `Handle.wait()`; `Handle.stopped: bool`), `record.RealEnvironment`, `record.record_session(session, out_dir=Path("data/raw"), *, force=False, scale=1.0, env=None) -> dict` (the manifest row), `record.main(argv=None) -> int`. CLI: `python3 -m attacks.record [--list] [--session ID]... [--label L] [--all] [--force] [--quick] [--out DIR]`; `--quick` is scale 0.2.
- Recorder flow: refuse if `env.ips_running()` (an `aips` nft table exists in `aips-ips`); refuse if the final file exists and not `force`; start capture to `<out>/.<id>.tmp.pcap` (`tcpdump -i srv -s 128 -U -n -Z root -w`); wait for tcpdump to be ready; after 2 s start the user activity (and the attacker activity for normal sessions); after 3 s start the attacker profile (attack labels); run for `duration`; after the attacker ends wait 2 s, stop user activity, wait 2 s, stop tcpdump; validate; on success rename to the final name, `chown` to `SUDO_UID`/`SUDO_GID` when set (directory, file and manifest), append the manifest row to `<out>/manifest.csv` (columns `session,label,file,attacker_profile,user_activity,attacker_activity,seconds,packets,attacker_packets,user_packets,bytes,recorded_at`); on validation failure move the temp file to `<out>/failed/<id>.pcap` and raise `RecordError` listing the problems. A `finally` block stops every handle (process groups) on any exit, including `KeyboardInterrupt`; SIGTERM is turned into `KeyboardInterrupt`.

- [ ] **Step 1: Write the unit tests** in `tests/test_record.py`. A helper `make_pcap(path, packets, link=1, snaplen=128, magic="pcap")` writes Ethernet/IPv4/TCP frames (IPv4 total length set from the given size). `FakeEnv` implements `Environment`, writes a synthetic pcap when the capture handle is stopped, and records which handles were stopped.

```python
def test_session_plan_counts(): Counter(s.label for s in SESSIONS) == {"normal": 8, "portscan": 6, "synflood": 6}   # Task 9 extends this
def test_session_ids_unique_and_well_formed(): all ids match r"^(normal|portscan|synflood|bruteforce|httpflood)_\d\d$" and equal f"{label}_{n:02d}"
def test_every_attacker_profile_exists(): profiles.get(s.label, s.attacker) works for all attack sessions
def test_scaled_has_six_second_floor(): scaled(by_id("portscan_01"), 0.01).duration == 6.0
def test_summarize_counts_sources(tmp_path): sources == {"10.0.1.10": 3, "10.0.1.20": 2, "10.0.2.10": 5}
def test_pcapng_rejected(tmp_path): match "pcapng"
def test_link_type_113_rejected(tmp_path): match "-i any"
def test_truncated_last_packet_tolerated(tmp_path): file cut 10 bytes short -> packets == n - 1
def test_check_session_flags_missing_attacker_traffic(): problems mention "attacker"
def test_check_session_flags_unknown_source(): problems mention "10.9.9.9"
def test_check_session_flags_wrong_snaplen(): problems mention "snaplen"
def test_refuses_when_ips_running(tmp_path): FakeEnv(ips=True) -> RecordError matching "IPS"; nothing written
def test_refuses_to_overwrite(tmp_path): second call raises RecordError matching "exists"; force=True succeeds
def test_failed_validation_leaves_no_final_file(tmp_path): RecordError; final path absent; (out/"failed"/"portscan_01.pcap").exists()
def test_interrupt_cleans_up(tmp_path): FakeEnv raises KeyboardInterrupt while the attacker runs -> every handle .stopped is True, no final file, no temp file
def test_output_is_chowned_to_sudo_user(tmp_path, monkeypatch): SUDO_UID/SUDO_GID set, os.chown patched; pcap and manifest chowned
def test_manifest_row(tmp_path): manifest has header plus one row with session "portscan_01" and packets == summary.packets
```
- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_record.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `sessions.py`, `validate.py`, `record.py` as specified.
- [ ] **Step 4: Run the unit tests.** Expected: all pass.
- [ ] **Step 5: Add live tests** (root, scale 0.2, output in `tmp_path`): `test_record_one_session_per_label` (`normal_01`, `portscan_01`, `synflood_01`: file exists, `summarize` is clean, `check_session` returns `[]`, and `ml.dataset.build(tmp_path)` returns rows whose labels include `normal` and the attack label); `test_ips_running_is_refused` (`exec ips nft add table ip aips` first, remove afterwards); `test_ctrl_c_cleans_up` (start `python3 -m attacks.record --session portscan_01 --out <tmp>` as a subprocess, SIGINT after 5 s, wait; then `pgrep -x "tcpdump|nmap|hping3"` finds nothing and `<tmp>/portscan_01.pcap` does not exist).
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q -k "record or ips_running or ctrl_c"`. Expected: pass.

---

### Task 8: Record batch 1 (normal, portscan, synflood) and hand over

**Files:** none (produces `data/raw/*.pcap`, `data/raw/manifest.csv`, `data/aips-recordings-batch1.zip`)

- [ ] **Step 1: (you run)** `sudo bash lab/lab.sh up && sudo $ROOT_PY -m attacks.record --label normal --label portscan --label synflood`. Expected: 20 lines `recorded <id>: N packets`, no `RecordError`; takes about 20 minutes.
- [ ] **Step 2: Build the dataset with Hassan's code** (no root): `$DEV_PY -m ml.dataset --raw data/raw --out data/dataset.csv`. Expected: prints a table with `normal` 8 sessions, `portscan` 6, `synflood` 6, rows > 0 for each, no error. This is the check that matters.
- [ ] **Step 3: Sanity-check the data.** From `data/dataset.csv` print, per session, how many attacker rows the fixed-threshold `rule` column labels as an attack. Expected: `syn_default`, `syn_fast`, `connect`, and the floods show a clear majority; `syn_slow`, `xmas`, `udp` may show none (that is expected and worth reporting to Hassan, not fixing). Report anything else surprising (for example a flood session where the user's rows look like attacks).
- [ ] **Step 4: Package.** `zip -j data/aips-recordings-batch1.zip data/raw/*.pcap data/raw/manifest.csv` and print its `sha256sum` and size. Tell Ahmad to upload it to the team drive and tell Hassan which sessions are slow, xmas and udp scans.

---

### Task 9: Brute force and HTTP flood

**Files:**
- Create: `attacks/wordlists.py`
- Modify: `attacks/profiles.py`, `attacks/sessions.py`, `tests/test_attacks.py`, `tests/test_record.py`, `tests/test_lab_live.py`

**Interfaces:**
- Produces `wordlists.Wordlists` (NamedTuple `users: Path, passwords: Path, passwords_hit: Path`) and `wordlists.ensure(directory=Path("data/wordlists")) -> Wordlists`: deterministic files, `users.txt` 10 names including `labuser`; `passwords.txt` 2000 distinct entries that do not contain `labpass`; `passwords_hit.txt` the same list with `labpass` inserted at line 300.
- Adds profiles (`T` = target; `P`, `U`, `H` the three wordlist files):

| label | name | command |
|---|---|---|
| bruteforce | `ssh_t1` | `hydra -I -t 1 -l labuser -P P ssh://T` |
| bruteforce | `ssh_t4` | `hydra -I -t 4 -l labuser -P P ssh://T` |
| bruteforce | `ssh_t16` | `hydra -I -t 16 -l labuser -P P ssh://T` |
| bruteforce | `ssh_users_t6` | `hydra -I -t 6 -L U -P P ssh://T` |
| bruteforce | `ssh_hit_t4` | `hydra -I -t 4 -l labuser -P H ssh://T` (finds the password and stops) |
| bruteforce | `http_form_t8` | `hydra -I -t 8 -l labuser -P P T http-post-form "/login:username=^USER^&password=^PASS^:F=Invalid"` |
| httpflood | `ab_c10` / `ab_c50` / `ab_c200` | `ab -r -n 10000000 -t <duration> -c 10\|50\|200 http://T/` |
| httpflood | `ab_keepalive_c20` | `ab -r -k -n 10000000 -t <duration> -c 20 http://T/` |
| httpflood | `ab_search_c50` | `ab -r -n 10000000 -t <duration> -c 50 "http://T/search?q=flood"` |
| httpflood | `ab_page_c100` | `ab -r -n 10000000 -t <duration> -c 100 http://T/page/3` |

- Appends to `SESSIONS`: `bruteforce_01..06` (profiles in table order, 45 s) and `httpflood_01..06` (profiles in table order, 30 s); user activity cycles as before.

- [ ] **Step 1: Write the tests**: `test_wordlists_deterministic_and_correct_password_only_in_hit_list` (two calls produce identical bytes; 2000 lines; `labpass` absent from `passwords.txt`, on line 300 of `passwords_hit.txt`); argv tests for the new profiles (same parametrised test as Task 5, now covering all four attack labels; `-t` values as in the table; `ab` argv contains the duration); update `test_session_plan_counts` to `{"normal": 8, "portscan": 6, "synflood": 6, "bruteforce": 6, "httpflood": 6}`.
- [ ] **Step 2: Run** `$DEV_PY -m pytest tests/test_attacks.py tests/test_record.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the wordlists and profiles; `run_profile` calls `wordlists.ensure()` for bruteforce profiles.
- [ ] **Step 4: Run the tests.** Expected: pass.
- [ ] **Step 5: Live checks.** Extend the live profile test to all labels. Add `test_bruteforce_reaches_ssh_target` (`exec att python3 -m attacks.run bruteforce ssh_t4 --duration 10`; `/run/aips-lab/ssh.log` then has at least 20 `AUTH_FAIL` lines) and `test_lab_survives_http_flood` (after `ab_c200` for 10 s, `exec usr curl` returns 200).
- [ ] **Step 6: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q -k "bruteforce or flood or profile"`.
- [ ] **Step 7: Decision gate.** If hydra cannot negotiate with the paramiko server (fewer than 20 `AUTH_FAIL` lines), try `hydra -V` output and the server log to find the cause (usually key exchange or host key algorithm; fix in `ssh.py`). If it cannot be fixed within reason, tell Ahmad and propose the fallback from the spec: a small paramiko client as the brute-force tool, then wait for the answer before changing the profile table.

---

### Task 10: Record batch 2 and check the whole dataset

**Files:** none (produces the remaining recordings and `data/aips-recordings.zip`)

- [ ] **Step 1: (you run)** `sudo $ROOT_PY -m attacks.record --label bruteforce --label httpflood`. Expected: 12 `recorded ...` lines.
- [ ] **Step 2:** `$DEV_PY -m ml.dataset` over all 44 recordings. Expected: 8 / 6 / 6 / 6 / 6 sessions, no error.
- [ ] **Step 3: Quick separability check** (throwaway script in the scratchpad, nothing added to the repo): train a scikit-learn `RandomForestClassifier` on the sessions whose number is odd, test on the even ones, print the confusion matrix and per-class recall. This is not the team's result (Hassan's `ml.train` is), only a smoke test of the data. Report any class with recall below 0.5 and the sessions that look responsible.
- [ ] **Step 4: Package** `data/aips-recordings.zip` (all pcaps and the manifest) with its checksum, and tell Ahmad to upload it and message Hassan.

---

### Task 11: Demo script, docs, final verification

**Files:**
- Create: `attacks/demo.sh`
- Modify: `docs/lab_and_attacks.md` (usage section appended), `TEAM.md` (Ahmad's checkboxes only), `tests/test_lab_live.py`

**Interfaces:**
- Produces `bash attacks/demo.sh scan|flood|browse|all`: `scan` runs `portscan syn_default` for 25 s from the attacker, `flood` runs `synflood hping_2000` for 20 s, `browse` runs `normal browse` for 90 s from the user, `all` runs scan then flood with a 5 s pause. Each goes through `lab/lab.sh exec`.

- [ ] **Step 1: Write the live integration test** `test_demo_scan_is_blocked_by_rule_ips` in `tests/test_lab_live.py`: start Moazzam's engine inside the lab (`exec ips $ROOT_PY -m ips.main --detector rules --block-seconds 5 --data <tmp>`), wait for a `stats` event in `<tmp>/events.jsonl`, run `bash attacks/demo.sh scan`, then assert a `block` event for `10.0.1.10`, none for `10.0.1.20`, and that `exec usr curl` still returns 200. Stop the engine afterwards (and check no `aips` nft table is left behind).
- [ ] **Step 2: Write `attacks/demo.sh`**; check with `bash -n attacks/demo.sh`.
- [ ] **Step 3: (you run)** `sudo $ROOT_PY -m pytest tests/test_lab_live.py -q`. Expected: all live tests pass, including the integration test.
- [ ] **Step 4: Run every non-root test:** `$DEV_PY -m pytest tests/test_lab_config.py tests/test_lab_services.py tests/test_attacks.py tests/test_normal.py tests/test_record.py -q`. Expected: all pass.
- [ ] **Step 5: Write the usage section** of `docs/lab_and_attacks.md`: install, `lab.sh` commands, the profile tables, how to record, how to read `manifest.csv`, the demo commands, what each attack looks like on the wire (two sentences each, for the presentation), and honest limitations (slow scans below the window, no spoofed sources, paramiko is not OpenSSH, single server). Tick the five Ahmad checkboxes in `TEAM.md` and the `Done when` evidence; leave everything else alone.
- [ ] **Step 6: Final report to Ahmad:** what exists, what was verified and how, what was not verified, files changed (`git status`), the uncommitted state, and a note for Moazzam that `scripts/test.sh` does not run the new test files.
