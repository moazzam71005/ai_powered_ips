# Dashboard and measurements (Arshia)

```
dashboard/app.py          Flask server: reads data/events.jsonl, writes data/commands.jsonl
dashboard/state.py        turns events into what is on screen (tested in tests/test_dashboard.py)
dashboard/static/         the page itself: plain HTML/CSS/JS, no internet needed
dashboard/fake_engine.py  simulated IPS for working without the lab
measure/run.py            time to block, false positives, throughput (Ubuntu, root)
measure/charts.py         charts for the slides from docs/results/
```

## 1. Try it with simulated data (Windows or Ubuntu, no root)

```bash
pip install flask matplotlib          # Ubuntu: already done by scripts/setup_ubuntu.sh
python -m dashboard.fake_engine       # terminal 1
python -m dashboard.app --data data/fake   # terminal 2
```

Open http://127.0.0.1:5000. Every 90 s the simulation runs a port scan
(10.0.1.10, at 12 s), a SYN flood (10.0.1.66, at 40 s) and a heavy but
legitimate download (10.0.1.21, at 70 s) that must **not** be blocked.

The simulation runs Moazzam's real `Engine`, so the buttons really work:
Unblock, manual Block, and the Detect only / Block switch. Only the packets,
the detector and the firewall are made up. The page shows a yellow
**Simulated data** badge whenever the events are fake.

## 2. With the real IPS (Ubuntu, in the lab)

`data/model.joblib` (Hassan's model) must be in place.

**Easiest:** double-click `SentinelAI.bat` in the project folder (or run
`sudo bash scripts/demo.sh` in Ubuntu). It starts the lab, the IPS, the
dashboard and a normal user, opens the page, and shows a menu of attacks.

By hand, from the project folder:

```bash
sudo bash lab/lab.sh up                                                        # once
sudo bash lab/lab.sh exec ips /opt/aips-venv/bin/python -m ips.main            # terminal 1: the IPS
sudo /opt/aips-venv/bin/python -m dashboard.app                                # terminal 2: reads data/
sudo bash attacks/demo.sh scan                                                 # terminal 3: attack
```

Then open http://127.0.0.1:5000 in the Windows browser (WSL forwards localhost).

- Run the dashboard with `sudo` as well. The engine runs as root and creates
  `data/commands.jsonl` as root, so without sudo the buttons report
  "cannot write data/commands.jsonl".
- The dashboard only listens on 127.0.0.1 because anyone who can open it can
  unblock an attacker. Use `--host 0.0.0.0` only inside the lab.

What the screen shows:

| Part | Where it comes from |
|---|---|
| Engine running / stopped | a `stats` event in the last 3 s |
| Packets/s, traffic, active sources | the latest `stats` event |
| Chart, blue line | `pps` from `stats`: packets the IPS inspected |
| Chart, orange line | change in `dropped_total`: packets the kernel dropped from blocked sources |
| Chart, red dashed lines | `block` events |
| Blocked sources | `blocked` in `stats` (the truth), with label, confidence and reasons from the `block` event |
| "0.25 s after the first alert" | time between the first `alert` and the `block` for that source |

Feature names in the reasons are translated to plain words in
`dashboard/static/app.js` (`REASONS`). Unknown names are shown with `_`
replaced by spaces.

`data/events.jsonl` keeps every run. The page starts fresh each time the IPS starts.

## 3. Measurements (Ubuntu, root)

```bash
sudo /opt/aips-venv/bin/python -m measure.run --detector rules      # the baseline
sudo /opt/aips-venv/bin/python -m measure.run --detector model      # once data/model.joblib exists
python -m measure.charts
```

Each trial builds its own throwaway network (the same as `tests/test_live.py`),
so it does not need Ahmad's lab and cannot be disturbed by it. Takes about
5 minutes with the defaults. Use `--only ttb`, `--only fp` or `--only throughput` to rerun one part.

| Measurement | How |
|---|---|
| Time to block | start the attack, time until the `block` event for the attacker. 5 port scans (nmap) and 5 SYN floods (nping), each in a fresh network. Also checks the normal user can still load the page |
| False positives | 60 s of only normal traffic (fast clicking, a large download, 4 parallel downloads), blocking on. Counts alerts and blocks on the normal user |
| Throughput and latency | iperf3 (curl if iperf3 is missing) and ping from the normal user, with no IPS, detect only and blocking |

Output in `docs/results/`: `results_<detector>.json`, a readable
`results_<detector>.md` table, `timeline_<attack>_<detector>.jsonl`, and after
`measure.charts` the PNGs: `time_to_block.png` (rules vs. model side by side
once both exist), `throughput.png`, and `timeline_*.png`.

Things to say honestly in the report:
- Time to block is measured from starting the attack command, so it includes nmap/nping start-up (a few ms).
- Throughput through NFQUEUE in Python is expected to be far below "no IPS". That is the line-rate limitation PLAN.md mentions.
- One laptop, virtual network: absolute numbers will differ on real hardware.

The attack commands are in `ATTACKS` at the top of `measure/run.py`. Switch
them to Ahmad's scripts in `attacks/` when those exist, so the measured attacks
are the same as the demo ones.

## 4. Backup demo video

Record the screen with OBS (or Win+G on Windows) at 1920×1080, following the
demo script in PLAN.md section 8:

1. Dashboard with the normal user browsing: nothing blocked, "Engine running".
2. Switch to **Detect only**, run the port scan: an alert appears, nothing is blocked.
3. Switch to **Block**, repeat: blocked, and the orange "dropped" line rises.
4. SYN flood: blocked; show the normal user's page still loading in a second window.
5. Point to the reasons shown on the blocked source, then show the `docs/results/` charts.

Record it with the **real** engine, not the simulation. If a simulated clip is
ever used, the "Simulated data" badge must stay visible.
