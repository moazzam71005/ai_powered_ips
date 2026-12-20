# Team Division

Work split for the AI-Powered IPS. Read [PLAN.md](PLAN.md) first for what we are building and why.

## Who owns what

| Member | Area | Folders | Shows in the demo |
|---|---|---|---|
| **Moazzam** | IPS engine and integration | `ips/` (except `features.py`) | An attacker being cut off |
| **Ahmad** | Virtual lab, attacks, traffic recording | `lab/`, `attacks/` | Launches the attacks |
| **Hassan** | Features and machine learning | `ips/features.py`, `ml/` | Why the AI made its decision |
| **Arshia** | Dashboard and measurements | `dashboard/`, `docs/results/` | Live screen and the results |

Owning an area means making sure it works and being able to explain it. Asking others for help is fine.

## Tasks

### Moazzam: IPS engine
- [x] Capture packets with NFQUEUE and accept or drop them
- [x] Blocklist: block for 60 s, auto-unblock, whitelist
- [x] "Detect only" and "block" modes
- [ ] Load the model and block after two high-confidence results in a row (code ready, waiting for the trained model)
- [x] Write events for the dashboard
- [ ] Connect everyone's parts and keep `main` working

**Done when:** a live port scan is blocked automatically and the normal user is not.

### Ahmad: lab and attacks
- [x] Script to create and remove the virtual network (attacker, normal user, IPS, server)
- [x] Web server and SSH login target inside the lab
- [x] Attack scripts: port scan, SYN flood, brute force, HTTP flood
- [x] Normal traffic script: browsing, large downloads, fast clicking
- [x] Record several separate sessions of each type, labelled

**Done when:** one command starts the lab, and labelled recordings exist for normal traffic and all 4 attacks.

How to use it, and the 32 recordings (`data/raw/`, listed in `manifest.csv`): [docs/lab_and_attacks.md](docs/lab_and_attacks.md). Start the lab with `sudo bash lab/lab.sh up`.

### Hassan: features and model
- [x] Feature extractor (about 15 features per source) with tests
- [ ] Turn Ahmad's recordings into a training CSV (code ready, waiting for recordings)
- [ ] Train the Random Forest, with train and test split by recording session (code ready, waiting for recordings)
- [ ] Evaluate: precision, recall, F1, confusion matrix, false positive rate (code ready, waiting for recordings)
- [ ] Compare with a simple fixed-threshold rule (code ready, waiting for recordings)
- [x] Separate experiment on CICIDS2017

**Done when:** `model.joblib` is saved, with plots and an honest metrics table.

### Arshia: dashboard and measurements
- [ ] Dashboard: live traffic, alerts with reasons, blocked list, unblock button, mode switch
- [ ] Build it on fake events first, then switch to real ones
- [ ] Measure time to block, false positives, and throughput with and without the IPS
- [ ] Charts of the results for the slides
- [ ] Record the backup demo video

**Done when:** an attack appears on screen live and the measured results are in `docs/results/`.

### Everyone
- [ ] Write the slides and report section for your own area
- [ ] Attend at least two full demo rehearsals
- [ ] Understand the whole system well enough to answer basic questions

## How the parts connect

Agree on these first. They let everyone work at the same time without waiting. Tell the group before changing one.

| From → to | Agreement |
|---|---|
| Ahmad → Hassan | Recordings named `data/raw/<label>_<session>.pcap`, e.g. `portscan_03.pcap` |
| Hassan → Moazzam | `FeatureExtractor.update(packet)` and `.compute(src_ip)`, which returns a dictionary of features |
| Hassan → Moazzam | `data/model.joblib`, containing the model and its ordered feature names |
| Moazzam → Arshia | One JSON event per line in `data/events.jsonl` |
| Arshia → Moazzam | Unblock and mode commands, one JSON per line in `data/commands.jsonl` |

Labels: `normal`, `portscan`, `synflood`, `bruteforce`, `httpflood`

Example event:
```json
{"time": 1767000000.0, "type": "block", "src": "10.0.1.10", "label": "portscan", "confidence": 0.97, "reasons": ["unique_ports", "unanswered_ratio"]}
```
Event types: `stats` (every second), `alert`, `block`, `unblock`, `mode`, `error`

Commands the engine accepts:
```json
{"cmd": "mode", "mode": "detect"}
{"cmd": "mode", "mode": "block"}
{"cmd": "block", "src": "10.0.1.10"}
{"cmd": "unblock", "src": "10.0.1.10"}
```

**For Hassan:**
- `packet` is the `Packet` in `ips/packet.py`: `time, src, dst, proto, sport, dport, flags, size`. Use its `parse()` on the recordings too, so training and live features match.
- `update` also receives the server's replies, so unanswered connections can be counted.
- Forget old sources in `update`. A flood with fake addresses would otherwise fill the memory.
- `model.joblib` holds `{"model": ..., "features": [...], "baseline": {...}}`. `baseline` is optional: the typical value of each feature for normal traffic. It makes the "reasons" specific to each attack.

**Running the engine** (Ubuntu, from the project folder):
```bash
sudo bash scripts/setup_ubuntu.sh     # once
sudo bash scripts/test.sh             # all tests
sudo /opt/aips-venv/bin/python -m ips.main --detector rules   # inside the lab's IPS machine
```
`--detector rules` uses fixed thresholds, not AI. It is for working before the model exists, and is the baseline to compare the AI with.

**For Ahmad, when recording:**
- Record on the IPS machine, on the one interface that leads to the server: `tcpdump -i <interface> -s 128 -w data/raw/portscan_01.pcap`. Not `-i any`, which captures each packet more than once. Save as pcap, not pcapng.
- Make at least 4 separate recordings of each type, with different speeds and options. About 30% of them are kept for testing only.
- In an attack recording, every source except the normal user (10.0.1.20) counts as the attacker. So the attacker must do nothing but attack, and the normal user may browse at the same time.

**Training the model** (Ubuntu, so that the model loads in the IPS; run `setup_ubuntu.sh` again first, it now installs pandas and matplotlib):
```bash
/opt/aips-venv/bin/python -m ml.dataset   # data/raw/*.pcap -> data/dataset.csv
/opt/aips-venv/bin/python -m ml.train     # -> data/model.joblib, and docs/results/live_*
/opt/aips-venv/bin/python -m ml.cicids    # data/cicids2017/*.csv -> docs/results/cicids2017_*
```
After any change to `ips/features.py`, run the first two again.

## Order of work

| Stage | Moazzam | Ahmad | Hassan | Arshia |
|---|---|---|---|---|
| **1. Basics** | Drop a test packet | Lab running | Feature extractor and tests | Dashboard on fake events |
| **2. Core** | Blocklist and modes | Attacks and recordings | First model (port scan, SYN flood) | Dashboard on real events |
| **3. Connect** | Model running in the IPS | Remaining attacks, more recordings | Final model and evaluation | Measurement scripts |
| **4. Finish** | Fix bugs | Demo script | CICIDS2017 experiment | Results, charts, video |

**Watch for delays here:** Hassan cannot train until Ahmad has recordings, so port scan, SYN flood and normal traffic should be recorded first.

## Presentation split

| Part | Speaker |
|---|---|
| The problem, what an IPS is, architecture | Moazzam |
| The lab and the attacks | Ahmad |
| How the AI decides, and how accurate it is | Hassan |
| Live dashboard, results, limitations | Arshia |

During the live demo, Ahmad runs the attacks, Arshia shows the dashboard, Moazzam runs the IPS and Hassan explains the decision on screen.

## Working together on Git

- One branch per task, e.g. `ahmad/port-scan`. Do not push directly to `main`.
- Another member checks each pull request before it is merged.
- Do not commit recordings or datasets; they are too large. Share them through a drive folder.
- Run attack scripts **only inside the lab**, never on university, home or other networks.
