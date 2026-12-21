# Lab, Attacks and Recordings: Design

Owner: Ahmad. Approved by Ahmad on 2026-12-20. Part of the AI-Powered IPS project ([PLAN.md](../PLAN.md), [TEAM.md](../TEAM.md)). Usage notes are added at the end when the work is done.

## Intent

The model Hassan trains is only as good as the traffic it learns from, and the demo only works if the attacks are real. This part builds the virtual network, the services that get attacked, the attack and normal-traffic scripts, and a recorder that turns each run into a labelled `.pcap` that `ml/dataset.py` can read without changes.

## Goals

- One command starts the lab; one command stops it.
- Attacks use real tools (nmap, hping3, hydra, ab), so the traffic looks like what an examiner would expect.
- Labelled recordings: 8 `normal` sessions and 6 of each of `portscan`, `synflood`, `bruteforce`, `httpflood`, with different speeds and options inside each type, so the train/test split by session is meaningful.
- Normal traffic includes the hard cases: large downloads and fast clicking, from both the normal user and the attacker's address, plus ping and UDP, so the model cannot learn "busy means attack" or "UDP means scan".
- The same lab runs the live demo: Moazzam's IPS engine sits in `aips-ips` and blocks the attacker.

## Non-goals and anti-goals

- Not a general lab framework, not IPv6, not HTTPS, not spoofed source addresses (blocking by source is a known limitation; see PLAN.md section 10).
- Not a failure if the data is "too clean": we report that honestly rather than hiding it.
- Anti-goal: an attack script that can be pointed at a real network. The guard refuses anything outside the lab.
- Anti-goal: touching other people's folders (`ips/`, `ml/`, `dashboard/`, `scripts/`).

## Constraints (agreed interfaces, not up for change here)

- Topology and addresses as in Moazzam's `tests/test_live.py`: attacker 10.0.1.10, normal user 10.0.1.20, server 10.0.2.10, IPS machine with bridge `br0` 10.0.1.1/24 towards the clients and 10.0.2.1/24 towards the server.
- Recording (Hassan's notes in TEAM.md and the reader in `ml/dataset.py`): on the IPS machine, on the one interface towards the server (`srv`), `tcpdump -s 128 -w`, pcap not pcapng, never `-i any`.
- File names `data/raw/<label>_<NN>.pcap`, labels `normal`, `portscan`, `synflood`, `bruteforce`, `httpflood`.
- In an attack recording every source except 10.0.1.20 counts as the attacker, so the attacker does nothing but attack. The normal user may browse at the same time.
- Recordings are never committed (`data/` and `*.pcap` are ignored); they go to the team drive.

## Approaches considered

1. **Real tools in network namespaces, recorded with tcpdump (chosen).** Same topology the engine is tested on; traffic is real; the demo reuses it. Costs root and a few apt packages.
2. Synthetic packets built with scapy. Needs no root, but the traffic is whatever I imagine, the engine never sees it, and the examiner's first question would be "is this real?". Rejected.
3. VMs or containers. Heavier on an 8 GB laptop and nothing is gained over namespaces. Rejected (PLAN.md section 9 already decided this).

Smaller decisions, all mine:

- **SSH target:** a small paramiko server instead of OpenSSH. OpenSSH needs a real account with a weak password on the WSL install and a system service. The paramiko server accepts one lab password, closes a connection after 6 failed tries like OpenSSH's `MaxAuthTries`, and announces an OpenSSH banner. If hydra cannot talk to it, the fallback is a paramiko-based client (decided in Task 9 of the plan).
- **Bash for the network, Python for the rest:** `lab/lab.sh` is about 100 lines of `ip` commands that are easy to explain in the presentation; services, attacks and the recorder are Python so they can be unit-tested.
- **Source branch:** `ahmad/lab-and-attacks`, cut from `origin/hassan/features-model` (which contains Moazzam's engine commits), because I validate recordings with Hassan's `ml.dataset`.

## What the builder decides

Exact nmap/hping3/hydra/ab options per profile (within the table in the plan), page and asset contents of the test website, wordlist contents, and internal structure of the recorder.

---

# Using it

Everything below runs on the Ubuntu (WSL) machine, from the repository folder. The lab, the attacks and the
recorder need root, so each command starts with `sudo`. The attacks only ever run inside the lab: every attack
script checks that it is inside the `aips-att` or `aips-usr` network namespace and that the target is in
`10.0.2.0/24`, and refuses otherwise.

## Install (once)

```bash
sudo bash scripts/setup_ubuntu.sh   # Moazzam's: the Python environment /opt/aips-venv
sudo bash lab/setup.sh              # nmap, hping3, hydra, apache2-utils (ab), tcpdump, paramiko, ...
```

`lab/setup.sh` ends with `lab tools ready` when every tool is found.

## The lab

```bash
sudo bash lab/lab.sh up        # build everything and start the servers (safe to run twice)
sudo bash lab/lab.sh status    # is it all there? exit code 0 means yes
sudo bash lab/lab.sh exec att  ping -c1 10.0.2.10     # run a command on one machine: att usr ips srv
sudo bash lab/lab.sh shell usr # a shell on one machine
sudo bash lab/lab.sh down      # remove everything
```

| Machine | Namespace | Address | What runs there |
|---|---|---|---|
| attacker | `aips-att` | 10.0.1.10 | the attack tools |
| normal user | `aips-usr` | 10.0.1.20 | the normal traffic script |
| IPS | `aips-ips` | 10.0.1.1 and 10.0.2.1 | forwards traffic; Moazzam's engine and tcpdump run here |
| server | `aips-srv` | 10.0.2.10 | web server (80), SSH (22), UDP echo (53) |

The web server has a front page, 20 inner pages with images, downloads of any size up to 200 MB
(`/download/50mb.bin`), a search page and a login form (`labuser` / `labpass`). The SSH server is a small
paramiko server that accepts the same login and logs every attempt to `/run/aips-lab/ssh.log`.
Server logs are in `/run/aips-lab/`.

## Attacks

```bash
sudo bash lab/lab.sh exec att python3 -m attacks.run portscan syn_fast --duration 30
```

Each attack has several **profiles**: the same attack with different tools and settings, so that the model
learns the attack and not one tool setting. `--duration` is the longest it may run; the tool is stopped
then (this is normal and not an error).

**Port scan** (`nmap`): `syn_default` SYN scan, ports 1-1024; `syn_fast` all 65535 ports at up to 3000 packets/s;
`syn_slow` 60 packets/s; `connect` full TCP connections; `xmas` FIN+PSH+URG packets, no SYN at all; `udp` UDP scan.

**SYN flood** (`hping3`, `nping`): `hping_500`, `hping_2000`, `hping_8000` SYN/s to the web port; `hping_closed_port`
to a port nobody listens on; `hping_halfopen` never answers the SYN-ACKs (the attacker's own RST packets are
dropped while it runs); `nping_5000` 5000 SYN/s with nping.

**Brute force** (`hydra`, word lists in `data/wordlists/`, made automatically): `ssh_t1`, `ssh_t4`, `ssh_t16` SSH
guesses at 1, 4 and 16 in parallel; `ssh_users_t6` 10 user names x 2000 passwords; `ssh_hit_t4` the password is in
the list, so the attack succeeds; `http_form_t8` guesses the web login form.

**HTTP flood** (`ab`): `ab_c10`, `ab_c50`, `ab_c200` front page with 10, 50 and 200 clients; `ab_keepalive_c20` reuses
connections; `ab_search_c50` the search page; `ab_page_c100` one inner page.

## Normal traffic

```bash
sudo bash lab/lab.sh exec usr python3 -m attacks.normal mixed --duration 60
```

Activities: `browse` (pages with their images, with reading pauses), `fast_clicks` (many pages in quick
succession, like someone refreshing or clicking through), `download` (files of 10-50 MB at 5-20 MB/s),
`chatter` (UDP lookups, pings, an occasional SSH login) and `mixed` (all of them). They are random but repeatable
with `--seed`.

## Recording

The IPS engine must **not** be running while recording: it would block the attacker and cut the recording short.

```bash
sudo python3 -m attacks.record --list                       # the plan: 8 normal, 6 of each attack
sudo python3 -m attacks.record --label normal --label portscan --label synflood
sudo python3 -m attacks.record --all
sudo python3 -m attacks.record --session portscan_03 --force   # record one again
sudo python3 -m attacks.record --all --quick                 # short test run, into --out somewhere else
```

Files land in `data/raw/<label>_<NN>.pcap` (tcpdump `-s 128`, on the IPS machine's interface towards the
server). In an attack session the attacker does nothing but attack, and the normal user browses at the same time,
so the model sees both side by side. The recorder checks each file (right format, packets from the right
addresses, enough packets) before keeping it; a bad one is moved to `data/raw/failed/` and the others go on.
`data/` is git-ignored: recordings are shared as a zip, not through git.

`data/raw/manifest.csv` has one line per session: label, attack profile, what the normal user did, seconds,
packets in total and per source, bytes and the time. To keep sessions apart for testing, Hassan splits by
the `session` column, never by packet.

## Demo

**Needs a kernel with nftables queue support.** The stock WSL2 kernel is built without it
(`CONFIG_NFT_QUEUE is not set`), so Moazzam's engine cannot start there: its firewall rule fails with
"Could not process rule: No such file or directory ... queue flags bypass to 0". Check with
`zcat /proc/config.gz | grep NFT_QUEUE`. The lab, the attacks and the recordings do not need it (tcpdump is
enough), but the live demo does: use a Linux machine or VM, or a WSL kernel built with it.

```bash
sudo bash lab/lab.sh exec ips /opt/aips-venv/bin/python -m ips.main   # in one terminal
sudo bash attacks/demo.sh scan      # port scan of all ports, 25 s
sudo bash attacks/demo.sh flood     # SYN flood, 20 s
sudo bash attacks/demo.sh browse    # the normal user, 90 s (run next to scan or flood)
sudo bash attacks/demo.sh all       # scan, 40 s pause until the block runs out, flood
```

## What each attack looks like on the wire

- **Port scan:** one source sends one SYN to each of many different destination ports in a very short time;
  nearly all are answered with RST, so the server sends many resets back. A normal user talks to one or two ports.
- **SYN flood:** one source sends thousands of SYN packets per second to the same port and never finishes a
  connection (no ACK, no data). The number of SYN packets per second is the signal, not the number of ports.
- **Brute force:** many short SSH (or login-form) connections from one source to one port, each ending after a
  single failed guess. The pattern is a steady stream of new connections with very little data in each.
- **HTTP flood:** many complete, valid web requests from one source at a rate no person produces. Every single
  packet is legitimate, which is why a rule that counts SYN packets or ports does not see it.
- **Normal traffic:** fewer connections, longer pauses, larger answers than requests; a download is one long
  connection with a lot of data, which must not be mistaken for a flood.

## Limitations (to say honestly in the report)

- Very slow scans are not recorded: they would need hours. Even the slowest port-scan profile (60 packets/s) is above the rule's threshold of 50 ports in 2 s (about 25 ports/s), and the recordings confirm the rule flags it.
- All attacks come from one real address. There is no spoofed source and no distributed attack.
- The SSH server is paramiko, not OpenSSH. It behaves like one for login attempts, but timing and the
  handshake are not identical.
- One server, one web application, one network: the model has learnt this lab, and the report should not
  claim more than that.
- The recorded sessions are few (32) and short (30-60 s each), recorded on one machine.
- The lab and the recordings work on stock WSL2, but the IPS engine (and so the demo) needs nftables
  queue support, which stock WSL2 lacks (see Demo).
- The server logs are in `/run/aips-lab/`, which does not survive a reboot.
