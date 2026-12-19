# AI-Powered IPS: Project Plan

## 1. What we are building

An **Intrusion Prevention System (IPS)** sits between a network and its users, watches the traffic passing through, and blocks attacks as they happen. An IDS (Intrusion *Detection* System) only raises an alert; an IPS also drops the traffic.

Traditional systems compare traffic against a list of known attack signatures. Ours looks at **behaviour** (how many connections per second, how many different ports, how many failed connections) and a machine learning model decides whether that behaviour is normal or an attack.

**Demo in one sentence:** we attack a web server, the dashboard shows the AI recognising the attack, and the attacker is cut off while a normal user keeps browsing.

## 2. Scope

| In scope | Out of scope |
|---|---|
| Port scan, SYN flood, SSH/login brute force, HTTP flood | Malware, phishing, SQL injection (needs payload inspection) |
| IPv4 TCP, UDP, ICMP | IPv6, decrypting HTTPS |
| Virtual lab on one laptop | Deployment on a real network |
| Measured throughput and latency | True hardware line rate (needs C/eBPF or special hardware) |

The brief mentions "line rate". A Python system will not reach that on a fast link, so we measure and report what ours can handle.

## 3. Architecture

Everything runs in one Linux environment (WSL2). Linux *network namespaces* act as separate computers without needing several virtual machines.

```
 [attacker]  10.0.1.10 --+
                         +--> [ IPS ] --> [web server] 10.0.2.10
 [normal user] 10.0.1.20 +       |
                                 +--> [dashboard in browser]
```

What happens to a packet inside the IPS:

1. **Capture**: the Linux firewall hands each packet to our program (NFQUEUE) and waits for a verdict.
2. **Blocklist check**: if the source is already blocked, drop immediately. This is the fast path.
3. **Feature extraction**: update the running statistics for that source over a short sliding window.
4. **Classification**: a few times per second, the Random Forest scores each active source. It does not run on every packet, which would be too slow.
5. **Action**: if confidence is high for two checks in a row, block the source for 60 seconds and log the reason.

Consequence to state openly: the first packets of an attack get through before it is recognised. We measure this as **time to block**.

Safety features: a whitelist, automatic unblocking, and a "detect only" mode.

## 4. Machine learning

**Model:** Random Forest. It is fast, works well on tabular data, and can show which features mattered.

**Features (about 15, per source, per window):** packets/s, bytes/s, mean and variation of packet size, SYN/ACK/RST ratios, unique destination ports, new connections/s, unanswered connection ratio, time between packets, protocol mix.

**Data, used in two separate experiments:**

| | A. Public benchmark | B. Live model |
|---|---|---|
| Data | CICIDS2017 (prepared CSV files) | Traffic we generate and label in our lab |
| Purpose | Show the method works on a recognised dataset | The model that runs in the IPS |

Why not simply deploy model A? Its features come from a different tool and network, so its accuracy would not carry over to ours. Model B is trained using **the same feature code** that runs live.

**Avoiding misleading results:**
- Split train and test by *recording session*, not by random rows. Otherwise near-identical rows land in both sets and accuracy looks falsely perfect.
- Include heavy but legitimate traffic (large downloads, fast browsing) so the model does not learn "busy means attack".
- Never use IP addresses as a feature.
- Report precision, recall, F1, confusion matrix and false positive rate, not only accuracy.
- Compare against a simple fixed-threshold rule, to show whether the AI adds anything.

## 5. Tools

Python, scapy / NetfilterQueue, scikit-learn, pandas, Flask (dashboard), nmap, hping3, hydra, pytest.

## 6. Build phases

Each phase ends with something that can be shown.

| # | Phase | Done when |
|---|---|---|
| 0 | Environment: WSL2, Ubuntu, packages | NFQUEUE test drops a ping |
| 1 | Virtual lab | Normal user can load the web page through the IPS machine |
| 2 | Inline IPS with manual blocklist | A manually blocked source is cut off, others are not |
| 3 | Feature extractor with tests | Scan and normal traffic show clearly different numbers |
| 4 | Traffic generation and dataset | Labelled CSV covering normal traffic and all 4 attacks |
| 5 | Train and evaluate models A and B | Metrics, plots and saved model |
| 6 | Connect the model to the IPS | A live port scan is blocked automatically |
| 7 | Dashboard | Live traffic, alerts, blocklist, unblock button |
| 8 | Measurement | Time to block, false positives, throughput with and without IPS |
| 9 | Slides, report, rehearsed demo, backup video | Full run-through without surprises |

**Minimum version to pass:** phases 0-6 with port scan and SYN flood, plus slides. If time runs short, cut experiment A first, then the HTTP flood and brute force attacks.

**If time is left over:** Isolation Forest to flag attack types it was never trained on.

## 7. Folder layout

```
lab/         create and remove the virtual network
ips/         capture, features, detector, blocker, main program
ml/          dataset building, training, evaluation
attacks/     attack and normal traffic scripts (lab only)
dashboard/   Flask app
tests/
docs/        slides, report, results
```

## 8. Demo script (about 5 minutes)

1. Show the dashboard with a normal user browsing. Nothing is blocked.
2. Turn the IPS to "detect only" and run a port scan: it succeeds, with an alert.
3. Turn blocking on and repeat: the scan is cut off.
4. Run a SYN flood: the attacker is blocked and the normal user still loads the page.
5. Show *why* it was blocked (the top features), then the measured results.

## 9. Risks

| Risk | Plan |
|---|---|
| NFQUEUE not supported by the WSL kernel | Tested in phase 0. Fallback: our program forwards packets between the two interfaces itself |
| Normal users get blocked | Two checks in a row, confidence threshold, whitelist, auto-unblock |
| Python too slow under a flood | Blocklist moved into the kernel firewall (ipset) |
| Live demo fails | Recorded backup video |
| Laptop has 8 GB RAM | Namespaces instead of VMs; load a sample of CICIDS2017 |

**Ethics:** attack tools are used only inside the isolated virtual lab, never against real networks or other people's devices.

## 10. Likely questions from the examiner

- *Why Random Forest and not deep learning?* Fast on a CPU, needs less data, and its decisions can be explained.
- *How is this different from Snort?* Snort mainly matches known signatures; ours classifies behaviour. In practice they complement each other.
- *What if an attacker goes slowly?* A slow scan can stay under our short window. This is a real limitation.
- *What if the source address is faked?* Blocking by source is then weak and could hit an innocent address. Also a real limitation; SYN cookies are the usual defence.
