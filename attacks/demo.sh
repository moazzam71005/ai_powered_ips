#!/bin/bash
# Demo traffic for the presentation. Needs the lab (sudo bash lab/lab.sh up) and root.
#
#   sudo bash attacks/demo.sh scan     port scan from the attacker, 25 s
#   sudo bash attacks/demo.sh flood    SYN flood from the attacker, 20 s
#   sudo bash attacks/demo.sh browse   the normal user browsing, 90 s
#   sudo bash attacks/demo.sh all      scan, a 40 s pause (the block runs out), then flood
#
# Start the IPS first, in another terminal, inside the lab:
#   sudo bash lab/lab.sh exec ips /opt/aips-venv/bin/python -m ips.main
#
# To show that normal users are not hurt, run "browse" in one terminal while
# "scan" or "flood" runs in another.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT" || exit 1
PY="${AIPS_PY:-python3}"

usage() {
    sed -n '2,/^set -/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'
    exit 2
}

[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }
bash lab/lab.sh status >/dev/null 2>&1 || { echo "the lab is not up: sudo bash lab/lab.sh up" >&2; exit 1; }

scan()   { echo "port scan from the attacker (25 s)";   bash lab/lab.sh exec att "$PY" -m attacks.run portscan syn_fast --duration 25; }
flood()  { echo "SYN flood from the attacker (20 s)";   bash lab/lab.sh exec att "$PY" -m attacks.run synflood hping_2000 --duration 20; }
browse() { echo "the normal user browses (90 s)";       bash lab/lab.sh exec usr "$PY" -m attacks.normal browse --duration 90; }

case "${1:-}" in
    scan)   scan ;;
    flood)  flood ;;
    browse) browse ;;
    all)    scan; echo "pause 40 s, until the 60 s block runs out"; sleep 40; flood ;;
    *)      usage ;;
esac
