#!/bin/bash
# The whole demo in one window: lab, IPS, dashboard, a normal user, and a menu
# of attacks. On Windows, double-click SentinelAI.bat. On Ubuntu:
#
#   sudo bash scripts/demo.sh
cd "$(dirname "$0")/.." || exit 1
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo: sudo bash scripts/demo.sh"; exit 1; }
PY=/opt/aips-venv/bin/python
URL=http://127.0.0.1:5000
ATTACKER=10.0.1.10
export PYTHONDONTWRITEBYTECODE=1 AIPS_PY=$PY
[ -x $PY ] || { echo "Not installed yet: sudo bash scripts/setup_ubuntu.sh"; exit 1; }
[ -f data/model.joblib ] || { echo "Put Hassan's model.joblib in the data folder first."; exit 1; }
if pgrep -f -- "-m (ips.main|dashboard.app)" >/dev/null; then
    echo "The IPS or the dashboard is already running. Close it first."; exit 1
fi

logs=$(mktemp -d)
groups=()
attack=
start() {   # start NAME COMMAND...: runs in the background in its own process group
    local name=$1; shift
    setsid "$@" </dev/null >"$logs/$name" 2>&1 &
    last=$!
}
stop() { [ -n "$1" ] && kill -TERM -- "-$1" 2>/dev/null; }
stop_attack() {   # and wait until its tools are really gone
    stop "$attack"; attack=
    for _ in $(seq 20); do
        [ -z "$(ip netns pids aips-att 2>/dev/null)" ] && return
        sleep 0.1
    done
    ip netns pids aips-att | xargs -r kill -KILL 2>/dev/null
}
finish() {
    trap - EXIT INT TERM HUP
    echo; echo "Stopping..."
    stop_attack
    for group in "${groups[@]}"; do stop "$group"; done
    wait 2>/dev/null
    bash lab/lab.sh down
    rm -rf "$logs"
    exit "${1:-0}"
}
trap finish EXIT INT TERM HUP
problem() { echo "$1 did not start:"; tail -n 15 "$logs/$2"; finish 1; }

lab() { bash lab/lab.sh exec "$@"; }
page() { [ "$(lab "$1" curl -s -m 3 -o /dev/null -w '%{http_code}' http://10.0.2.10/ </dev/null)" = 200 ] && echo "gets the page" || echo "gets NOTHING"; }
run_attack() {   # run_attack TEXT ARGUMENTS...
    local text=$1; shift
    stop_attack
    sleep 2.5   # the IPS looks at the last 2 seconds, so let the old attack pass
    # Release the attacker first, so there is no 60 s wait between attacks.
    echo "{\"cmd\": \"unblock\", \"src\": \"$ATTACKER\"}" >> data/commands.jsonl
    sleep 1
    start attack bash lab/lab.sh exec att $PY -m attacks.run "$@"; attack=$last
    echo "  $text started. Watch the dashboard."
}

echo "Starting SentinelAI, about 10 seconds..."
bash lab/lab.sh up >"$logs/lab" 2>&1 || problem "The lab" lab
start ips bash lab/lab.sh exec ips $PY -m ips.main; groups+=("$last")
start dashboard $PY -m dashboard.app; groups+=("$last")
for _ in $(seq 60); do
    curl -s -m 1 $URL/api/state | grep -q '"online": *true' && ready=1 && break
    sleep 0.5
done
if [ -z "${ready:-}" ]; then
    grep -q . "$logs/dashboard" && tail -n 5 "$logs/dashboard"
    problem "The IPS" ips
fi
start user bash -c "while :; do bash lab/lab.sh exec usr $PY -m attacks.normal browse --duration 90; sleep 1; done"
groups+=("$last")
/mnt/c/Windows/explorer.exe "$URL" >/dev/null 2>&1

while :; do
    cat <<MENU

  SentinelAI is running: $URL   (a normal user is browsing)

  1  Port scan             4  HTTP flood
  2  SYN flood             5  Proof: who can still open the website?
  3  Password guessing     6  Stop the attack
  q  Quit
MENU
    read -r -p "  Choose: " choice || finish
    case $choice in
        1) run_attack "Port scan" portscan syn_fast --duration 25 ;;
        2) run_attack "SYN flood" synflood hping_2000 --duration 20 ;;
        3) run_attack "Password guessing" bruteforce ssh_t4 --duration 20 ;;
        4) run_attack "HTTP flood" httpflood ab_c50 --duration 20 ;;
        5) echo "  Attacker:    $(page att)"; echo "  Normal user: $(page usr)" ;;
        6) stop_attack; echo "  Attack stopped." ;;
        q|Q) finish ;;
        *) echo "  Type 1 to 6, or q." ;;
    esac
done
