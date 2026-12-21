#!/bin/bash
# The virtual lab: four "computers" on one laptop, built from Linux network
# namespaces.
#
#   [attacker] 10.0.1.10 --+
#                          +--> [ IPS machine ] --> [ server ] 10.0.2.10
#   [user]     10.0.1.20 --+      (bridge br0)
#
# Usage (needs root):
#   sudo bash lab/lab.sh up                  build the lab and start the servers
#   sudo bash lab/lab.sh down                stop the servers and remove the lab
#   sudo bash lab/lab.sh status              what exists, and can the user reach the server?
#   sudo bash lab/lab.sh exec att CMD...     run a command on one machine (att, usr, ips, srv)
#   sudo bash lab/lab.sh shell usr           open a shell on one machine
#
# The names and addresses below are the same as in lab/config.py and in
# tests/test_live.py (a test keeps this file and config.py in step).
set -euo pipefail

NS_ATT=aips-att
NS_USR=aips-usr
NS_IPS=aips-ips
NS_SRV=aips-srv
ATTACKER=10.0.1.10
USER_IP=10.0.1.20
SERVER=10.0.2.10
CLIENT_GW=10.0.1.1
SERVER_GW=10.0.2.1
SRV_IFACE=srv
STATE_DIR=/run/aips-lab

ALL_NS="$NS_ATT $NS_USR $NS_IPS $NS_SRV"
SERVICES="web udp ssh"
ROOT=$(cd "$(dirname "$0")/.." && pwd)

need_root() {
    [ "$(id -u)" = 0 ] || { echo "Run this with sudo: sudo bash lab/lab.sh $*" >&2; exit 1; }
}

ns_exists() {
    ip netns list | awk '{print $1}' | grep -qx "$1"
}

has_link() {   # has_link NAMESPACE INTERFACE
    ip -n "$1" link show "$2" >/dev/null 2>&1
}

# A client machine: eth0 inside it, joined to the IPS machine's bridge.
link_client() {   # link_client NAME NAMESPACE ADDRESS
    local name=$1 ns=$2 address=$3
    has_link "$ns" eth0 && return
    # Made from inside the machine's own namespace: "ip link add eth0 netns ..." from the host
    # checks the name eth0 on the host first, and fails there (WSL has its own eth0).
    ip -n "$ns" link add eth0 type veth peer name "$name" netns "$NS_IPS"
    ip -n "$ns" addr add "$address/24" dev eth0
    ip -n "$ns" link set eth0 up
    ip -n "$NS_IPS" link set "$name" master br0
    ip -n "$NS_IPS" link set "$name" up
    ip -n "$ns" route add default via "$CLIENT_GW"
}

link_server() {
    has_link "$NS_SRV" eth0 && return
    ip -n "$NS_SRV" link add eth0 type veth peer name "$SRV_IFACE" netns "$NS_IPS"
    ip -n "$NS_SRV" addr add "$SERVER/24" dev eth0
    ip -n "$NS_SRV" link set eth0 up
    ip -n "$NS_SRV" route add default via "$SERVER_GW"
    ip -n "$NS_IPS" addr add "$SERVER_GW/24" dev "$SRV_IFACE"
    ip -n "$NS_IPS" link set "$SRV_IFACE" up
}

up_net() {
    local ns
    for ns in $ALL_NS; do
        ns_exists "$ns" || ip netns add "$ns"
        ip -n "$ns" link set lo up
    done
    if ! has_link "$NS_IPS" br0; then
        ip -n "$NS_IPS" link add br0 type bridge
        ip -n "$NS_IPS" addr add "$CLIENT_GW/24" dev br0
    fi
    ip -n "$NS_IPS" link set br0 up
    link_client att "$NS_ATT" "$ATTACKER"
    link_client usr "$NS_USR" "$USER_IP"
    link_server
    ip netns exec "$NS_IPS" sysctl -qw net.ipv4.ip_forward=1
}

# The servers run inside the server machine: python3 -m lab.services.NAME,
# with its process id in $STATE_DIR/NAME.pid and its output in NAME.log.
service_running() {
    local pidfile="$STATE_DIR/$1.pid"
    [ -f "$pidfile" ] && kill -0 "$(cat "$pidfile")" 2>/dev/null
}

start_service() {
    local name=$1
    service_running "$name" && return
    mkdir -p "$STATE_DIR"
    (
        cd "$ROOT"
        # "ip netns exec" replaces itself with python, so $! is the server's own pid.
        nohup ip netns exec "$NS_SRV" "${AIPS_PY:-python3}" -m "lab.services.$name" \
            >>"$STATE_DIR/$name.log" 2>&1 &
        echo $! >"$STATE_DIR/$name.pid"
    )
}

wait_for_tcp() {   # wait_for_tcp PORT: up to 5 seconds
    local _
    for _ in $(seq 50); do
        ip netns exec "$NS_SRV" bash -c "exec 3<>/dev/tcp/127.0.0.1/$1" 2>/dev/null && return
        sleep 0.1
    done
    echo "server on port $1 did not start, see $STATE_DIR/*.log" >&2
    return 1
}

start_services() {
    local name
    for name in $SERVICES; do start_service "$name"; done
    wait_for_tcp 80
    wait_for_tcp 22
}

stop_services() {
    local pidfile pid _
    for pidfile in "$STATE_DIR"/*.pid; do
        [ -f "$pidfile" ] || continue
        pid=$(cat "$pidfile")
        kill "$pid" 2>/dev/null || true
        # Wait until it has really gone (up to 5 s): an "up" right after a "down"
        # must not find the old server still holding the port.
        for _ in $(seq 50); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        kill -9 "$pid" 2>/dev/null || true
        rm -f "$pidfile"
    done
}

down_net() {
    stop_services
    local ns
    for ns in $ALL_NS; do
        if ns_exists "$ns"; then
            # Whatever still runs inside (servers, a forgotten tcpdump) would keep the namespace alive.
            ip netns pids "$ns" | xargs -r kill 2>/dev/null || true
            ip netns del "$ns" 2>/dev/null || true
        fi
    done
}

status() {
    local ns bad=0
    for ns in $ALL_NS; do
        if ns_exists "$ns"; then echo "$ns: exists"; else echo "$ns: MISSING"; bad=1; fi
    done
    if [ "$bad" = 0 ]; then
        if ip netns exec "$NS_USR" ping -c1 -W1 "$SERVER" >/dev/null 2>&1; then
            echo "user -> server: reachable"
        else
            echo "user -> server: NOT reachable"; bad=1
        fi
    fi
    local name
    for name in $SERVICES; do
        if service_running "$name"; then echo "$name server: running"; else echo "$name server: NOT running"; bad=1; fi
    done
    return $bad
}

machine() {   # machine att|usr|ips|srv  -> namespace name
    case "$1" in
        att) echo "$NS_ATT" ;; usr) echo "$NS_USR" ;; ips) echo "$NS_IPS" ;; srv) echo "$NS_SRV" ;;
        *) echo "unknown machine '$1' (use att, usr, ips or srv)" >&2; exit 2 ;;
    esac
}

command=${1:-}
case "$command" in
    up)     need_root "$@"; up_net; start_services; echo "lab is up" ;;
    down)   need_root "$@"; down_net; echo "lab is down" ;;
    status) need_root "$@"; status || exit 1 ;;
    exec)   need_root "$@"; ns=$(machine "${2:?usage: lab.sh exec att|usr|ips|srv COMMAND...}"); shift 2
            exec ip netns exec "$ns" "$@" ;;
    shell)  need_root "$@"; ns=$(machine "${2:?usage: lab.sh shell att|usr|ips|srv}")
            exec ip netns exec "$ns" "${SHELL:-bash}" ;;
    *)      sed -n '2,/^set -/p' "$0" | grep '^#' | sed 's/^# \{0,1\}//'; [ -z "$command" ] || exit 2 ;;
esac
