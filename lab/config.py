"""Names, addresses and ports of the virtual lab.

lab/lab.sh builds the network with the same values (a test keeps the two in
step). Everything here matches tests/test_live.py, so the IPS engine sees the
same network in the tests, in the recordings and in the demo.
"""

# One network namespace per machine. Each is a separate "computer" on this laptop.
NS = {"att": "aips-att", "usr": "aips-usr", "ips": "aips-ips", "srv": "aips-srv"}

ATTACKER = "10.0.1.10"
USER = "10.0.1.20"
SERVER = "10.0.2.10"
LAB_SERVER_NET = "10.0.2.0/24"   # the only place attack scripts may point at

# Inside the IPS namespace: the interface that leads to the server. Recordings
# are taken here, so every packet is seen once, in both directions.
SRV_IFACE = "srv"

CREDENTIALS = ("labuser", "labpass")   # the only login the SSH and web targets accept
HTTP_PORT = 80
SSH_PORT = 22
UDP_PORT = 53

STATE_DIR = "/run/aips-lab"   # pid files and logs of the services


def in_ns(host, *argv):
    """The command line that runs argv inside one of the lab machines."""
    return ["ip", "netns", "exec", NS[host], *argv]
