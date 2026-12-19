"""Kernel side of the IPS, using nftables.

Blocked sources are dropped by the kernel before they reach Python, so a
flood from a blocked attacker costs us almost nothing. Each block carries a
timeout, so it expires even if the IPS crashes.
"""
import ipaddress
import json
import subprocess

TABLE = "aips"

# "bypass" lets traffic through when the IPS is not running.
RULES = f"""
table ip {TABLE}
delete table ip {TABLE}
table ip {TABLE} {{
    set blocked {{ type ipv4_addr; flags timeout; }}
    counter dropped {{ }}
    chain forward {{
        type filter hook forward priority 0; policy accept;
        ip saddr @blocked counter name dropped drop
        queue flags bypass to %d
    }}
}}
"""


class Firewall:
    def __init__(self, queue=0):
        self.queue = queue

    def install(self):
        self._nft(RULES % self.queue)

    def remove(self):
        self._nft(f"delete table ip {TABLE}", check=False)

    def block(self, ip, seconds):
        self._nft(f"add element ip {TABLE} blocked {{ {_clean(ip)} timeout {int(seconds)}s }}")

    def unblock(self, ip):
        # The kernel may already have expired the entry, which is fine.
        self._nft(f"delete element ip {TABLE} blocked {{ {_clean(ip)} }}", check=False)

    def dropped(self):
        """Packets dropped so far because their source was blocked."""
        result = subprocess.run(["nft", "-j", "list", "counter", "ip", TABLE, "dropped"],
                                capture_output=True, text=True, check=True)
        return next(item["counter"]["packets"]
                    for item in json.loads(result.stdout)["nftables"] if "counter" in item)

    @staticmethod
    def _nft(script, check=True):
        result = subprocess.run(["nft", "-f", "-"], input=script, capture_output=True, text=True)
        if check and result.returncode:
            raise RuntimeError(f"nft failed: {result.stderr.strip()}")


def _clean(ip):
    """Only real IPv4 addresses may reach the firewall command."""
    return str(ipaddress.IPv4Address(ip))
