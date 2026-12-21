"""The safety catch: attack scripts refuse to run anywhere but inside the lab.

Two things must both be true:
  1. the script runs on the lab's attacker (or user) machine, not on the real computer;
  2. the target is a literal address inside the lab's server network, never a
     name, never anything else.
"""
import ipaddress
import os

from lab.config import LAB_SERVER_NET, NS

LAB_MACHINES = (NS["att"], NS["usr"])


class LabGuardError(RuntimeError):
    pass


def current_netns():
    """The name of the lab network namespace this process is in, or None.

    Compares this process's network namespace with the named ones in
    /run/netns, which is what `ip netns identify` does.
    """
    try:
        mine = os.stat("/proc/self/ns/net")
        names = sorted(os.listdir("/run/netns"))
    except OSError:
        return None
    for name in names:
        try:
            other = os.stat(f"/run/netns/{name}")
        except OSError:
            continue
        if (other.st_dev, other.st_ino) == (mine.st_dev, mine.st_ino):
            return name
    return None


def assert_in_lab(target):
    """Raise LabGuardError unless it is safe to attack `target` from here."""
    namespace = current_netns()
    if namespace not in LAB_MACHINES:
        raise LabGuardError(
            f"refusing to run: this is not one of the lab's client machines "
            f"(running in: {namespace or 'the real computer'}). "
            f"Start it inside the lab: sudo bash lab/lab.sh exec att <command>")
    try:
        address = ipaddress.IPv4Address(target)
    except ValueError:
        raise LabGuardError(
            f"refusing target {target!r}: it must be an IPv4 address inside the lab "
            f"network {LAB_SERVER_NET} (no names, no networks)") from None
    if address not in ipaddress.ip_network(LAB_SERVER_NET):
        raise LabGuardError(f"refusing target {target}: it is outside the lab network {LAB_SERVER_NET}")
