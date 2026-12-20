"""The lab's agreed names and addresses (no root needed)."""
import ipaddress

from lab import config


def test_addresses_match_agreed_topology():
    assert (config.ATTACKER, config.USER, config.SERVER) == ("10.0.1.10", "10.0.1.20", "10.0.2.10")


def test_server_is_inside_lab_net():
    assert ipaddress.ip_address(config.SERVER) in ipaddress.ip_network(config.LAB_SERVER_NET)


def test_in_ns_builds_ip_netns_exec():
    assert config.in_ns("att", "ping", "-c1", "10.0.2.10") == [
        "ip", "netns", "exec", "aips-att", "ping", "-c1", "10.0.2.10"]


def test_lab_sh_matches_config():
    """lab/lab.sh builds the network, config.py names it for Python: keep them in step."""
    import os
    import re
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab", "lab.sh")
    with open(path) as file:
        found = dict(re.findall(r"^([A-Z_]+)=(\S+)$", file.read(), flags=re.M))
    assert found == {
        "NS_ATT": config.NS["att"], "NS_USR": config.NS["usr"],
        "NS_IPS": config.NS["ips"], "NS_SRV": config.NS["srv"],
        "ATTACKER": config.ATTACKER, "USER_IP": config.USER, "SERVER": config.SERVER,
        "CLIENT_GW": "10.0.1.1", "SERVER_GW": "10.0.2.1",
        "SRV_IFACE": config.SRV_IFACE, "STATE_DIR": config.STATE_DIR,
    }
