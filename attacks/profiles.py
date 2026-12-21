"""The attacks, as named recipes.

Each profile is one real tool with one set of options. The recordings use
different profiles of the same attack (fast and slow, SYN and connect, ...) so
that the model learns the attack and not one particular tool setting.

    profiles.get("portscan", "syn_fast").argv("10.0.2.10", 30)
    -> ["nmap", "-n", "-Pn", "-sS", "--max-rate", "3000", "-p-", "10.0.2.10"]
"""
from dataclasses import dataclass
from typing import Callable

from lab.config import CREDENTIALS

from . import wordlists


@dataclass(frozen=True)
class Profile:
    label: str          # the attack type: portscan, synflood, bruteforce or httpflood
    name: str           # unique within the type
    tool: str           # the program that is run
    description: str
    build: Callable     # (target, duration seconds) -> command as a list
    suppress_rst: bool = False   # drop the attacker's own RST packets while it runs

    def argv(self, target, duration):
        return [str(item) for item in self.build(target, duration)]


def _nmap(*options):
    return lambda target, duration: ["nmap", *options, target]


def _hping_syn(pps, port=80):
    """hping3 sends one packet every `interval` microseconds; -c stops it after pps*duration packets."""
    interval = 1_000_000 // pps
    return lambda target, duration: ["hping3", "-S", "-p", port, "-i", f"u{interval}",
                                     "-c", int(pps * duration), target]


def _nping_syn(pps):
    return lambda target, duration: ["nping", "--tcp", "--flags", "syn", "-p", 80, "--rate", pps,
                                     "-c", int(pps * duration), "-H", "-N", target]


def _hydra_ssh(threads, hit=False, many_users=False):
    def build(target, duration):
        lists = wordlists.paths()
        who = ["-L", lists.users] if many_users else ["-l", CREDENTIALS[0]]
        return ["hydra", "-I", "-t", threads, *who, "-P", lists.passwords_hit if hit else lists.passwords,
                f"ssh://{target}"]
    return build


def _hydra_http_form(threads):
    def build(target, duration):
        return ["hydra", "-I", "-t", threads, "-l", CREDENTIALS[0], "-P", wordlists.paths().passwords,
                target, "http-post-form", "/login:username=^USER^&password=^PASS^:F=Invalid"]
    return build


def _ab(concurrency, path="/", keepalive=False):
    return lambda target, duration: ["ab", "-r", *(["-k"] if keepalive else []), "-n", 10_000_000,
                                     "-t", int(duration), "-c", concurrency, f"http://{target}{path}"]


_LIST = [
    # ---- port scans ----
    Profile("portscan", "syn_default", "nmap", "SYN scan of the first 1024 ports, nmap's usual speed",
            _nmap("-n", "-Pn", "-sS", "-T4", "-p1-1024")),
    Profile("portscan", "syn_fast", "nmap", "SYN scan of all 65535 ports at up to 3000 packets/s",
            _nmap("-n", "-Pn", "-sS", "--max-rate", 3000, "-p-")),
    Profile("portscan", "syn_slow", "nmap", "SYN scan limited to 60 packets/s",
            _nmap("-n", "-Pn", "-sS", "--max-rate", 60, "-p1-2000")),
    Profile("portscan", "connect", "nmap", "full TCP connections, with host discovery first",
            _nmap("-n", "-sT", "--max-rate", 500, "-p1-2000")),
    Profile("portscan", "xmas", "nmap", "Xmas scan (FIN+PSH+URG): no SYN packets at all",
            _nmap("-n", "-Pn", "-sX", "--max-rate", 500, "-p1-2000")),
    Profile("portscan", "udp", "nmap", "UDP scan, answered by ICMP port-unreachable",
            _nmap("-n", "-Pn", "-sU", "--max-rate", 300, "--max-retries", 1, "-p1-1000")),
    # ---- SYN floods ----
    Profile("synflood", "hping_500", "hping3", "500 SYN/s to the web port", _hping_syn(500)),
    Profile("synflood", "hping_2000", "hping3", "2000 SYN/s to the web port", _hping_syn(2000)),
    Profile("synflood", "hping_8000", "hping3", "8000 SYN/s to the web port", _hping_syn(8000)),
    Profile("synflood", "hping_closed_port", "hping3", "2000 SYN/s to a port nobody listens on",
            _hping_syn(2000, port=81)),
    Profile("synflood", "hping_halfopen", "hping3",
            "2000 SYN/s; the attacker never answers the SYN-ACKs, so connections stay half open",
            _hping_syn(2000), suppress_rst=True),
    Profile("synflood", "nping_5000", "nping", "5000 SYN/s with nping", _nping_syn(5000)),
    # ---- password guessing ----
    Profile("bruteforce", "ssh_t1", "hydra", "SSH password guessing, one at a time", _hydra_ssh(1)),
    Profile("bruteforce", "ssh_t4", "hydra", "SSH password guessing, 4 in parallel", _hydra_ssh(4)),
    Profile("bruteforce", "ssh_t16", "hydra", "SSH password guessing, 16 in parallel", _hydra_ssh(16)),
    Profile("bruteforce", "ssh_users_t6", "hydra", "SSH, 10 user names x 2000 passwords, 6 in parallel",
            _hydra_ssh(6, many_users=True)),
    Profile("bruteforce", "ssh_hit_t4", "hydra", "SSH, 4 in parallel; the password is in the list and is found",
            _hydra_ssh(4, hit=True)),
    Profile("bruteforce", "http_form_t8", "hydra", "guessing the web login form, 8 in parallel",
            _hydra_http_form(8)),
    # ---- HTTP floods ----
    Profile("httpflood", "ab_c10", "ab", "10 clients requesting the front page non-stop", _ab(10)),
    Profile("httpflood", "ab_c50", "ab", "50 clients requesting the front page non-stop", _ab(50)),
    Profile("httpflood", "ab_c200", "ab", "200 clients requesting the front page non-stop", _ab(200)),
    Profile("httpflood", "ab_keepalive_c20", "ab", "20 clients, connections reused (keep-alive)",
            _ab(20, keepalive=True)),
    Profile("httpflood", "ab_search_c50", "ab", "50 clients on the search page", _ab(50, "/search?q=flood")),
    Profile("httpflood", "ab_page_c100", "ab", "100 clients on one inner page", _ab(100, "/page/3")),
]

PROFILES = {(p.label, p.name): p for p in _LIST}


def get(label, name):
    """The profile, or KeyError if there is none."""
    return PROFILES[(label, name)]


def names(label):
    """Profile names of one attack type, in the order they are listed above."""
    return [p.name for p in _LIST if p.label == label]
