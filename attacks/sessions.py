"""The recording plan: which sessions exist, and what happens in each.

Each session becomes one file, data/raw/<id>.pcap. Inside an attack type the
sessions differ in tool settings (see profiles.py) and in what the normal user
is doing meanwhile, so that when Hassan keeps a few whole sessions back for
testing, the test is not a copy of the training data.

In an attack session the attacker machine does nothing but attack: every source
except the normal user (10.0.1.20) is labelled as the attacker. In a "normal"
session both machines behave, so the model also sees the attacker's address
doing ordinary things.
"""
from dataclasses import dataclass, replace
from typing import Optional


@dataclass(frozen=True)
class Session:
    id: str                          # file name without .pcap, e.g. portscan_03
    label: str                       # normal, portscan, synflood, bruteforce or httpflood
    attacker: Optional[str]          # attack profile name (attack sessions)
    attacker_activity: Optional[str]  # normal activity on the attacker machine (normal sessions)
    user_activity: str               # what the normal user does the whole time
    duration: float                  # seconds of the main phase


# (user activity, attacker machine activity, seconds)
_NORMAL = [
    ("browse", None, 60), ("fast_clicks", None, 45), ("download", None, 60), ("mixed", None, 60),
    ("browse", "browse", 60), ("fast_clicks", "download", 45), ("download", "fast_clicks", 45),
    ("mixed", "mixed", 60),
]
_USER_DURING_ATTACKS = ["browse", "mixed", "fast_clicks", "download", "browse", "mixed"]


def _attack_sessions(label, profile_names, seconds):
    return [Session(f"{label}_{n:02d}", label, name, None, _USER_DURING_ATTACKS[n - 1], seconds)
            for n, name in enumerate(profile_names, 1)]


SESSIONS = (
    [Session(f"normal_{n:02d}", "normal", None, attacker, user, seconds)
     for n, (user, attacker, seconds) in enumerate(_NORMAL, 1)]
    + _attack_sessions("portscan", ["syn_default", "syn_fast", "syn_slow", "connect", "xmas", "udp"], 45)
    + _attack_sessions("synflood", ["hping_500", "hping_2000", "hping_8000", "hping_closed_port",
                                    "hping_halfopen", "nping_5000"], 30)
    + _attack_sessions("bruteforce", ["ssh_t1", "ssh_t4", "ssh_t16", "ssh_users_t6", "ssh_hit_t4",
                                      "http_form_t8"], 45)
    + _attack_sessions("httpflood", ["ab_c10", "ab_c50", "ab_c200", "ab_keepalive_c20", "ab_search_c50",
                                     "ab_page_c100"], 30)
)


def by_id(session_id):
    for session in SESSIONS:
        if session.id == session_id:
            return session
    raise KeyError(session_id)


def scaled(session, factor):
    """The same session, shorter or longer (never under 6 seconds)."""
    return replace(session, duration=max(6.0, session.duration * factor))
