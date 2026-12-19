"""The decision logic: who to score, when to block, when to unblock.

Knows nothing about NFQUEUE or nftables, so it can be tested without root.
"""
import ipaddress
from collections import Counter
from dataclasses import dataclass, field

from .detector import NORMAL


@dataclass
class Config:
    mode: str = "block"            # "block" or "detect"
    threshold: float = 0.8         # minimum confidence that counts as a strike
    strikes: int = 2               # strikes in a row before blocking
    block_seconds: int = 60
    active_seconds: float = 1.0    # only score sources seen this recently
    alert_seconds: float = 5.0     # do not repeat the same alert sooner
    max_scored: int = 200          # busiest sources scored per check
    protected: list = field(default_factory=lambda: ["10.0.2.0/24"])  # our servers
    whitelist: list = field(default_factory=list)


class Engine:
    def __init__(self, detector, firewall, events, config):
        self.detector = detector
        self.firewall = firewall
        self.events = events
        self.config = config
        self.mode = config.mode
        self.exempt = [ipaddress.ip_network(n) for n in config.protected + config.whitelist]
        self.exempt_cache = {}
        self.last_seen = {}
        self.recent = Counter()    # packets per source since the last check
        self.strikes = Counter()
        self.last_alert = {}
        self.blocked = {}          # source -> time the block ends
        self.packets = self.bytes = 0
        self.last_stats = None

    # --- called for every packet -------------------------------------------

    def handle(self, packet):
        self.packets += 1
        self.bytes += packet.size
        # Replies from protected servers are observed too: features such as
        # "unanswered connections" need both directions.
        self.detector.observe(packet)
        if not self.is_exempt(packet.src):
            self.last_seen[packet.src] = packet.time
            self.recent[packet.src] += 1

    def is_exempt(self, ip):
        """Protected servers and whitelisted addresses are never blocked."""
        known = self.exempt_cache.get(ip)
        if known is None:
            if len(self.exempt_cache) > 10000:   # spoofed floods use endless addresses
                self.exempt_cache.clear()
            address = ipaddress.ip_address(ip)
            known = self.exempt_cache[ip] = any(address in net for net in self.exempt)
        return known

    # --- called a few times per second -------------------------------------

    def check(self, now):
        self._expire(now)
        cutoff = now - self.config.active_seconds
        self.last_seen = {s: t for s, t in self.last_seen.items() if t >= cutoff}
        for src in [s for s in self.strikes if s not in self.last_seen]:
            del self.strikes[src]
        self.last_alert = {k: t for k, t in self.last_alert.items()
                           if now - t < self.config.alert_seconds}

        sources = [s for s in self.last_seen if s not in self.blocked]
        sources.sort(key=lambda s: -self.recent[s])
        self.recent.clear()
        for src, verdict in self.detector.score(sources[:self.config.max_scored], now).items():
            self._judge(src, verdict, now)

    def _judge(self, src, verdict, now):
        if verdict.label == NORMAL or verdict.confidence < self.config.threshold:
            self.strikes.pop(src, None)
            return
        self.strikes[src] += 1
        details = {"src": src, "label": verdict.label,
                   "confidence": round(verdict.confidence, 3), "reasons": verdict.reasons}
        if (src, verdict.label) not in self.last_alert:
            self.last_alert[src, verdict.label] = now
            self.events.write(now, "alert", **details)
        if self.mode == "block" and self.strikes[src] >= self.config.strikes:
            self._block(src, now, details)

    # --- blocking ----------------------------------------------------------

    def _block(self, src, now, details):
        self.firewall.block(src, self.config.block_seconds)
        self.blocked[src] = now + self.config.block_seconds
        self.strikes.pop(src, None)
        self.events.write(now, "block", seconds=self.config.block_seconds, **details)

    def _unblock(self, src, now, reason):
        self.firewall.unblock(src)
        del self.blocked[src]
        self.last_seen.pop(src, None)
        self.events.write(now, "unblock", src=src, reason=reason)

    def _expire(self, now):
        for src in [s for s, end in self.blocked.items() if end <= now]:
            self._unblock(src, now, "expired")

    # --- dashboard ---------------------------------------------------------

    def command(self, command, now):
        """Run one dashboard command. Bad commands are logged, never fatal."""
        try:
            self._command(command, now)
        except (KeyError, ValueError) as error:
            self.events.write(now, "error", message=f"bad command {command}: {error}")

    def _command(self, command, now):
        name = command.get("cmd")
        if name == "mode":
            if command["mode"] not in ("block", "detect"):
                raise ValueError("mode must be 'block' or 'detect'")
            self.mode = command["mode"]
            self.strikes.clear()
            if self.mode == "detect":
                for src in list(self.blocked):
                    self._unblock(src, now, "detect mode")
            self.events.write(now, "mode", mode=self.mode)
        elif name in ("block", "unblock"):
            src = str(ipaddress.IPv4Address(command["src"]))
            if name == "unblock":
                if src in self.blocked:
                    self._unblock(src, now, "manual")
            elif self.is_exempt(src):
                raise ValueError(f"{src} is protected or whitelisted")
            elif src not in self.blocked:
                self._block(src, now, {"src": src, "label": "manual",
                                       "confidence": 1.0, "reasons": ["manual"]})
        else:
            raise ValueError("unknown command")

    def stats(self, now):
        """Write one stats event covering the time since the previous one."""
        elapsed = now - self.last_stats if self.last_stats is not None else 1.0
        elapsed = max(elapsed, 0.001)
        self.events.write(now, "stats", mode=self.mode,
                          pps=round(self.packets / elapsed, 1),
                          bps=round(self.bytes * 8 / elapsed),
                          active_sources=len(self.last_seen),
                          dropped_total=self.firewall.dropped(),
                          blocked={s: round(end - now, 1) for s, end in self.blocked.items()})
        self.packets = self.bytes = 0
        self.last_stats = now
