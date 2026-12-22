"""Watches the stream of records for things worth an alert. Holds no database state."""

import ipaddress
from collections import OrderedDict, namedtuple
from functools import lru_cache

from .models import Alert, Severity
from .parse import clean_name

WINDOW = 60  # seconds
SCAN_PORTS = 15  # different ports on one machine
SWEEP_HOSTS = 20  # different local machines on one port
ARP_WINDOW = 300
MAX_TRACKED = 20_000  # per table, so a flood of made-up addresses cannot eat the memory

Finding = namedtuple("Finding", "kind key severity title detail")

LAN = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7")
]


@lru_cache(maxsize=50_000)
def is_lan(address):
    ip = ipaddress.ip_address(address)
    return any(ip.version == net.version and ip in net for net in LAN)


def flood(what):
    """Stands for all that came on top of what is recorded or followed one by one."""
    return Finding(
        Alert.Kind.FLOOD,
        f"flood:{what}",
        Severity.HIGH,
        f"Too much at once: {what}",
        "More of these turned up within a minute than NetCreep takes one by one, so some are missing here. That is "
        "usually a scan, or somebody sending made-up addresses.",
    )


class Detector:
    def __init__(self):
        # Every value starts with the time it was last used, and the tables stay in that order, oldest first.
        self.ports = OrderedDict()  # (source, destination) -> (time, {port: time})
        self.hosts = OrderedDict()  # (source, port) -> (time, {destination: time})
        self.owners = OrderedDict()  # address -> (time, hardware address)
        self.crowded = ""

    def check(self, record):
        if record.claim:
            yield from self._arp(record)
        if record.syn:
            yield from self._scan(record)
            if is_lan(record.destination):
                yield from self._sweep(record)
        if self.crowded:
            yield flood(self.crowded)
            self.crowded = ""

    def _take(self, table, key, now, window, what):
        """Takes out what is known about `key`, for the caller to put back as the newest. Then makes room: what was
        idle for longer than the window goes, and from a table that is still full the one idle the longest."""
        known = table.pop(key, (now, None))
        while table:
            idle = now - next(iter(table.values()))[0] > window
            if not idle:
                if len(table) < MAX_TRACKED:
                    break
                self.crowded = what
            table.popitem(last=False)
        return known

    def _count(self, table, key, item, now, limit):
        """True when `key` has reached `limit` different items within the window. Then starts over."""
        seen = self._take(table, key, now, WINDOW, "connections")[1] or {}
        seen[item] = now
        if len(seen) >= limit:
            seen = {i: t for i, t in seen.items() if now - t <= WINDOW}
        reached = len(seen) >= limit
        table[key] = (now, {} if reached else seen)
        return reached

    def _scan(self, r):
        if self._count(self.ports, (r.source, r.destination), r.destination_port, r.time, SCAN_PORTS):
            yield Finding(
                Alert.Kind.SCAN,
                f"scan:{r.source}:{r.destination}",
                Severity.HIGH,
                f"{r.source} is scanning ports on {r.destination}",
                f"It tried {SCAN_PORTS} or more different ports within {WINDOW} seconds.",
            )

    def _sweep(self, r):
        if self._count(self.hosts, (r.source, r.destination_port), r.destination, r.time, SWEEP_HOSTS):
            yield Finding(
                Alert.Kind.SWEEP,
                f"sweep:{r.source}:{r.destination_port}",
                Severity.HIGH,
                f"{r.source} is looking for machines with port {r.destination_port} open",
                f"It tried {SWEEP_HOSTS} or more local machines within {WINDOW} seconds.",
            )

    def _arp(self, r):
        address, mac = r.claim
        when, old_mac = self._take(self.owners, address, r.time, ARP_WINDOW, "address claims")
        self.owners[address] = (r.time, mac)
        if old_mac not in (None, mac) and r.time - when < ARP_WINDOW:
            yield Finding(
                Alert.Kind.ARP,
                f"arp:{address}",
                Severity.HIGH,
                f"Two devices claim to be {address}",
                f"{old_mac} and {mac} both answered for it within {ARP_WINDOW // 60} minutes. Either two "
                "machines have the same address, or one is posing as the other to read its traffic.",
            )


def parse_block_value(text):
    """The normal form of an address, network or domain. Raises ValueError."""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        name = clean_name(text.removeprefix("*.").removeprefix("||").removesuffix("^"))
        if "." not in name or name.replace(".", "").isdigit():
            raise ValueError(f"{text!r} is not an address, a network or a domain") from None
        return name
    if net.is_loopback or net.network_address.is_unspecified:
        raise ValueError(f"{text!r} would match this machine itself or everything")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


class Blocklist:
    def __init__(self, values=()):
        self.exact = set()
        self.networks = {}  # (IP version, bits for hosts) -> {other bits: entry}, so a long list is no slower
        for value in values:
            if "/" in value:
                net = ipaddress.ip_network(value)
                bits = net.max_prefixlen - net.prefixlen
                self.networks.setdefault((net.version, bits), {})[int(net.network_address) >> bits] = value
            else:
                self.exact.add(value)

    def address(self, text):
        """The entry that covers this address, or None."""
        if text in self.exact:
            return text
        if self.networks:
            ip = ipaddress.ip_address(text)
            for (version, bits), entries in self.networks.items():
                if version == ip.version and (entry := entries.get(int(ip) >> bits)):
                    return entry
        return None

    def domain(self, name):
        """The entry that is this domain or a parent of it, or None."""
        while "." in name:
            if name in self.exact:
                return name
            name = name.partition(".")[2]
        return None
