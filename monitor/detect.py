"""Watches the stream of records for things worth an alert. Holds no database state."""

import ipaddress
from collections import namedtuple
from functools import lru_cache

from .models import Alert, Severity
from .parse import clean_name

WINDOW = 60  # seconds
SCAN_PORTS = 15  # different ports on one machine
SWEEP_HOSTS = 20  # different local machines on one port
ARP_WINDOW = 300
MAX_TRACKED = 20_000  # so a flood of made-up addresses cannot eat the memory

Finding = namedtuple("Finding", "kind key severity title detail")

LAN = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fe80::/10", "fc00::/7")
]


@lru_cache(maxsize=50_000)
def is_lan(address):
    ip = ipaddress.ip_address(address)
    return any(ip.version == net.version and ip in net for net in LAN)


class Detector:
    def __init__(self):
        self.ports = {}  # (source, destination) -> {port: time}
        self.hosts = {}  # (source, port) -> {destination: time}
        self.owners = {}  # address -> (hardware address, time)

    def check(self, record):
        if record.claim:
            yield from self._arp(record)
        if record.syn:
            yield from self._scan(record)
            if is_lan(record.destination):
                yield from self._sweep(record)

    def _count(self, table, key, item, now, limit):
        """True when `key` has reached `limit` different items within the window. Then starts over."""
        seen = table.get(key)
        if seen is None:
            if len(table) >= MAX_TRACKED:
                return False
            seen = table[key] = {}
        seen[item] = now
        if len(seen) < limit:
            return False
        recent = {i: t for i, t in seen.items() if now - t <= WINDOW}
        table[key] = {} if len(recent) >= limit else recent
        return len(recent) >= limit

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
        old_mac, when = self.owners.get(address, (mac, r.time))
        if len(self.owners) < MAX_TRACKED or address in self.owners:
            self.owners[address] = (mac, r.time)
        if old_mac != mac and r.time - when < ARP_WINDOW:
            yield Finding(
                Alert.Kind.ARP,
                f"arp:{address}",
                Severity.HIGH,
                f"Two devices claim to be {address}",
                f"{old_mac} and {mac} both answered for it within {ARP_WINDOW // 60} minutes. Either two "
                "machines have the same address, or one is posing as the other to read its traffic.",
            )

    def expire(self, now):
        for table in (self.ports, self.hosts):
            for key in [k for k, seen in table.items() if now - max(seen.values(), default=0) > WINDOW]:
                del table[key]
        for address in [a for a, (_, t) in self.owners.items() if now - t > ARP_WINDOW]:
            del self.owners[address]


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
        self.exact, self.networks = set(), []
        for value in values:
            if "/" in value:
                self.networks.append(ipaddress.ip_network(value))
            else:
                self.exact.add(value)
        self._seen = {}

    def address(self, text):
        """The entry that covers this address, or None."""
        if text in self.exact:
            return text
        if not self.networks:
            return None
        if text not in self._seen:
            if len(self._seen) > 50_000:
                self._seen.clear()
            ip = ipaddress.ip_address(text)
            self._seen[text] = next((str(n) for n in self.networks if n.version == ip.version and ip in n), None)
        return self._seen[text]

    def domain(self, name):
        """The entry that is this domain or a parent of it, or None."""
        while "." in name:
            if name in self.exact:
                return name
            name = name.partition(".")[2]
        return None
