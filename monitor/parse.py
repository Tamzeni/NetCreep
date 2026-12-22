"""Turns raw frames into records.

Headers are read by hand because Scapy's full dissection manages only a few thousand packets a second.
Everything here comes from strangers: a frame that lies about its lengths must end as None, never as an
exception that stops the agent.
"""

import re
import struct
from contextlib import suppress
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS

HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ")
NAME = re.compile(r"[a-z0-9_-]{1,63}(\.[a-z0-9_-]{1,63})*")


@dataclass(slots=True)
class Record:
    time: float
    protocol: str
    source: str
    destination: str
    size: int
    source_mac: str = ""
    destination_mac: str = ""
    source_port: int | None = None
    destination_port: int | None = None
    syn: bool = False  # asks to open a connection
    site: tuple[str, str] | None = None  # (where it was read, site name)
    hostname: str = ""  # what the sender calls itself
    claim: tuple[str, str] | None = None  # ARP: "this address is at this hardware address"


def parse(raw, when, size=0, link="Ether"):
    try:
        return _parse(raw, when, size or len(raw), link)
    except (IndexError, ValueError, struct.error):
        return None


def _u16(data, at):
    return struct.unpack_from(">H", data, at)[0]


def _parse(raw, when, size, link):
    source_mac = destination_mac = ""
    if link == "Ether":
        destination_mac, source_mac = raw[0:6].hex(":"), raw[6:12].hex(":")
        kind, at = _u16(raw, 12), 14
        while kind in (0x8100, 0x88A8):  # VLAN tags
            kind, at = _u16(raw, at + 2), at + 4
    else:  # loopback has 4 bytes in front, tunnels have none
        at = 4 if link == "Loopback" else 0
        kind = {4: 0x0800, 6: 0x86DD}.get(raw[at] >> 4)

    record = Record(when, "OTHER", "", "", size, source_mac, destination_mac)
    if kind == 0x0806:
        return _arp(raw, at, record)
    if kind == 0x0800:
        record.source = str(IPv4Address(raw[at + 12 : at + 16]))
        record.destination = str(IPv4Address(raw[at + 16 : at + 20]))
        # A length of 0 means the network card splits the packet up later.
        end = at + (_u16(raw, at + 2) or len(raw))
        protocol, first = raw[at + 9], not _u16(raw, at + 6) & 0x1FFF
        at += (raw[at] & 15) * 4
    elif kind == 0x86DD:
        record.source = str(IPv6Address(raw[at + 8 : at + 24]))
        record.destination = str(IPv6Address(raw[at + 24 : at + 40]))
        end = at + 40 + (_u16(raw, at + 4) or len(raw))
        protocol, first = raw[at + 6], True
        at += 40
        while protocol in (0, 43, 44, 60):  # extension headers
            if protocol == 44:
                first = not _u16(raw, at + 2) & 0xFFF8
                protocol, at = raw[at], at + 8
            else:
                protocol, at = raw[at], at + (raw[at + 1] + 1) * 8
    else:
        return None

    record.protocol = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMP"}.get(protocol, "OTHER")
    if first and protocol in (6, 17):
        with suppress(IndexError, struct.error):  # cut short: the addresses are still worth counting
            _ports(record, raw[at:end], protocol)
    return record


def _arp(raw, at, record):
    if _u16(raw, at + 2) != 0x0800 or len(raw) < at + 28:
        return None
    record.protocol = "ARP"
    record.source = str(IPv4Address(raw[at + 14 : at + 18]))
    record.destination = str(IPv4Address(raw[at + 24 : at + 28]))
    if record.source != "0.0.0.0":  # noqa: S104 - a machine checking whether an address is free
        record.claim = (record.source, raw[at + 8 : at + 14].hex(":"))
    return record


def _ports(record, data, protocol):
    record.source_port, record.destination_port = _u16(data, 0), _u16(data, 2)
    if protocol == 6:
        record.syn = data[13] & 0x12 == 0x02  # SYN without ACK
        payload = data[(data[12] >> 4) * 4 :]
        if payload[:2] == b"\x16\x03" and payload[5:6] == b"\x01":
            record.site = _site("TLS", _server_name(payload))
        elif payload.startswith(HTTP_METHODS):
            host = re.search(rb"\r\nhost:[ \t]*([^\s:]+)", payload[:4096], re.IGNORECASE)
            record.site = _site("HTTP", host and host[1])
        return
    payload = data[8:]
    if record.destination_port == 53:
        record.site = _site("DNS", _question(payload))
    elif record.destination_port == 67:
        record.hostname = _dhcp_name(payload)
    elif record.source_port == 5353:
        record.hostname = _mdns_name(payload, record.source)


def clean_name(name):
    """A host name fit to store and show, or an empty string."""
    if isinstance(name, bytes):
        name = name.decode("ascii", "replace")
    name = (name or "").lower().rstrip(".")
    return name if len(name) <= 253 and NAME.fullmatch(name) else ""


def _site(where, name):
    name = clean_name(name)
    if "." not in name or name.endswith(".arpa") or name.replace(".", "").isdigit():
        return None
    return where, name


def _question(data):
    if data[2] & 0x80:  # an answer, not a question
        return b""
    labels, at = [], 12
    while length := data[at]:
        if length > 63:
            return b""
        labels.append(data[at + 1 : at + 1 + length])
        at += 1 + length
    return b".".join(labels)


def _server_name(data):
    # ponytail: reads the first segment only. A handshake that spans two (common with post-quantum
    # keys) can hide its name; the DNS question usually has it. Reassemble streams if that matters.
    at = 43  # record, handshake, version and random
    at += 1 + data[at]  # session
    at += 2 + _u16(data, at)  # ciphers
    at += 1 + data[at]  # compression
    at += 2
    while at + 4 <= len(data):
        kind, length = struct.unpack_from(">HH", data, at)
        at += 4
        if kind == 0:
            return data[at + 5 : at + 5 + _u16(data, at + 3)]
        at += length
    return b""


def _scapy(read):
    """Scapy raises all sorts of things on broken input."""
    try:
        return clean_name(read())
    except Exception:
        return ""


def _dhcp_name(payload):
    def read():
        options = BOOTP(payload)[DHCP].options
        return next((o[1] for o in options if o[0] == "hostname"), "")

    return _scapy(read)


def _mdns_name(payload, sender):
    def read():
        dns = DNS(payload)
        for answer in list(dns.an or []) + list(dns.ar or []):
            if answer.type in (1, 28) and str(answer.rdata) == sender:
                return answer.rrname.decode().removesuffix(".").removesuffix(".local")
        return ""

    return _scapy(read)
