"""Frames for the tests, built by Scapy and the ssl module so the parser is not checked against itself."""

import ssl

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

LAPTOP, ROUTER = "02:00:00:00:00:01", "02:00:00:00:00:02"
LAPTOP_IP, ROUTER_IP, REMOTE = "192.168.1.20", "192.168.1.1", "203.0.113.7"


def ether(**fields):
    return Ether(**({"src": LAPTOP, "dst": ROUTER} | fields))


def tcp(source=LAPTOP_IP, destination=REMOTE, port=443, flags="S", payload=b""):
    return bytes(ether() / IP(src=source, dst=destination) / TCP(sport=50000, dport=port, flags=flags) / Raw(payload))


def udp(payload, source=LAPTOP_IP, destination=ROUTER_IP, sport=50000, dport=53):
    return bytes(ether() / IP(src=source, dst=destination) / UDP(sport=sport, dport=dport) / payload)


def arp(address=LAPTOP_IP, mac=LAPTOP):
    return bytes(ether(src=mac) / ARP(op=2, psrc=address, hwsrc=mac, pdst=ROUTER_IP))


def client_hello(name):
    """What a browser really sends first."""
    out = ssl.MemoryBIO()
    connection = ssl.create_default_context().wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        connection.do_handshake()
    except ssl.SSLWantReadError:
        return out.read()
