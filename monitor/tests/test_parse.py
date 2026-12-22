import random
import struct
import time

from django.test import SimpleTestCase
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, IPv6ExtHdrHopByHop
from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot1Q
from scapy.packet import Raw

from monitor.parse import clean_name, parse

from .frames import LAPTOP, LAPTOP_IP, REMOTE, ROUTER, ROUTER_IP, arp, client_hello, ether, tcp, udp


class ParseTest(SimpleTestCase):
    def test_tcp(self):
        raw = tcp()
        r = parse(raw, 5.0)
        self.assertEqual((r.protocol, r.source, r.destination), ("TCP", LAPTOP_IP, REMOTE))
        self.assertEqual((r.source_port, r.destination_port, r.syn), (50000, 443, True))
        self.assertEqual((r.source_mac, r.destination_mac), (LAPTOP, ROUTER))
        self.assertEqual((r.time, r.size), (5.0, len(raw)))
        self.assertFalse(parse(tcp(flags="SA"), 0).syn)
        self.assertEqual(parse(raw, 0, size=9000).size, 9000)

    def test_vlan(self):
        r = parse(bytes(ether() / Dot1Q(vlan=7) / IP(src=LAPTOP_IP, dst=REMOTE) / TCP(dport=22)), 0)
        self.assertEqual((r.source, r.destination_port), (LAPTOP_IP, 22))

    def test_ipv6_with_extension_headers(self):
        ip = IPv6(src="fe80::1", dst="2001:db8::7") / IPv6ExtHdrHopByHop()
        r = parse(bytes(ether() / ip / TCP(dport=443, flags="S")), 0)
        self.assertEqual((r.source, r.destination), ("fe80::1", "2001:db8::7"))
        self.assertEqual((r.protocol, r.destination_port, r.syn), ("TCP", 443, True))

    def test_later_fragments_have_no_ports(self):
        r = parse(bytes(ether() / IP(src=LAPTOP_IP, dst=REMOTE, frag=100, proto=17) / Raw(b"x" * 40)), 0)
        self.assertEqual((r.protocol, r.destination_port), ("UDP", None))
        ip = IPv6(src="fe80::1", dst="fe80::2") / IPv6ExtHdrFragment(offset=100, nh=17)
        r = parse(bytes(ether() / ip / Raw(b"x" * 40)), 0)
        self.assertEqual((r.protocol, r.destination_port), ("UDP", None))

    def test_other_protocols(self):
        self.assertEqual(parse(bytes(ether() / IP(src=LAPTOP_IP, dst=REMOTE) / ICMP()), 0).protocol, "ICMP")
        self.assertEqual(parse(bytes(ether() / IP(src=LAPTOP_IP, dst=REMOTE, proto=47)), 0).protocol, "OTHER")
        self.assertIsNone(parse(bytes(ether(type=0x88CC) / Raw(b"lldp")), 0))

    def test_arp(self):
        r = parse(arp(), 0)
        self.assertEqual((r.protocol, r.source, r.destination), ("ARP", LAPTOP_IP, ROUTER_IP))
        self.assertEqual(r.claim, (LAPTOP_IP, LAPTOP))
        self.assertIsNone(parse(arp(address="0.0.0.0"), 0).claim)

    def test_links_without_ethernet(self):
        ip = bytes(IP(src=LAPTOP_IP, dst=REMOTE) / UDP(sport=1, dport=2))
        self.assertEqual(parse(ip, 0, link="IP").destination_port, 2)
        self.assertEqual(parse(b"\x02\0\0\0" + ip, 0, link="Loopback").destination_port, 2)
        self.assertEqual(parse(b"\0\0\0\x02" + ip, 0, link="LoopbackOpenBSD").destination_port, 2)
        self.assertIsNone(parse(ip, 0, link=""), "a kind of link it does not know, Wi-Fi for one")
        mac = bytes.fromhex(LAPTOP.replace(":", ""))
        for link, head in (
            ("CookedLinux", CookedLinux(src=mac, lladdrlen=6, proto=0x800)),
            ("CookedLinuxV2", CookedLinuxV2(src=mac, lladdrlen=6, proto=0x800)),
        ):
            r = parse(bytes(head) + ip, 0, link=link)
            self.assertEqual((r.source, r.destination_port, r.source_mac), (LAPTOP_IP, 2, LAPTOP), link)

    def test_site_names(self):
        def site(raw):
            return parse(raw, 0).site

        question = DNS(qd=DNSQR(qname="Mail.Example.org"))
        self.assertEqual(site(udp(question)), ("DNS", "mail.example.org"))
        hello = client_hello("video.example.com")
        self.assertEqual(site(tcp(flags="PA", payload=hello)), ("TLS", "video.example.com"))
        request = b"GET /secret HTTP/1.1\r\nAccept: */*\r\nHost: news.example.net:80\r\n\r\n"
        self.assertEqual(site(tcp(port=80, flags="PA", payload=request)), ("HTTP", "news.example.net"))

        self.assertIsNone(site(udp(DNS(qd=DNSQR(qname="b.d.0.ip6.arpa")))))
        self.assertIsNone(site(udp(DNS(qd=DNSQR(qname="localhost")))))
        self.assertIsNone(site(udp(DNS(qr=1, qd=DNSQR(qname="mail.example.org")))), "an answer asks for nothing")
        self.assertIsNone(site(tcp(port=80, flags="PA", payload=request.replace(b"news.example.net", b"192.168.1.1"))))
        self.assertIsNone(site(tcp(port=80, flags="PA", payload=request.replace(b"news", b"<script>"))))

    def test_host_names(self):
        request = BOOTP(chaddr=b"\x02\0\0\0\0\x01") / DHCP(options=[("message-type", 3), ("hostname", b"Phone"), "end"])
        r = parse(udp(request, source="0.0.0.0", destination="255.255.255.255", sport=68, dport=67), 0)
        self.assertEqual(r.hostname, "phone")
        request.chaddr = b"\x02\0\0\0\0\x09"
        relayed = parse(udp(request, source="0.0.0.0", destination="255.255.255.255", sport=68, dport=67), 0)
        self.assertEqual(relayed.hostname, "", "a relay is not the one with the name")

        def announce(address):
            answer = DNS(qr=1, qd=[], an=[DNSRR(rrname="printer.local", type="A", rdata=address)])
            return parse(udp(answer, destination="224.0.0.251", sport=5353, dport=5353), 0).hostname

        self.assertEqual(announce(LAPTOP_IP), "printer")
        self.assertEqual(announce(ROUTER_IP), "", "one device may not name another")

        # What Apple devices send: several records, the names shortened to pointers, the address not first.
        answer = DNS(
            qr=1,
            qd=[DNSQR(qname="_airplay._tcp.local", qtype="PTR")],
            an=[DNSRR(rrname="_airplay._tcp.local", type="PTR", rdata="tv._airplay._tcp.local")],
            ar=[
                DNSRR(rrname="tv.local", type="AAAA", rdata="fe80::9"),
                DNSRR(rrname="tv.local", type="A", rdata=LAPTOP_IP),
            ],
        ).compress()
        self.assertEqual(parse(udp(answer, destination="224.0.0.251", sport=5353, dport=5353), 0).hostname, "tv")

    def test_crafted_names_cost_nothing(self):
        """Pointers to themselves, thousands of promised records: none may hold up the capture."""
        head = struct.pack(">6H", 0, 0x8400, 0, 65535, 65535, 65535)
        for body in (b"\xc0\x0c" * 700, b"\0" * 1400, b"\x01a" * 700, b"\x3f" + b"a" * 1399):
            started = time.perf_counter()
            for _ in range(200):
                parse(udp_bytes := udp(Raw(head + body), sport=5353, dport=5353), 0)
            self.assertLess(time.perf_counter() - started, 2, udp_bytes[42:60])

    def test_clean_name(self):
        self.assertEqual(clean_name(b"Printer."), "printer")
        for bad in ("", None, "a b", "<b>", "a..b", "x" * 64, ".".join(["a" * 60] * 5), "é"):
            self.assertEqual(clean_name(bad), "", bad)

    def test_broken_frames_never_raise(self):
        dice = random.Random(1)
        frames = [
            tcp(flags="PA", payload=client_hello("video.example.com")),
            tcp(port=80, flags="PA", payload=b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n"),
            udp(DNS(qd=DNSQR(qname="a.example.com"))),
            udp(DNS(qr=1, an=[DNSRR(rrname="a.local", type="A", rdata=LAPTOP_IP)]), sport=5353, dport=5353),
            udp(BOOTP() / DHCP(options=[("hostname", b"a"), "end"]), sport=68, dport=67),
            bytes(ether() / IPv6(src="fe80::1", dst="fe80::2") / IPv6ExtHdrHopByHop() / UDP()),
            arp(),
        ]
        for raw in frames:
            for length in range(len(raw)):
                parse(raw[:length], 0)
            for _ in range(1500):
                broken = bytearray(raw)
                for _ in range(dice.randint(1, 6)):
                    broken[dice.randrange(12, len(broken))] = dice.randrange(256)
                parse(bytes(broken), 0, link=dice.choice(("Ether", "Ether", "IP", "Loopback")))
