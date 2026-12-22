from django.test import SimpleTestCase

from monitor import detect
from monitor.detect import Blocklist, Detector, is_lan, parse_block_value
from monitor.parse import Record

HOST = "192.168.1.20"


def syn(destination, port, when=0.0):
    return Record(when, "TCP", HOST, destination, 60, source_port=50000, destination_port=port, syn=True)


def claim(mac, when=0.0):
    return Record(when, "ARP", HOST, "192.168.1.1", 60, claim=(HOST, f"02:00:00:00:00:{mac}"))


class DetectorTest(SimpleTestCase):
    def kinds(self, records):
        detector = Detector()
        return [finding.kind for r in records for finding in detector.check(r)]

    def test_port_scan(self):
        ports = range(1, detect.SCAN_PORTS + 1)
        self.assertEqual(self.kinds(syn("203.0.113.7", p) for p in ports), ["scan"])
        self.assertEqual(self.kinds(syn("203.0.113.7", p) for p in ports[:-1]), [])
        self.assertEqual(self.kinds(syn("203.0.113.7", p, p * 10) for p in ports), [], "too slow to count")
        self.assertEqual(self.kinds(syn("203.0.113.7", 443) for _ in range(500)), [], "a busy site is no scan")

    def test_sweep(self):
        near = [syn(f"192.168.1.{n}", 22) for n in range(1, detect.SWEEP_HOSTS + 1)]
        far = [syn(f"203.0.113.{n}", 443) for n in range(1, 100)]
        self.assertEqual(self.kinds(near), ["sweep"])
        self.assertEqual(self.kinds(far), [], "browsing reaches many remote machines")

    def test_address_conflict(self):
        self.assertEqual(self.kinds([claim("01"), claim("01"), claim("02", 5)]), ["arp"])
        self.assertEqual(self.kinds([claim("01"), claim("02", detect.ARP_WINDOW + 1)]), [], "handed on later")

    def test_memory_is_bounded(self):
        detector = Detector()
        limit, detect.MAX_TRACKED = detect.MAX_TRACKED, 10
        self.addCleanup(setattr, detect, "MAX_TRACKED", limit)
        for n in range(50):
            list(detector.check(syn(f"203.0.113.{n}", n)))
        self.assertEqual(len(detector.ports), 10)
        detector.expire(1000)
        self.assertFalse(detector.ports or detector.hosts or detector.owners)


class BlocklistTest(SimpleTestCase):
    def test_values(self):
        for text, normal in {
            "203.0.113.7": "203.0.113.7",
            "203.0.113.7/24": "203.0.113.0/24",
            "2001:DB8::1": "2001:db8::1",
            "*.Ads.Example.com": "ads.example.com",
            "||ads.example.com^": "ads.example.com",
        }.items():
            self.assertEqual(parse_block_value(text), normal)
        for bad in ("localhost", "1.2.3", "a b.com", "<x>.com", "300.1.1.1"):
            with self.assertRaises(ValueError, msg=bad):
                parse_block_value(bad)

    def test_matches(self):
        blocklist = Blocklist(["203.0.113.7", "198.51.100.0/24", "example.com"])
        self.assertEqual(blocklist.address("203.0.113.7"), "203.0.113.7")
        self.assertEqual(blocklist.address("198.51.100.99"), "198.51.100.0/24")
        self.assertIsNone(blocklist.address("192.168.1.1"))
        self.assertIsNone(blocklist.address("fe80::1"))
        self.assertEqual(blocklist.domain("a.b.example.com"), "example.com")
        self.assertIsNone(blocklist.domain("notexample.com"))
        self.assertIsNone(blocklist.domain("com"))

    def test_is_lan(self):
        self.assertTrue(all(map(is_lan, ("10.1.2.3", "192.168.1.1", "fe80::1", "fd00::1"))))
        self.assertFalse(any(map(is_lan, ("203.0.113.7", "2001:db8::1", "224.0.0.251"))))
