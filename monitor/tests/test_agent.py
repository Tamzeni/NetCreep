import os
import queue
import struct
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import timedelta
from importlib import import_module
from io import StringIO
from pathlib import Path
from threading import BoundedSemaphore
from unittest import mock

import psutil
from django.apps import apps
from django.conf import settings
from django.core import mail
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import CookedLinux, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap, wrpcapng

from monitor import agent as agent_module
from monitor import alerts
from monitor.agent import Agent, Capture, moment
from monitor.detect import Finding
from monitor.models import (
    AgentStatus,
    Alert,
    BlockEntry,
    Config,
    Device,
    DeviceTraffic,
    Packet,
    Rule,
    Site,
    SystemStat,
    Traffic,
)  # fmt: skip
from monitor.parse import parse

from .frames import LAPTOP, LAPTOP_IP, REMOTE, arp, tcp, udp

STRANGER = "02:00:00:00:00:99"
FINDING = Finding("scan", "scan:x", "high", "A scan", "Details")


def at_once(function, *args):
    """Stands in for the thread that sends notifications."""
    done = Future()
    done.set_result(function(*args))
    return done


class StoreTest(TestCase):
    def setUp(self):
        alerts.opened.clear()
        self.now = time.time()
        self.agent = Agent()

    def records(self, *frames):
        return [parse(raw, self.now) for raw in frames]

    def test_counts_add_up_over_batches(self):
        raw = tcp()
        for _ in range(2):
            self.agent.store(self.records(raw, raw))
        self.assertEqual(Packet.objects.count(), 4)
        row = Traffic.objects.get()
        self.assertEqual((row.packets, row.bytes, row.protocol), (4, 4 * len(raw), "TCP"))
        device = Device.objects.get()
        self.assertEqual(
            (device.mac, device.ip, device.bytes_out, device.bytes_in), (LAPTOP, LAPTOP_IP, 4 * len(raw), 0)
        )
        self.assertEqual(DeviceTraffic.objects.get().bytes_out, 4 * len(raw))

    def test_remote_machines_are_not_devices(self):
        self.agent.store(self.records(tcp(source=REMOTE, destination=LAPTOP_IP)))
        self.assertFalse(Device.objects.exists())

    def capture(self, *frames):
        """Stores frames the way the running agent does."""
        for record in self.records(*frames):
            self.agent.queue.put(record)
        self.agent.store_waiting()

    def test_new_device_alert_comes_after_the_first_hour(self):
        self.capture(tcp())
        self.assertTrue(Device.objects.get().known)
        self.assertFalse(Alert.objects.exists())
        self.now += 7200
        self.agent = Agent()  # a restart does not begin a new first hour
        self.capture(arp("192.168.1.99", STRANGER))
        self.assertFalse(Device.objects.get(mac=STRANGER).known)
        self.assertEqual(Alert.objects.get().kind, "device")

    def test_an_import_does_not_use_up_the_first_hour(self):
        now, self.now = self.now, self.now - 60 * 86400
        self.agent.store(self.records(tcp()))
        self.now = now
        self.capture(arp("192.168.1.99", STRANGER))
        self.assertTrue(Device.objects.get(mac=STRANGER).known)
        self.assertFalse(Alert.objects.exists())
        self.now -= 60 * 86400
        self.agent.store(self.records(arp("192.168.1.98", "02:00:00:00:00:98")))
        self.assertFalse(Device.objects.get(mac="02:00:00:00:00:98").known, "a stranger in an old file")

    def test_an_old_file_does_not_turn_back_the_clock(self):
        BlockEntry.objects.create(value="example.org")
        self.agent.reload_blocklist()
        question = DNS(qd=DNSQR(qname="mail.example.org"))
        self.agent.store(self.records(udp(question)))
        new = moment(self.now)
        self.now -= 60 * 86400
        self.agent.store(self.records(udp(question), tcp(source="192.168.1.55")))
        for row in (Site.objects.get(), Alert.objects.get(), Device.objects.get()):
            self.assertEqual((row.first_seen, row.last_seen), (moment(self.now), new), row)
        self.assertEqual((Site.objects.get().count, Alert.objects.get().count), (2, 2))
        self.assertEqual(Device.objects.get().ip, LAPTOP_IP)

    def test_a_batch_that_spans_hours(self):
        """An imported file comes in batches of 5000 packets, whatever time they took."""
        BlockEntry.objects.create(value=REMOTE)
        self.agent.reload_blocklist()
        question = udp(DNS(qd=DNSQR(qname="mail.example.org")))
        link_local = bytes(Ether(src=LAPTOP) / IPv6(src="fe80::20", dst="ff02::fb") / UDP(sport=5353, dport=5353))
        start = self.now - 7200
        frames = [tcp(), question, tcp(), question, link_local]
        self.agent.store([parse(raw, start + 60 * n) for n, raw in enumerate(frames)])
        times = {
            Device.objects.get(): (0, 4),
            Site.objects.get(): (1, 3),
            Alert.objects.get(kind="blocked"): (0, 2),
        }
        for row, (first, last) in times.items():
            expected = moment(start + 60 * first), moment(start + 60 * last)
            self.assertEqual((row.first_seen, row.last_seen), expected, row)
        self.assertEqual(Device.objects.get().ip, LAPTOP_IP, "not the IPv6 address it used last")

    def test_a_big_network_in_the_first_hour_is_no_flood(self):
        frames = [arp(f"10.0.{n}.1", f"02:00:00:00:01:{n:02x}") for n in range(agent_module.NEW_DEVICES + 20)]
        self.capture(*frames)
        self.assertEqual((Device.objects.count(), Alert.objects.count()), (agent_module.NEW_DEVICES, 0))
        self.now += 60
        self.capture(*frames)
        self.assertEqual(Device.objects.filter(known=True).count(), len(frames))

    def test_a_site_belongs_to_the_device_that_asked(self):
        def ask(mac):
            frame = Ether(udp(DNS(qd=DNSQR(qname="mail.example.org"))))
            frame.src = mac
            return bytes(frame)

        self.agent.store(self.records(ask(LAPTOP)))
        self.agent.store(self.records(ask(STRANGER), ask(STRANGER)))  # it was handed the same address
        self.assertEqual({s.device.mac: s.count for s in Site.objects.all()}, {LAPTOP: 1, STRANGER: 2})

    def test_noise_does_not_hide_another_kind_of_alert(self):
        self.capture(tcp())
        self.now += 7200
        self.agent.store(self.records(*(arp(f"10.0.0.{n}", f"02:00:00:00:01:{n:02x}") for n in range(1, 60))))
        self.agent.store(self.records(arp("192.168.1.1", LAPTOP), arp("192.168.1.1", STRANGER)))
        self.assertTrue(Alert.objects.filter(kind="arp").exists())
        self.assertEqual(Alert.objects.get(kind="flood").title, "Too much at once: new device")

    def test_a_name_given_by_the_owner_is_kept(self):
        self.agent.store(self.records(tcp()))
        Device.objects.update(name="My laptop")
        self.agent.store(self.records(tcp()))
        self.assertEqual(str(Device.objects.get()), "My laptop")

    def test_sites_and_the_switch_that_turns_them_off(self):
        question = udp(DNS(qd=DNSQR(qname="mail.example.org")))
        self.agent.store(self.records(question, question))
        site = Site.objects.get()
        self.assertEqual(
            (site.name, site.count, site.client, site.device.mac), ("mail.example.org", 2, LAPTOP_IP, LAPTOP)
        )
        self.agent.config.record_sites = False
        self.agent.store(self.records(question))
        self.assertEqual(Site.objects.get().count, 2)

    def test_blocklist(self):
        BlockEntry.objects.create(value=REMOTE)
        BlockEntry.objects.create(value="example.org")
        self.agent.reload_blocklist()
        self.agent.store(self.records(tcp(), tcp(), udp(DNS(qd=DNSQR(qname="mail.example.org")))))
        found = {a.title: a.count for a in Alert.objects.all()}
        self.assertEqual(
            found,
            {
                f"{LAPTOP_IP} exchanged traffic with {REMOTE}": 2,
                f"{LAPTOP_IP} asked for mail.example.org": 1,
            },
        )

    def test_a_dhcp_name_waits_for_its_device(self):
        request = BOOTP(chaddr=bytes.fromhex(LAPTOP.replace(":", ""))) / DHCP(
            options=[("message-type", 3), ("hostname", b"laptop"), "end"]
        )
        self.agent.store(self.records(udp(request, "0.0.0.0", "255.255.255.255", 68, 67)))  # noqa: S104
        self.assertFalse(Device.objects.exists(), "it has no address yet")
        self.agent.store(self.records(tcp()))
        self.assertEqual(Device.objects.get().hostname, "laptop")

    def test_the_internet_cannot_rename_the_router(self):
        self.agent.store(self.records(tcp()))
        name = DNS(qr=1, qd=[], an=[DNSRR(rrname="evil.local", type="A", rdata=REMOTE)])
        self.agent.store(self.records(udp(name, REMOTE, LAPTOP_IP, 5353, 5353)))
        self.assertEqual(Device.objects.get(mac=LAPTOP).hostname, "")

    def test_made_up_addresses_and_names_do_not_fill_the_database(self):
        self.capture(tcp())
        self.agent.live_since -= timedelta(days=1)
        with mock.patch.multiple(agent_module, NEW_DEVICES=30, NEW_SITES=40):
            self.agent.store(self.records(*(arp(f"10.0.{n}.1", f"02:00:00:00:01:{n:02x}") for n in range(200))))
            self.agent.store(self.records(*(udp(DNS(qd=DNSQR(qname=f"n{n}.example.org"))) for n in range(200))))
        self.assertEqual((Device.objects.count(), Site.objects.count()), (30, 40))
        self.assertEqual(Alert.objects.filter(kind="device").count(), alerts.MAX_NEW)
        floods = Alert.objects.filter(kind="flood").values_list("key", flat=True)
        self.assertEqual(set(floods), {"flood:new device", "flood:new site"})
        self.agent.store(self.records(tcp()))
        self.assertGreater(Device.objects.get(mac=LAPTOP).bytes_out, len(tcp()), "known devices still count")

    def test_a_failed_batch_is_tried_again_and_then_given_up(self):
        self.agent.queue.put(parse(tcp(), self.now))
        with mock.patch.object(self.agent, "store", side_effect=OSError("locked")), self.assertRaises(OSError):
            self.agent.store_waiting()
        self.agent.store_waiting()
        self.assertEqual((Packet.objects.count(), self.agent.batch), (1, []))
        self.agent.queue.put(parse(tcp(), self.now))
        with mock.patch.object(self.agent, "store", side_effect=OSError("full")), self.assertLogs("monitor", "ERROR"):
            for _ in range(2):
                self.assertRaises(OSError, self.agent.store_waiting)
            self.agent.store_waiting()
        self.assertEqual(self.agent.batch, [])

    def test_a_second_try_loses_nothing(self):
        self.capture(arp(mac=LAPTOP))
        self.agent.hostnames[STRANGER] = "stranger"
        self.agent.queue.put(parse(arp(mac=STRANGER), self.now))
        with mock.patch.object(agent_module, "raise_alert", side_effect=OSError("full")):
            self.assertRaises(OSError, self.agent.store_waiting)
        self.agent.store_waiting()
        self.assertEqual((Packet.objects.count(), Alert.objects.get().kind), (2, "arp"))
        self.assertEqual(Device.objects.get(mac=STRANGER).hostname, "stranger")

    def test_a_failed_batch_uses_up_no_limits(self):
        self.capture(tcp())
        self.agent.live_since -= timedelta(days=1)
        for n in range(15):
            self.agent.queue.put(parse(arp(f"10.0.0.{n}", f"02:00:00:00:01:{n:02x}"), self.now))
        with mock.patch.object(self.agent, "report_trouble", side_effect=OSError("disk full")):
            self.assertRaises(OSError, self.agent.store_waiting)
        self.assertFalse(Alert.objects.exists())
        self.agent.store_waiting()
        self.assertEqual(Alert.objects.filter(kind="device").count(), 15)
        self.assertFalse(Alert.objects.filter(kind="flood").exists())
        used = self.agent.added.copy()
        self.assertEqual(used.total(), 16)
        self.agent.queue.put(parse(tcp(), self.now))
        with mock.patch.object(self.agent, "report_trouble", side_effect=OSError("disk full")):
            self.assertRaises(OSError, self.agent.store_waiting)
        self.assertEqual(self.agent.added, used, "what was stored before still counts")
        self.assertEqual(len(alerts.opened["device"]), 15)

    def read(self, write, *packets):
        with tempfile.TemporaryDirectory() as folder, mock.patch("pathlib.Path.exists", return_value=True):
            path = str(Path(folder, "sample"))
            write(path, packets)
            out = StringIO()
            call_command("agent", read=path, stdout=out)
        return out.getvalue()

    def test_import_from_a_capture_file(self):
        frames = [Ether(tcp()), Ether(udp(DNS(qd=DNSQR(qname="mail.example.org"))))]
        for packet in frames:
            packet.time = 1_700_000_000.25
        for number, write in enumerate((wrpcap, wrpcapng), 1):
            self.assertIn("Imported 2 of 2 packets", self.read(write, *frames))
            self.assertEqual((Packet.objects.count(), Site.objects.get().count), (2 * number, number))
        self.assertEqual({p.time.timestamp() for p in Packet.objects.all()}, {1_700_000_000.25})
        self.assertEqual({p.size for p in Packet.objects.all()}, {len(f) for f in frames})

    def test_import_of_a_capture_on_any_interface(self):
        inside = bytes(Ether(tcp()).payload)
        out = self.read(wrpcap, CookedLinux(src=bytes.fromhex(LAPTOP.replace(":", "")), lladdrlen=6) / Raw(inside))
        self.assertIn("Imported 1 of 1", out)
        self.assertEqual(Device.objects.get().mac, LAPTOP)

    def test_import_says_when_its_packets_will_not_stay(self):
        self.assertNotIn("will stay", self.read(wrpcap, Ether(tcp())))
        Config.objects.update(max_packets=1)
        self.assertIn("the newest 1 packets", self.read(wrpcap, Ether(tcp())))
        Config.objects.update(max_packets=1000)
        (old := Ether(tcp())).time = time.time() - 31 * 86400
        self.assertIn("nothing older than 30 days", self.read(wrpcap, old))

    def test_import_of_a_scan_says_what_it_left_out(self):
        """In a file nothing gets its turn in the next minute, so not even an empty database may keep quiet."""
        with mock.patch.object(agent_module, "NEW_DEVICES", 2):
            self.read(wrpcap, *(Ether(arp(f"10.0.0.{n}", f"02:00:00:00:01:{n:02x}")) for n in range(4)))
        self.assertEqual((Device.objects.count(), Alert.objects.get().kind), (2, "flood"))

    def test_import_of_a_damaged_file(self):
        good, bad = Ether(tcp()), Ether(tcp())
        good.time, bad.time = 1_700_000_000, 9e12
        self.assertIn("Imported 2 of 3", self.read(wrpcapng, good, bad, good))

    def test_import_of_a_file_in_two_sections(self):
        def section(resolution, ticks):
            def block(kind, body):
                size = struct.pack("<I", len(body) + 12)
                return struct.pack("<I", kind) + size + body + size

            raw = tcp()
            return (
                block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
                + block(1, struct.pack("<HHIHHB3xHH", 1, 0, 0, 9, 1, resolution, 0, 0))
                + block(
                    6,
                    struct.pack("<IIIII", 0, ticks >> 32, ticks & 0xFFFFFFFF, len(raw), len(raw))
                    + raw
                    + b"\0" * (-len(raw) % 4),
                )
            )

        data = section(6, 1_700_000_000 * 10**6) + section(9, 1_700_000_001 * 10**9)
        self.assertIn("Imported 2 of 2", self.read(lambda path, _: Path(path).write_bytes(data)))
        self.assertEqual({p.time.timestamp() for p in Packet.objects.all()}, {1_700_000_000, 1_700_000_001})

    def test_unreadable_capture_file(self):
        with mock.patch("pathlib.Path.exists", return_value=True), self.assertRaises(CommandError):
            call_command("agent", read=__file__)
        with self.assertRaisesMessage(CommandError, "None of the 1 packets"):
            self.read(wrpcap, Ether(type=0x88CC) / Raw(b"lldp"))

    def test_without_a_database(self):
        for command in ("agent", "web"):
            with (
                mock.patch("pathlib.Path.exists", return_value=False),
                self.assertRaisesMessage(CommandError, "migrate"),
            ):
                call_command(command)


class MinuteTest(TestCase):
    def setUp(self):
        self.agent = Agent()
        self.minute = int(time.time() // 60)
        Rule.objects.all().delete()

    def history(self, minutes, **values):
        values = {"cpu": 5, "memory": 5, "disk": 5, "download": 0, "upload": 0} | values
        SystemStat.objects.bulk_create(SystemStat(minute=self.minute - i, **values) for i in minutes)

    def test_default_rules_exist_on_a_new_install(self):
        import_module("monitor.migrations.0002_default_rules").add_rules(apps, None)
        self.assertEqual(set(Rule.objects.values_list("metric", flat=True)), {"cpu", "memory", "disk"})

    def test_rule_needs_every_minute(self):
        rule = Rule.objects.create(metric="cpu", threshold=90, minutes=3)
        self.history(range(2), cpu=95)
        self.agent.check_rules(self.minute)
        self.assertFalse(Alert.objects.exists())
        self.history([2], cpu=95)
        self.agent.check_rules(self.minute)
        self.assertEqual(Alert.objects.get().title, "CPU at 90% or more for 3 min")
        SystemStat.objects.filter(minute=self.minute - 1).update(cpu=10)
        Alert.objects.all().delete()
        self.agent.check_rules(self.minute)
        self.assertFalse(Alert.objects.exists(), rule)

    def test_speed_rules_are_in_megabits(self):
        Rule.objects.create(metric="download", threshold=80, minutes=1)
        self.history([0], download=9_999_999)
        self.agent.check_rules(self.minute)
        self.assertFalse(Alert.objects.exists())
        SystemStat.objects.update(download=10_000_000)
        self.agent.check_rules(self.minute)
        self.assertEqual(Alert.objects.get().title, "Download at 80 Mbit/s or more for 1 min")

    def test_spike(self):
        self.history(range(1, 41), download=200_000)
        self.history([0], download=12_000_000)
        self.agent.check_spike(self.minute)
        self.assertEqual(Alert.objects.get().kind, "spike")

    def test_steady_traffic_is_no_spike(self):
        self.history(range(41), download=12_000_000)
        self.agent.check_spike(self.minute)
        self.assertFalse(Alert.objects.exists())

    def test_prune(self):
        now, old = timezone.now(), timezone.now() - timedelta(days=40)
        packet = {"protocol": "TCP", "source": LAPTOP_IP, "destination": REMOTE, "size": 1}
        Packet.objects.bulk_create([Packet(time=old, **packet)] + [Packet(time=now, **packet) for _ in range(8)])
        for days in (50, 70):
            Traffic.objects.create(minute=self.minute - days * 1440, protocol="TCP")
        self.history([0, 60 * 24 * 40])
        for status, when in (("resolved", old), ("open", old), ("resolved", now)):
            Alert.objects.create(
                key=status, kind="scan", severity="low", title="x", status=status, first_seen=when, last_seen=when
            )
        for number, fields in enumerate(({}, {"known": True}, {"name": "Mine"}, {"last_seen": now})):
            Device.objects.create(mac=str(number), **({"first_seen": old, "last_seen": old} | fields))
        self.agent.config.max_packets = 5
        self.agent.prune()
        self.assertEqual(set(Device.objects.values_list("mac", flat=True)), {"1", "2", "3"})
        self.assertEqual(Packet.objects.count(), 5)
        self.assertFalse(Packet.objects.filter(time=old).exists())
        self.assertEqual(Traffic.objects.count(), 1, "enough to compare a month with the one before")
        Packet.objects.create(time=now - timedelta(days=1), **packet)
        self.agent.prune()
        self.assertFalse(Packet.objects.filter(time__lt=now).exists(), "imported last, but the oldest")
        self.assertEqual(SystemStat.objects.count(), 1)
        self.assertEqual(Alert.objects.count(), 2)
        with mock.patch.multiple(agent_module, MAX_ALERTS=1, MAX_DEVICES=1):
            self.agent.prune()
        self.assertEqual(Alert.objects.get().last_seen, now)
        self.assertEqual(set(Device.objects.values_list("mac", flat=True)), {"1", "2"}, "the named one never goes")

    def test_pruning_a_table_far_over_its_limit(self):
        now = timezone.now()
        Site.objects.bulk_create(Site(client=REMOTE, name=str(n), first_seen=now, last_seen=now) for n in range(33_000))
        with mock.patch.object(agent_module, "MAX_SITES", 10):
            self.agent.prune()
        self.assertEqual(Site.objects.count(), 10)

    def test_made_up_devices_lose_their_history_first(self):
        now = timezone.now()
        mine, theirs = (
            Device.objects.create(mac=str(known), known=known, first_seen=now, last_seen=now) for known in (True, False)
        )
        for device in (mine, theirs):
            DeviceTraffic.objects.bulk_create(
                DeviceTraffic(device=device, minute=self.minute - n) for n in range(0, 4320, 60)
            )
        with mock.patch.object(agent_module, "MAX_DEVICE_MINUTES", 100):
            self.agent.prune()
        self.assertEqual((mine.devicetraffic_set.count(), theirs.devicetraffic_set.count()), (72, 25))
        with mock.patch.object(agent_module, "MAX_DEVICE_MINUTES", 80):
            self.agent.prune()
        self.assertLess(mine.devicetraffic_set.count(), 72)

    def test_an_interface_that_is_gone(self):
        here = next(iter(psutil.net_if_stats()))
        with mock.patch.multiple(Capture, start=mock.DEFAULT, stop=mock.DEFAULT, is_alive=lambda self: True):
            for chosen, capturing in (([here, "usb7"], [here]), (["usb7"], [])):
                Config.objects.update(interfaces=chosen)
                self.agent.follow_config()
                self.agent.report(1)
                status = AgentStatus.load()
                self.assertEqual((status.capturing, status.error), (capturing, "usb7 is not connected."))
            Config.objects.update(paused=True)
            self.agent.follow_config()
            self.agent.report(1)
            self.assertEqual(AgentStatus.load().error, "")

    def test_without_a_network(self):
        def address(text):
            (found := mock.Mock(address=text)).family.name = "AF_INET6" if ":" in text else "AF_INET"
            return [found]

        # A Mac has interfaces like awdl0 up at all times.
        addresses = {"lo": address("127.0.0.1"), "awdl0": address("fe80::1%awdl0"), "eth9": address("192.168.1.20")}
        stats = {name: mock.Mock(isup=name != "eth9") for name in addresses}
        with (
            mock.patch.multiple(Capture, start=mock.DEFAULT, stop=mock.DEFAULT, is_alive=lambda self: True),
            mock.patch.object(psutil, "net_if_stats", return_value=stats),
            mock.patch.object(psutil, "net_if_addrs", return_value=addresses),
        ):
            for chosen, error in (
                ([], "This machine has no network connection."),
                (["eth9"], "eth9 is not connected."),
                (["lo"], ""),
            ):
                Config.objects.update(interfaces=chosen)
                self.agent.follow_config()
                self.agent.report(1)
                status = AgentStatus.load()
                self.assertEqual((status.capturing, status.error), (["lo"] if chosen == ["lo"] else [], error))
                Traffic.objects.all().delete()
                self.agent.finish_minute(self.minute)
                self.assertEqual(Traffic.objects.exists(), chosen == ["lo"], "nobody listened, so nothing is known")

    def test_a_quiet_minute_is_told_from_one_nobody_recorded(self):
        self.agent.finish_minute(self.minute - 2)
        self.agent.capture = mock.Mock(names=["en0"], **{"is_alive.return_value": True})
        for _ in range(2):
            self.agent.finish_minute(self.minute - 1)
        self.assertEqual(list(Traffic.objects.values_list("minute", "bytes")), [(self.minute - 1, 0)])

    def test_a_round_of_the_agent(self):
        capture = mock.patch.multiple(Capture, start=mock.DEFAULT, stop=mock.DEFAULT, is_alive=lambda self: True)
        with capture:
            self.agent.step()
            self.agent.queue.put(parse(tcp(), time.time()))
            self.agent.minute -= 1
            self.agent.sample()
            self.agent.step()
            self.agent.report(1)
            status = AgentStatus.load()
            self.assertTrue(status.running)
            self.assertEqual(status.capturing, self.agent.capture.names)
            self.assertEqual(status.live["packets"], 1)
            self.assertEqual((Packet.objects.count(), SystemStat.objects.count()), (1, 1))
            Config.objects.update(paused=True)
            self.agent.step()
            self.assertIsNone(self.agent.capture)

    def test_missing_rights_are_explained(self):
        for error in (PermissionError(1, "Operation not permitted"), Exception("Permission denied: open /dev/bpf")):
            self.assertIn("sudo", Capture.explain(error))
        self.assertEqual(Capture.explain(OSError("No such device")), "No such device")


class ProcessTest(SimpleTestCase):
    """What only shows in a process of its own, because the tests import more of Scapy than the agent does."""

    def test_the_agent_finds_all_of_scapy(self):
        with tempfile.TemporaryDirectory() as folder:
            wrpcap(f"{folder}/sample.pcap", [Ether(tcp())])
            (home := Path(folder, "home")).mkdir()
            (data := Path(folder, "data")).mkdir()
            data.chmod(0o755)
            env = os.environ | {"HOME": str(home), "NETCREEP_DATA_DIR": str(data)}
            env.pop("XDG_CACHE_HOME", None), env.pop("XDG_CONFIG_HOME", None)

            def manage(*args):
                command = [sys.executable, "manage.py", *args]
                run = subprocess.run(command, cwd=settings.BASE_DIR, env=env, capture_output=True, text=True)  # noqa: S603
                self.assertEqual(run.returncode, 0, run.stderr)
                return run.stdout

            manage("migrate", "-v", "0")
            self.assertIn("Imported 1 of 1", manage("agent", "--read", f"{folder}/sample.pcap"))
            modes = {path.name: oct(path.stat().st_mode)[-3:] for path in data.iterdir()}
            self.assertEqual(modes, {"secret_key": "600", "netcreep.sqlite3": "600"}, "though the folder is open")
            code = "from monitor.agent import conf; print(bool(conf.L2listen and conf.ifaces and conf.route))"
            self.assertIn("True", manage("shell", "-v", "0", "-c", code))
            self.assertEqual(
                list(home.iterdir()), [], "nothing is left in the home folder, which may be another user's"
            )

    def test_a_full_read_buffer_on_macos(self):
        """Scapy takes the frames out of a buffer by recursion."""

        def deeper(n):
            return n and deeper(n - 1)

        self.assertEqual(deeper(2_500), 0)

    def test_stop_signals_in_quick_succession(self):
        """sudo passes on the signal that the agent got already. With a lock in the handler this hangs."""
        with tempfile.TemporaryDirectory() as folder:
            env = os.environ | {"NETCREEP_DATA_DIR": folder}
            command = [sys.executable, "manage.py"]
            subprocess.run([*command, "migrate", "-v", "0"], cwd=settings.BASE_DIR, env=env, check=True)  # noqa: S603
            with subprocess.Popen(  # noqa: S603
                [*command, "agent"], cwd=settings.BASE_DIR, env=env, stderr=subprocess.PIPE, text=True
            ) as agent:
                self.addCleanup(agent.kill)
                self.assertIn("Agent started", agent.stderr.readline())
                for _ in range(200):
                    agent.terminate()
                try:
                    self.assertIn("Agent stopped", agent.communicate(timeout=20)[1])
                except subprocess.TimeoutExpired:
                    agent.kill()
                    self.fail("the agent hangs")


class CaptureTest(SimpleTestCase):
    def test_failing_reads_do_not_spin(self):
        """Scapy hides them on macOS and says that the socket is ready."""
        sock = mock.Mock(**{"recv_raw.return_value": (None, None, None), "get_stats.return_value": (0, 0)})
        sock.select.return_value = [sock]
        with mock.patch.object(agent_module.conf, "L2listen", return_value=sock):
            capture = Capture(["en7"], "", queue.Queue())
            capture.start()
            time.sleep(0.3)
            capture.stop()
        self.assertEqual(capture.error, "")
        self.assertLess(sock.recv_raw.call_count, 40)

    def test_an_interface_that_stopped_working_is_reported(self):
        working, dead = (mock.Mock(**{"get_stats.return_value": (0, 0)}) for _ in range(2))
        working.recv_raw.return_value = (Ether, tcp(), 1.0)
        dead.recv_raw.return_value = (None, None, None)
        working.select.return_value = [working, dead]
        with (
            mock.patch.object(agent_module.conf, "L2listen", side_effect=[working, dead]),
            mock.patch.object(agent_module, "FAILED_READS", 5),
        ):
            capture = Capture(["en0", "en7"], "", queue.Queue())
            capture.start()
            capture.join(5)
        self.assertEqual(capture.error, "en7 cannot be read any more.")


class AlertTest(TestCase):
    def setUp(self):
        alerts.opened.clear()

    def test_a_flood_is_summed_up(self):
        for number in range(alerts.MAX_NEW + 30):
            alerts.raise_alert(FINDING._replace(key=str(number)))
        self.assertEqual(Alert.objects.count(), alerts.MAX_NEW + 1)
        self.assertEqual(Alert.objects.get(kind="flood").count, 30)
        alerts.raise_alert(FINDING._replace(key="later"), timezone.now() + timedelta(minutes=2))
        self.assertTrue(Alert.objects.filter(key="later").exists())

    def test_every_kind_at_its_limit_fits_the_queue(self):
        self.assertGreaterEqual(alerts.waiting._initial_value, len(Alert.Kind.values) * (alerts.MAX_NEW + 1))

    def test_a_dead_mail_server_does_not_hold_up_stopping(self):
        done, stuck = [], threading.Event()
        self.addCleanup(stuck.set)
        with mock.patch.object(alerts, "sender", ThreadPoolExecutor(1)) as sender:
            sender.submit(time.sleep, 0.2)
            sender.submit(done.append, "sent")
            alerts.finish_sending(5)
            self.assertEqual(done, ["sent"])
        with mock.patch.object(alerts, "sender", ThreadPoolExecutor(1)) as sender:
            waiting = [sender.submit(stuck.wait) for _ in range(3)]
            alerts.finish_sending(0.1)
            self.assertEqual([f.cancelled() for f in waiting], [False, True, True])

    def test_waiting_notifications_are_limited(self):
        with (
            mock.patch.object(alerts.sender, "submit", return_value=Future()) as submit,
            mock.patch.object(alerts, "waiting", BoundedSemaphore(2)),
            self.assertLogs("monitor", "ERROR"),
        ):
            for _ in range(3):
                alerts.send("high", "Title", "Detail")
        self.assertEqual(submit.call_count, 2)

    def test_the_same_problem_is_counted_not_repeated(self):
        alerts.raise_alert(FINDING)
        alerts.raise_alert(FINDING, count=4)
        self.assertEqual(Alert.objects.get().count, 5)

    def test_muted_stays_quiet_and_resolved_comes_back(self):
        alerts.raise_alert(FINDING)
        Alert.objects.update(status="muted")
        self.assertIsNone(alerts.raise_alert(FINDING))
        Alert.objects.update(status="resolved")
        self.assertIsNotNone(alerts.raise_alert(FINDING))
        self.assertEqual(Alert.objects.count(), 2)

    @override_settings(ALERT_EMAILS=["you@example.com"], NOTIFY_MIN="high")
    def test_notifications_start_at_the_chosen_severity(self):
        now = mock.patch.object(alerts.sender, "submit", side_effect=at_once)
        with now, self.captureOnCommitCallbacks(execute=True):
            alerts.raise_alert(FINDING)
            alerts.raise_alert(FINDING._replace(key="other", severity="medium"))
            alerts.raise_alert(FINDING._replace(key="imported"), timezone.now() - timedelta(days=2))
        self.assertEqual([m.subject for m in mail.outbox], ["[NetCreep] A scan"])

    @override_settings(WEBHOOK_URL="https://discord.example.com/hook")
    def test_webhook(self):
        with mock.patch("urllib.request.urlopen") as urlopen:
            self.assertEqual(alerts.notify("high", "Title", "Detail"), [])
        self.assertIn(b'"content"', urlopen.call_args[0][0].data)
        with mock.patch("urllib.request.urlopen", side_effect=OSError("no route")), self.assertLogs("monitor", "ERROR"):
            self.assertEqual(alerts.notify("high", "Title", "Detail"), ["Webhook: no route"])
