import tempfile
import time
from concurrent.futures import Future
from datetime import timedelta
from importlib import import_module
from io import StringIO
from pathlib import Path
from threading import BoundedSemaphore
from unittest import mock

from django.apps import apps
from django.core import mail
from django.core.management import CommandError, call_command
from django.test import TestCase, override_settings
from django.utils import timezone
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.l2 import CookedLinux, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap, wrpcapng

from monitor import agent as agent_module
from monitor import alerts
from monitor.agent import Agent, Capture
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

    def test_new_device_alert_comes_after_the_first_hour(self):
        self.agent.store(self.records(tcp()))
        self.assertTrue(Device.objects.get().known)
        self.assertFalse(Alert.objects.exists())
        Device.objects.update(mac="02:00:00:00:00:99", first_seen=timezone.now() - timedelta(hours=2))
        self.agent.store(self.records(tcp()))
        self.assertFalse(Device.objects.get(mac=LAPTOP).known)
        self.assertEqual(Alert.objects.get().kind, "device")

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
        self.agent.store(self.records(tcp()))
        Device.objects.update(first_seen=timezone.now() - timedelta(days=1))
        with mock.patch.multiple(agent_module, NEW_DEVICES=30, NEW_SITES=40):
            self.agent.store(self.records(*(arp(f"10.0.{n}.1", f"02:00:00:00:01:{n:02x}") for n in range(200))))
            self.agent.store(self.records(*(udp(DNS(qd=DNSQR(qname=f"n{n}.example.org"))) for n in range(200))))
        self.assertEqual((Device.objects.count(), Site.objects.count()), (30, 40))
        self.assertEqual(Alert.objects.filter(kind="device").count(), alerts.MAX_NEW)
        self.assertEqual(Alert.objects.filter(kind="flood").count(), 1)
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
        fields = {"protocol": "TCP", "source": LAPTOP_IP, "destination": REMOTE, "size": 1}
        Packet.objects.bulk_create([Packet(time=old, **fields)] + [Packet(time=now, **fields) for _ in range(8)])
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
        self.assertEqual(SystemStat.objects.count(), 1)
        self.assertEqual(Alert.objects.count(), 2)
        with mock.patch.multiple(agent_module, MAX_ALERTS=1, MAX_DEVICES=1):
            self.agent.prune()
        self.assertEqual(Alert.objects.get().last_seen, now)
        self.assertEqual(set(Device.objects.values_list("mac", flat=True)), {"1", "2"}, "the named one never goes")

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
