import csv
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
from datetime import timedelta
from io import StringIO
from pathlib import Path
from unittest import mock

from django.conf import settings
from django.contrib.auth.models import User
from django.core.cache import cache
from django.core.management import CommandError, call_command
from django.test import SimpleTestCase, TestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from monitor.management.commands import web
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
from monitor.templatetags.netcreep import amount, short
from monitor.urls import urlpatterns
from monitor.views import device_names

PAGES = ["dashboard", "devices", "traffic", "sites", "packets", "alerts", "system", "settings", "live", "charts"]
CHANGES = {
    "forget_device": Device, "alert_action": Alert, "delete_rule": Rule, "delete_block": BlockEntry,
    "resolve_all": None, "pause": None, "test_notification": None,
}  # fmt: skip


class Web(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.staff = User.objects.create_user("owner", password="correct horse", is_staff=True)
        cls.guest = User.objects.create_user("guest", password="correct horse")

    def setUp(self):
        cache.clear()
        self.client.force_login(self.staff)

    def text(self, name, *args, query="", status=200):
        response = self.client.get(reverse(name, args=args) + query)
        self.assertEqual(response.status_code, status)
        return response.content.decode()


class EmptyTest(Web):
    def test_every_page_works_before_anything_is_captured(self):
        for name in PAGES:
            self.text(name)
        self.assertIn("agent is not running", self.text("dashboard"))
        self.assertEqual(self.client.get(reverse("export_packets", args=["json"])).getvalue(), b"[]\n")

    def test_missing_things(self):
        self.assertIn("nothing here", self.text("device", 99, status=404))
        self.text("export_packets", "xml", status=404)


class DemoTest(Web):
    @classmethod
    def setUpTestData(cls):
        super().setUpTestData()
        call_command("demo", stdout=StringIO())

    def test_every_page(self):
        for name in PAGES:
            text = self.text(name)
            self.assertNotIn("{{", text)
            self.assertNotIn("{%", text)
        for pk in Device.objects.values_list("pk", flat=True):
            self.text("device", pk)

    def test_pages_obey_the_content_security_policy(self):
        """Inline scripts, styles and handlers would be silently dropped by the browser."""
        for name in PAGES[:-2]:
            response = self.client.get(reverse(name))
            self.assertIn("default-src 'self'", response["Content-Security-Policy"])
            text = response.content.decode()
            self.assertNotRegex(text, r"<style|\sstyle=|\son[a-z]+=|<script>|javascript:")
            self.assertNotRegex(text, r'(src|href)="(https?:)?//')

    def test_static_files_exist(self):
        for path in set(re.findall(r'(?:src|href)="(/static/[^"]+)"', self.text("dashboard"))):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_demo_refuses_a_database_in_use(self):
        with self.assertRaises(CommandError):
            call_command("demo")

    def test_charts_line_up(self):
        for query, keys in (("?range={}", ["cpu", "download", "tcp", "other"]), ("?range={}&device=2", ["down", "up"])):
            for name in ("1h", "24h", "7d", "30d", "nonsense"):
                data = json.loads(self.text("charts", query=query.format(name)))
                for key in keys:
                    self.assertEqual(len(data[key]), len(data["times"]), (name, key))
        day = json.loads(self.text("charts", query="?range=24h"))
        self.assertTrue(all(value for value in day["cpu"] + day["tcp"]), "a full day of demo data has no gaps")
        # Every slot holds minutes of the same kind, so the unfinished newest one must not dip.
        self.assertGreater(day["memory"][-1], 50)

    def test_a_chart_tells_no_record_from_no_traffic(self):
        Config.objects.update_or_create(pk=1, defaults={"keep_days": 1})
        now = int(time.time() // 60)
        Traffic.objects.create(minute=now - 3 * 1440, protocol="TCP", bytes=1)
        Traffic.objects.filter(minute=now - 30).update(bytes=0)
        data = json.loads(self.text("charts", query="?range=1h"))
        self.assertEqual((data["tcp"].count(0), None in data["tcp"]), (1, False), "it was listening, and heard nothing")
        week = {q: json.loads(self.text("charts", query=q)) for q in ("?range=7d", "?range=7d&device=2")}
        heard = [sum(v is not None for v in d[key]) for d, key in zip(week.values(), ("tcp", "down"), strict=True)]
        self.assertEqual(heard[0] - heard[1], 1, "the totals stay longer than the history of a device")
        Traffic.objects.update(bytes=0)
        self.assertNotIn("<td>TCP", self.text("traffic"))
        Traffic.objects.all().delete()
        self.assertEqual(set(json.loads(self.text("charts", query="?range=1h"))["tcp"]), {None}, "paused")
        SystemStat.objects.all().delete()
        DeviceTraffic.objects.all().delete()
        for query in ("?range=1h", "?range=1h&device=2", "?device=%C2%B2", f"?device={'9' * 30}"):
            data = json.loads(self.text("charts", query=query))
            self.assertEqual({v for key in data.keys() - {"times", "step"} for v in data[key]}, {None}, query)

    def test_a_stranger_does_not_put_a_name_on_your_device(self):
        now = timezone.now()
        mine = Device.objects.create(mac="1", ip="10.0.0.9", name="Mine", first_seen=now, last_seen=now)
        other = {"ip": "10.0.0.9", "hostname": "printer", "first_seen": now, "last_seen": now + timedelta(seconds=5)}
        Device.objects.create(mac="2", **other)
        self.assertEqual(device_names()["10.0.0.9"], "Mine")
        Device.objects.filter(pk=mine.pk).update(last_seen=now - timedelta(days=9))
        self.assertEqual(device_names()["10.0.0.9"], "printer", "the address was handed on")

    def test_live(self):
        data = json.loads(self.text("live"))
        self.assertTrue(data["running"])
        self.assertEqual((len(data["packets"]), data["open_alerts"]), (12, 2))

    def test_packet_filter_and_paging(self):
        total = Packet.objects.filter(destination_port=53).count() + Packet.objects.filter(source_port=53).count()
        self.assertIn(f"{total} packets", self.text("packets", query="?port=53"))
        self.assertIn("No packets match", self.text("packets", query="?address=10.9.9.9"))
        self.assertIn("Page 2 of", self.text("packets", query="?page=2"))
        self.assertIn("port=443&amp;page=2", self.text("packets", query="?port=443"), "paging keeps the filter")
        Packet.objects.all().delete()
        fields = {"time": timezone.now(), "protocol": "TCP", "destination": "203.0.113.7", "size": 60}
        for source in ("10.0.0.1", "10.0.0.12", "fe80::1"):
            Packet.objects.create(source=source, **fields)
        for address, count in (("10.0.0.1", 1), ("10.0.0.", 2), ("FE80:0::1", 1), ("203.0.113.7", 3)):
            self.assertIn(f"{count} packet", self.text("packets", query=f"?address={address}"), address)
        for bad in ("?port=x", "?address=';--", "?protocol=zz", "?page=zz"):
            self.text("packets", query=bad)

    def test_many_devices_come_in_pages(self):
        now = timezone.now()
        Device.objects.bulk_create(Device(mac=str(n), first_seen=now, last_seen=now) for n in range(150))
        self.assertIn("Page 1 of 2", self.text("devices"))

    def test_traffic_tables(self):
        Packet.objects.all().delete()
        fields = {"time": timezone.now(), "protocol": "TCP", "size": 100}
        Packet.objects.create(
            source="10.0.0.1", source_port=50000, destination="203.0.113.7", destination_port=443, **fields
        )
        Packet.objects.create(
            source="203.0.113.7", source_port=443, destination="10.0.0.1", destination_port=50000, **fields
        )
        text = self.text("traffic")
        self.assertIn("?port=443&amp;protocol=TCP", text)
        self.assertNotIn("port=50000", text, "only the service's side of a connection is a port of interest")
        self.assertIn("No full 24h before it", text, "a day of data has nothing to compare with")
        Packet.objects.all().delete()
        self.assertIn("?port=443", self.text("traffic"), "remembered for a minute")

    def test_exports_follow_the_filter(self):
        count = Packet.objects.filter(protocol="ICMP").count()
        url = "?protocol=ICMP"
        rows = list(
            csv.DictReader(StringIO(self.client.get(reverse("export_packets", args=["csv"]) + url).getvalue().decode()))
        )
        self.assertEqual((len(rows), rows[0]["protocol"]), (count, "ICMP"))
        rows = json.loads(self.client.get(reverse("export_packets", args=["json"]) + url).getvalue())
        self.assertEqual((len(rows), rows[0]["protocol"]), (count, "ICMP"))
        self.text("export_packets", "csv", query="?port=x", status=404)
        total = json.loads(self.client.get(reverse("export_packets", args=["json"])).getvalue())
        self.assertEqual(len(total), Packet.objects.count(), "more than one turn")

    def test_unread_exports_do_not_use_up_the_server(self):
        url = reverse("export_packets", args=["csv"])
        self.client.head(url).close()
        waiting = [self.client.get(url) for _ in range(2)]
        self.assertRedirects(self.client.get(url + "?port=53"), reverse("packets") + "?port=53")
        for response in waiting:
            response.close()
        self.assertTrue(self.client.get(url).getvalue())

    def test_site_search(self):
        text = self.text("sites", query="?q=TRACKER")
        self.assertIn("tracker.example.net", text)
        self.assertNotIn("mail.example.org", text)
        self.assertIn("&lt;b&gt;", self.text("sites", query="?q=<b>"))

    def test_guests_look_but_do_not_change(self):
        self.client.force_login(self.guest)
        for name in PAGES:
            self.text(name)
        for name, model in CHANGES.items():
            args = [model.objects.first().pk] if model else []
            response = self.client.post(reverse(name, args=args))
            self.assertContains(response, "look but not change", status_code=403)
        for url in (reverse("settings"), reverse("device", args=[1])):
            self.assertEqual(self.client.post(url, {"form": "block", "entries": "203.0.113.7"}).status_code, 403)
        self.assertNotIn("Forget this device", self.text("device", Device.objects.first().pk))

    def test_changes_need_a_post(self):
        for name, model in CHANGES.items():
            self.text(name, *([model.objects.first().pk] if model else []), status=405)

    def test_alert_life(self):
        alert = Alert.objects.filter(status="open").first()
        self.client.post(reverse("alert_action", args=[alert.pk]), {"status": "seen", "notes": "Mine"})
        alert.refresh_from_db()
        self.assertEqual((alert.status, alert.notes, alert.handled_by), ("seen", "Mine", "owner"))
        self.client.post(reverse("alert_action", args=[alert.pk]), {"status": "nonsense"})
        alert.refresh_from_db()
        self.assertEqual(alert.status, "seen")
        self.client.post(reverse("alert_action", args=[alert.pk]), {"status": "muted"})
        Alert.objects.filter(pk=alert.pk).update(handled_by="somebody")
        page = self.text("alerts", query="?status=muted")
        first = re.search(r'<button name="status" value="(\w+)">Save note', page)  # the one that Enter presses
        self.assertEqual(first and page.index("<button name") == first.start() and first[1], "muted")
        self.client.post(reverse("alert_action", args=[alert.pk]), {"status": "muted", "notes": "Just the printer"})
        alert.refresh_from_db()
        self.assertEqual((alert.status, alert.notes, alert.handled_by), ("muted", "Just the printer", "somebody"))
        self.client.post(reverse("resolve_all"))
        self.assertFalse(Alert.objects.filter(status="open").exists())
        self.assertIn("Nothing needs your attention", self.text("alerts"))

    def test_one_alert_for_one_problem(self):
        now = timezone.now()
        old = Alert.objects.create(
            key="x", kind="scan", severity="low", title="x", status="resolved", first_seen=now, last_seen=now
        )
        new = Alert.objects.create(key="x", kind="scan", severity="low", title="x", first_seen=now, last_seen=now)
        url = reverse("alert_action", args=[old.pk])
        self.assertContains(self.client.post(url, {"status": "open"}, follow=True), "already is an alert")
        self.assertEqual(Alert.objects.filter(key="x").exclude(status="resolved").get(), new)
        new.delete()
        self.client.post(url, {"status": "open"})
        self.assertEqual(Alert.objects.get(key="x").status, "open")

    def test_device_name_and_forget(self):
        device = Device.objects.get(ip="192.168.1.77")
        before = device.bytes_in
        url = reverse("device", args=[device.pk])
        self.client.post(url, {"name": "<b>Camera</b>", "known": "on", "bytes_in": 1})
        device.refresh_from_db()
        self.assertEqual((str(device), device.known, device.bytes_in), ("<b>Camera</b>", True, before))
        self.assertNotIn("<b>Camera", self.text("devices"))
        self.client.post(reverse("forget_device", args=[device.pk]))
        self.assertFalse(Device.objects.filter(pk=device.pk).exists() or Site.objects.filter(device=device.pk).exists())


class SettingsTest(Web):
    def save(self, **data):
        return self.client.post(reverse("settings"), data)

    def test_config(self):
        AgentStatus.objects.create(pk=1, available=["eth0"])
        good = {"form": "config", "interfaces": ["eth0"], "bpf": "not port 22", "max_packets": 5000, "keep_days": 7}
        self.assertRedirects(self.save(**good), reverse("settings"))
        config = Config.load()
        self.assertEqual(
            (config.interfaces, config.bpf, config.record_sites, config.keep_days), (["eth0"], "not port 22", False, 7)
        )
        for bad in (
            {"interfaces": ["nope"]},
            {"bpf": "ip; rm -rf /"},
            {"bpf": "$(id)"},
            {"max_packets": 1},
            {"keep_days": 0},
        ):
            self.assertEqual(self.save(**good | bad).status_code, 200, bad)
        self.assertEqual(Config.load().keep_days, 7)

    def test_pause(self):
        self.client.post(reverse("pause"), {"paused": "1"})
        self.assertTrue(Config.load().paused)
        self.assertIn("Resume capture", self.text("settings"))
        self.client.post(reverse("pause"), {"paused": "0"})
        self.assertFalse(Config.load().paused)

    def test_rules(self):
        count = Rule.objects.count()
        self.save(form="rule", metric="upload", threshold="50", minutes="5", severity="high")
        rule = Rule.objects.get(metric="upload")
        self.assertIn("Upload at 50 Mbit/s or more for 5 min", self.text("settings"))
        self.assertEqual(
            self.save(form="rule", metric="upload", threshold="-1", minutes="0", severity="x").status_code, 200
        )
        self.client.post(reverse("delete_rule", args=[rule.pk]))
        self.assertEqual(Rule.objects.count(), count)

    def test_blocklist(self):
        hosts = "# ads\n0.0.0.0 ads.example.com\n203.0.113.9/24\n\nads.example.com # again"
        self.save(form="block", entries=hosts)
        self.assertEqual(set(BlockEntry.objects.values_list("value", flat=True)), {"ads.example.com", "203.0.113.0/24"})
        response = self.save(form="block", entries="fine.example.com\nnot a domain!")
        self.assertContains(response, "Line 2")
        self.assertEqual(BlockEntry.objects.count(), 2)
        whole = "127.0.0.1 localhost\n127.0.0.1 localhost.localdomain\nfe80::1%lo0 localhost\n0.0.0.0 0.0.0.0\n"
        self.save(form="block", entries=whole + "! an ad list\n0.0.0.0 a.example.net b.example.net")
        self.assertEqual(BlockEntry.objects.filter(value__endswith="example.net").count(), 2)
        self.assertEqual(BlockEntry.objects.count(), 4)
        self.assertContains(self.save(form="block", entries="0.0.0.0/0"), "Line 1")
        BlockEntry.objects.filter(value__endswith="example.net").delete()
        self.client.post(reverse("delete_block", args=[BlockEntry.objects.first().pk]))
        self.assertEqual(BlockEntry.objects.count(), 1)

    def test_nonsense(self):
        self.assertEqual(self.save(form="other").status_code, 404)

    @override_settings(WEBHOOK_URL="https://hooks.example.com/secret-part")
    def test_notification_test_never_shows_the_address(self):
        with mock.patch("urllib.request.urlopen", side_effect=OSError("no route")), self.assertLogs("monitor", "ERROR"):
            response = self.client.post(reverse("test_notification"), follow=True)
        self.assertContains(response, "Webhook: no route")
        self.assertNotContains(response, "secret-part")


class AccountTest(Web):
    def setUp(self):
        super().setUp()
        self.client.logout()

    def sign_in(self, password, name="owner"):
        return self.client.post(reverse("login"), {"username": name, "password": password})

    def test_everything_needs_an_account(self):
        for pattern in urlpatterns:
            args = {"int": [1], "str": ["csv"]}.get((re.findall(r"<(\w+):", str(pattern.pattern)) or [""])[0], [])
            for method in (self.client.get, self.client.post):
                response = method(reverse(pattern.name, args=args))
                self.assertEqual(response.status_code, 302, pattern.name)
                self.assertTrue(response["Location"].startswith("/login/"), pattern.name)

    def test_sign_in_and_out(self):
        self.assertContains(self.sign_in("wrong"), "do not match")
        self.assertRedirects(self.sign_in("correct horse"), "/")
        self.assertRedirects(self.client.post(reverse("logout")), "/login/")

    def test_five_failures_lock_the_door(self):
        for _ in range(5):
            self.sign_in("wrong")
        self.assertEqual(self.sign_in("correct horse").status_code, 200)
        self.assertEqual(self.sign_in("correct horse", "OWNER").status_code, 200)
        self.assertEqual(self.sign_in("correct horse", "guest").status_code, 302, "others are not locked out")

    def test_other_failures_do_not_unlock_the_door(self):
        for _ in range(5):
            self.sign_in("wrong")
        for number in range(400):
            cache.set(f"login-{number}", 1)
        self.assertEqual(self.sign_in("correct horse").status_code, 200)

    def test_favicon_for_pages_that_are_not_ours(self):
        self.assertEqual(self.client.get("/favicon.ico")["Location"], settings.STATIC_URL + "favicon.svg")

    def test_open_redirect(self):
        response = self.client.post(
            reverse("login") + "?next=//evil.example.com", {"username": "owner", "password": "correct horse"}
        )
        self.assertEqual(response["Location"], "/")

    def test_only_superusers_manage_accounts(self):
        self.client.force_login(self.guest)
        self.assertEqual(self.client.get("/admin/auth/user/").status_code, 302)
        self.client.force_login(User.objects.create_superuser("root", password="correct horse"))
        self.assertEqual(self.client.get("/admin/auth/user/").status_code, 200)
        self.assertContains(self.client.get("/"), ">Users<")

    def test_password_change(self):
        self.client.force_login(self.guest)
        new = "a much longer one"
        self.client.post(
            reverse("password"), {"old_password": "correct horse", "new_password1": new, "new_password2": new}
        )
        self.guest.refresh_from_db()
        self.assertTrue(self.guest.check_password(new))


class SetupTest(SimpleTestCase):
    def run_settings(self, folder, code, **env):
        env = {k: v for k, v in os.environ.items() if not k.startswith("NETCREEP_")} | env
        command = [sys.executable, "-c", f"from netcreep import settings as s; {code}"]
        done = subprocess.run(  # noqa: S603
            command,
            env=env | {"NETCREEP_DATA_DIR": folder},
            cwd=settings.BASE_DIR,
            capture_output=True,
            text=True,
            check=True,
        )
        return done.stdout.strip()

    def test_the_key_is_made_once_and_only_for_its_owner(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = str(Path(parent, "data"))
            first, second = (self.run_settings(folder, "print(s.SECRET_KEY)") for _ in range(2))
            self.assertEqual(first, second)
            self.assertGreaterEqual(len(first), 50)
            self.assertEqual([p.name for p in Path(folder).iterdir()], ["secret_key"])
            self.assertEqual(
                [oct(p.stat().st_mode)[-3:] for p in (Path(folder), Path(folder, "secret_key"))], ["700", "600"]
            )

    def test_the_data_folder_has_to_be_a_full_path(self):
        for folder in ("~/netcreep-data", "data"):
            with self.assertRaises(subprocess.CalledProcessError) as caught:
                self.run_settings(folder, "")
            self.assertIn("NETCREEP_DATA_DIR has to be a full path", caught.exception.stderr)
        self.assertFalse(Path(settings.BASE_DIR, "~").exists())

    def test_an_address_the_web_interface_cannot_have(self):
        with socket.create_server(("127.0.0.1", 0)) as taken, mock.patch.object(web, "check_database"):
            for listen in (f"127.0.0.1:{taken.getsockname()[1]}", "127.0.0.1", "nonsense:x"):
                with self.settings(LISTEN=listen), self.assertRaisesMessage(CommandError, "NETCREEP_LISTEN"):
                    call_command("web")

    def test_root_creates_nothing_for_somebody_else(self):
        with tempfile.TemporaryDirectory() as parent:
            code = "print(len(s.SECRET_KEY))"
            as_root = f"import os; os.geteuid = lambda: 0; {code}"
            command = [sys.executable, "-c", as_root.replace(code, f"from netcreep import settings as s; {code}")]
            env = os.environ | {"NETCREEP_DATA_DIR": str(Path(parent, "data")), "NETCREEP_SECRET_KEY": ""}
            subprocess.run(command, env=env, cwd=settings.BASE_DIR, check=True, capture_output=True)  # noqa: S603
            self.assertEqual(list(Path(parent).iterdir()), [])

    def test_this_machine_is_always_an_allowed_host(self):
        with tempfile.TemporaryDirectory() as folder:
            hosts = self.run_settings(folder, "print(s.ALLOWED_HOSTS)", NETCREEP_ALLOWED_HOSTS="net.example.com")
        self.assertIn("127.0.0.1", hosts)
        self.assertIn("net.example.com", hosts)


class FormatTest(SimpleTestCase):
    def test_units(self):
        self.assertEqual([amount(n) for n in (0, 999, 1234, 1234567)], ["0 B", "999 B", "1.2 kB", "1.2 MB"])
        self.assertEqual([short(n) for n in (5, 12345, 1234567)], ["5", "12.3K", "1.2M"])
