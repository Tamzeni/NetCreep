import math
import random
import time
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from monitor.models import (
    AgentStatus,
    Alert,
    BlockEntry,
    Device,
    DeviceTraffic,
    Packet,
    Site,
    SystemStat,
    Traffic,
)  # fmt: skip

DEVICES = [
    ("192.168.1.1", "router", "Example Networks", "Router", 0.02),
    ("192.168.1.20", "study-laptop", "Private address", "Study laptop", 1.0),
    ("192.168.1.21", "phone", "Private address", "Phone", 0.4),
    ("192.168.1.30", "living-room-tv", "Example Electronics", "Living room TV", 2.2),
    ("192.168.1.40", "nas", "Example Storage", "Backup drive", 0.6),
    ("192.168.1.50", "printer", "Example Printers", "", 0.01),
    ("192.168.1.77", "", "", "", 0.05),
]
SITES = [
    ("video.example.com", 420), ("mail.example.org", 310), ("news.example.net", 190), ("cdn.example.com", 650),
    ("updates.example.org", 75), ("music.example.com", 160), ("weather.example.net", 48),
    ("photos.example.com", 95), ("tracker.example.net", 34), ("time.example.org", 22),
]  # fmt: skip


class Command(BaseCommand):
    help = "Fills an empty database with made-up data, to look around without capturing anything."

    @transaction.atomic
    def handle(self, *args, **options):
        if Device.objects.exists() or Packet.objects.exists():
            raise CommandError("This database already has data. Point NETCREEP_DATA_DIR at an empty folder.")
        dice = random.Random(7)  # noqa: S311 - the same picture every time
        now, minute = timezone.now(), int(time.time() // 60)

        devices = []
        for number, (ip, host, vendor, name, _) in enumerate(DEVICES, 1):
            new = number == len(DEVICES)
            devices.append(
                Device.objects.create(
                    mac=f"02:00:00:00:00:{number:02x}",
                    ip=ip,
                    hostname=host,
                    vendor=vendor,
                    name=name,
                    known=not new,
                    last_seen=now + timedelta(days=1) if number != 6 else now - timedelta(hours=9),
                    first_seen=now - (timedelta(minutes=26) if new else timedelta(days=40 - number)),
                )
            )

        system, traffic, used = [], [], []
        for m in range(minute - 1440, minute + 1):
            hour = time.localtime(m * 60).tm_hour + (m % 60) / 60
            busy = 0.12 + 0.88 * max(0, math.sin((hour - 7) / 17 * math.pi)) ** 2
            down = 6_000_000 * busy * dice.uniform(0.6, 1.4)
            up = 700_000 * busy * dice.uniform(0.6, 1.4)
            system.append(
                SystemStat(
                    minute=m,
                    cpu=8 + 30 * busy * dice.uniform(0.7, 1.3),
                    memory=52 + 9 * busy,
                    disk=61.4,
                    download=down,
                    upload=up,
                )
            )
            total = (down + up) * 60
            for protocol, part, size in (
                ("TCP", 0.66, 900),
                ("UDP", 0.33, 1100),
                ("ICMP", 0.004, 90),
                ("ARP", 0.001, 50),
            ):
                amount = int(total * part)
                traffic.append(Traffic(minute=m, protocol=protocol, bytes=amount, packets=amount // size))
            weights = [d[4] * dice.uniform(0.3, 1.7) for d in DEVICES]
            for device, weight in zip(devices, weights, strict=True):
                if device is devices[-1] and m < minute - 26:
                    continue
                into, out = int(down * 60 * weight / sum(weights)), int(up * 60 * weight / sum(weights))
                device.bytes_in += into
                device.bytes_out += out
                used.append(DeviceTraffic(minute=m, device=device, bytes_in=into, bytes_out=out))
        SystemStat.objects.bulk_create(system, batch_size=500)
        Traffic.objects.bulk_create(traffic, batch_size=500)
        DeviceTraffic.objects.bulk_create(used, batch_size=500)
        Device.objects.bulk_update(devices, ["bytes_in", "bytes_out"])

        packets = []
        for age in sorted((dice.uniform(0, 3600) for _ in range(4000)), reverse=True):
            device = dice.choices(DEVICES, [d[4] for d in DEVICES])[0]
            theirs = dice.choice(("203.0.113.", "198.51.100.")) + str(dice.choice((10, 25, 80, 118, 200)))
            protocol, port = dice.choices(
                [("TCP", 443), ("UDP", 443), ("UDP", 53), ("TCP", 80), ("UDP", 123), ("ICMP", None)],
                [50, 25, 12, 4, 2, 2],
            )[0]
            mine = (device[0], dice.randint(49152, 65535) if port else None)
            other = ("192.168.1.1" if port == 53 else theirs, port)
            source, destination = (mine, other) if dice.random() < 0.4 else (other, mine)
            packets.append(
                Packet(
                    time=now - timedelta(seconds=age),
                    protocol=protocol,
                    source=source[0],
                    source_port=source[1],
                    destination=destination[0],
                    destination_port=destination[1],
                    size=dice.choice((60, 90, 583, 1200, 1514)),
                )
            )
        Packet.objects.bulk_create(packets, batch_size=500)

        for name, count in SITES:
            for device in dice.sample(devices, dice.randint(1, 4)):
                Site.objects.create(
                    client=device.ip,
                    device=device,
                    name=name,
                    seen_in=dice.choice(("DNS", "TLS")),
                    count=int(count * dice.uniform(0.2, 1)),
                    first_seen=now - timedelta(days=9),
                    last_seen=now - timedelta(minutes=dice.randint(0, 300)),
                )

        BlockEntry.objects.create(value="tracker.example.net")
        for kind, severity, title, detail, age, count, status in (
            ("device", "medium", "New device on the network: 192.168.1.77", "02:00:00:00:00:07, unknown maker", 26, 1, "open"),
            ("scan", "high", "192.168.1.77 is scanning ports on 192.168.1.40", "It tried 15 or more different ports within 60 seconds.", 11, 7, "open"),
            ("blocked", "high", "192.168.1.30 asked for tracker.example.net", "Blocklist entry: tracker.example.net", 48, 34, "seen"),
            ("spike", "low", "Much more traffic than usual", "96 Mbit/s, against 14.2 over the past hour.", 700, 1, "resolved"),
        ):  # fmt: skip
            Alert.objects.create(
                key=f"demo:{title}",
                kind=kind,
                severity=severity,
                title=title,
                detail=detail,
                count=count,
                status=status,
                first_seen=now - timedelta(minutes=age),
                last_seen=now - timedelta(minutes=age // 3),
            )

        # A heartbeat from tomorrow makes the demo look alive for a day.
        AgentStatus.objects.update_or_create(
            pk=1,
            defaults={
                "heartbeat": time.time() + 86400,
                "capturing": ["eth0"],
                "available": ["eth0", "wlan0", "lo"],
                "live": {
                    "cpu": 23.4,
                    "memory": 58.1,
                    "disk": 61.4,
                    "download": 4_310_000,
                    "upload": 512_000,
                    "packets": 612,
                    "dropped": 0,
                },
            },
        )
        self.stdout.write("Demo data is in. Create an account with `manage.py createsuperuser` and sign in.")
