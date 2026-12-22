"""The background process that listens, counts, watches and tidies up. Run it with `manage.py agent`."""

import fcntl
import logging
import os
import queue
import signal
import statistics
import struct
import threading
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

import psutil
from django.conf import settings
from django.db import transaction
from django.db.models import F, Max, Min
from scapy.config import conf
from scapy.utils import RawPcapReader

from .alerts import FLOOD, raise_alert
from .detect import Blocklist, Detector, Finding, is_lan
from .models import (
    AgentStatus,
    Alert,
    BlockEntry,
    Config,
    Device,
    DeviceTraffic,
    Packet,
    Rule,
    Severity,
    Site,
    SystemStat,
    Traffic,
)
from .parse import parse

logger = logging.getLogger(__name__)

LEARNING = timedelta(hours=1)  # devices met this soon after the first one are taken as known
MBIT = 125_000  # bytes per second

# Addresses and names are easy to make up, so what they add to the database has limits. A network in ordinary use
# never reaches them, and what is over a limit this minute gets its turn in the next.
NEW_DEVICES, MAX_DEVICES = 100, 2_000  # a minute, in total
NEW_SITES, MAX_SITES = 1_000, 200_000
SITES_AT_ONCE = 2_000  # different names in one batch
FINDINGS_AT_ONCE = 200
MAX_ALERTS = 5_000


def moment(seconds):
    return datetime.fromtimestamp(seconds, UTC)


def find_default_interface():
    """Scapy looks once, at start. Look again so a laptop that changes networks is followed."""
    try:
        conf.ifaces.reload()
        conf.route.resync()
        conf.iface = conf.route.route("0.0.0.0", verbose=0)[0] or conf.iface  # noqa: S104 - looks up a route
    except Exception:
        logger.exception("Could not work out the default interface")


def interfaces():
    """Interfaces that are up and have an address, the default one first."""
    stats = psutil.net_if_stats()
    names = [
        name
        for name, addresses in psutil.net_if_addrs().items()
        if name in stats and stats[name].isup and any(a.family.name in ("AF_INET", "AF_INET6") for a in addresses)
    ]
    default = str(getattr(conf.iface, "name", conf.iface))
    return sorted(names, key=lambda name: (name != default, name))


def frames(path):
    """The frames of a capture file: bytes, time, full size and kind of link."""
    with RawPcapReader(path) as reader:
        for raw, about in reader:
            if hasattr(about, "tshigh"):  # pcapng, where a packet may come without a time
                stamp = about.tshigh is not None and ((about.tshigh << 32) + about.tslow) / about.tsresol
                linktype = about.linktype
            else:
                stamp = about.sec + about.usec / (1e9 if reader.nano else 1e6)
                linktype = reader.linktype
            link = conf.l2types.num2layer.get(linktype)
            yield raw, stamp or time.time(), about.wirelen or 0, getattr(link, "__name__", "")


class Capture(threading.Thread):
    """Reads frames from the chosen interfaces into a queue until told to stop."""

    def __init__(self, names, bpf, out):
        super().__init__(daemon=True)
        self.names, self.bpf, self.out = names, bpf, out
        self.stopping = threading.Event()
        self.error, self.dropped = "", 0
        self.counted = {}

    def run(self):
        sockets, asked = [], time.monotonic()
        try:
            for name in self.names:
                sockets.append(conf.L2listen(iface=name, filter=self.bpf or None))
            logger.info("Capturing on %s", ", ".join(self.names))
            while not self.stopping.is_set():
                for sock in sockets[0].select(sockets, 0.5):
                    link, raw, when = sock.recv_raw()
                    record = raw and parse(raw, float(when or time.time()), link=link.__name__)
                    if record:
                        try:
                            self.out.put_nowait(record)
                        except queue.Full:
                            self.dropped += 1
                if time.monotonic() - asked > 1:
                    asked = time.monotonic()
                    self.count_dropped(sockets)
        except Exception as error:
            self.error = self.explain(error)
            logger.error("Capture stopped. %s", self.error)
        finally:
            for sock in sockets:
                sock.close()

    def count_dropped(self, sockets):
        """Adds the packets the system threw away because nobody read them in time."""
        for sock in sockets:
            if hasattr(sock, "get_stats"):  # macOS counts from the start
                total = sock.get_stats()[1] or 0
                self.dropped += max(total - self.counted.get(sock, 0), 0)
                self.counted[sock] = total
            else:  # Linux counts since it was last asked: SOL_PACKET, PACKET_STATISTICS
                self.dropped += struct.unpack("II", sock.ins.getsockopt(263, 6, 8))[1]

    @staticmethod
    def explain(error):
        if isinstance(error, PermissionError) or "ermission" in str(error) or "root" in str(error):
            return "Capturing packets needs administrator rights. Start the agent with sudo."
        return str(error) or type(error).__name__

    def stop(self):
        self.stopping.set()
        self.join(5)


class Agent:
    def __init__(self):
        self.queue = queue.Queue(50_000)
        self.detector = Detector()
        self.config = Config.load()
        self.blocklist, self.blocklist_version = Blocklist(), None
        self.capture = None
        self.capture_retry = 0
        self.stopping = threading.Event()
        self.samples = []  # system readings since the last full minute
        self.minute = int(time.time() // 60)
        self.counters = None
        self.packets = 0
        self.live = {}
        self.batch, self.tries = [], 0  # taken from the queue, not stored yet
        self.added = Counter()  # new rows per table and minute
        self.hostnames = {}  # hardware address -> the name it gave, until the device is met
        self.reload_blocklist()

    # Storing what was captured

    def room(self, table, limit, when):
        """False once `limit` new rows were added this minute."""
        self.added[table, int(when // 60)] += 1
        count = self.added[table, int(when // 60)]
        if count == limit + 1:
            raise_alert(FLOOD, moment(when))
        return count <= limit

    def store(self, records):
        """Files one batch of records: packets, totals, devices, sites and alerts."""
        if not records:
            return
        with transaction.atomic():
            Packet.objects.bulk_create(
                [
                    Packet(
                        time=moment(r.time),
                        protocol=r.protocol,
                        size=r.size,
                        source=r.source,
                        source_port=r.source_port,
                        destination=r.destination,
                        destination_port=r.destination_port,
                    )
                    for r in records
                ],
                batch_size=1000,
            )
            self.count_traffic(records)
            devices = self.count_devices(records)
            if self.config.record_sites:
                self.count_sites(records, devices)
            self.look_for_trouble(records)

    def count_traffic(self, records):
        packets, size = Counter(), Counter()
        for r in records:
            key = (int(r.time // 60), r.protocol)
            packets[key] += 1
            size[key] += r.size
        for (minute, protocol), count in packets.items():
            total = size[minute, protocol]
            row = Traffic.objects.filter(minute=minute, protocol=protocol)
            if not row.update(packets=F("packets") + count, bytes=F("bytes") + total):
                Traffic.objects.create(minute=minute, protocol=protocol, packets=count, bytes=total)

    def count_devices(self, records):
        """Returns the devices in this batch by hardware address."""
        sent, received, latest = Counter(), Counter(), {}
        for r in records:
            minute = int(r.time // 60)
            # ponytail: a public IPv6 address of a local machine is not credited to it, because behind a
            # router the same hardware address also carries everybody else's. Private addresses are.
            if r.source_mac and is_lan(r.source):
                sent[r.source_mac, minute] += r.size
                latest[r.source_mac] = r
            if r.destination_mac and is_lan(r.destination):
                received[r.destination_mac, minute] += r.size
            # A name counts from inside only: packets from the internet carry the router's hardware address.
            # Somebody asking for an address by DHCP has none yet.
            if r.hostname and r.source_mac and (r.source == "0.0.0.0" or is_lan(r.source)):  # noqa: S104
                if len(self.hostnames) >= MAX_DEVICES:
                    self.hostnames.clear()
                self.hostnames[r.source_mac] = r.hostname

        macs = {mac for mac, _ in sent | received} | self.hostnames.keys()
        devices = Device.objects.in_bulk(macs, field_name="mac")
        for mac, r in latest.items():
            seen = moment(r.time)
            device = devices.get(mac)
            if device is None:
                if not self.room("devices", NEW_DEVICES, r.time):
                    continue
                device = devices[mac] = self.meet(mac, r.source, seen)
            device.last_seen = max(device.last_seen, seen)
            if "." in r.source or not device.ip:
                device.ip = r.source
        for mac in self.hostnames.keys() & devices.keys():
            devices[mac].hostname = self.hostnames.pop(mac)
        for mac, minute in sent | received:
            if device := devices.get(mac):
                out, into = sent[mac, minute], received[mac, minute]
                device.bytes_out += out
                device.bytes_in += into
                row = DeviceTraffic.objects.filter(minute=minute, device=device)
                if not row.update(bytes_out=F("bytes_out") + out, bytes_in=F("bytes_in") + into):
                    DeviceTraffic.objects.create(minute=minute, device=device, bytes_out=out, bytes_in=into)
        # Named fields only: the owner may be renaming a device in the web interface right now.
        Device.objects.bulk_update(
            devices.values(), ["ip", "hostname", "last_seen", "bytes_in", "bytes_out"], batch_size=100
        )
        return devices

    def meet(self, mac, ip, seen):
        first = Device.objects.aggregate(t=Min("first_seen"))["t"]
        learning = first is None or seen - first < LEARNING
        if int(mac[:2], 16) & 2:
            vendor = "Private address"  # phones make these up to avoid being tracked
        else:
            vendor = conf.manufdb.lookup(mac)[1]
            vendor = "" if vendor.lower() == mac else vendor[:100]
        device = Device.objects.create(mac=mac, ip=ip, vendor=vendor, known=learning, first_seen=seen, last_seen=seen)
        if not learning:
            raise_alert(
                Finding(
                    Alert.Kind.DEVICE,
                    f"device:{mac}",
                    Severity.MEDIUM,
                    f"New device on the network: {ip}",
                    f"{mac}, {vendor or 'unknown maker'}",
                ),
                seen,
            )
        return device

    def count_sites(self, records, devices):
        counts, latest = Counter(), {}
        for r in records:
            if r.site:
                counts[r.source, r.site[1]] += 1
                latest[r.source, r.site[1]] = r
        for (client, name), count in counts.most_common(SITES_AT_ONCE):
            r = latest[client, name]
            seen = moment(r.time)
            row = Site.objects.filter(client=client, name=name)
            if row.update(count=F("count") + count, last_seen=seen) or not self.room("sites", NEW_SITES, r.time):
                continue
            Site.objects.create(
                client=client,
                name=name,
                seen_in=r.site[0],
                count=count,
                device=devices.get(r.source_mac) if is_lan(client) else None,
                first_seen=seen,
                last_seen=seen,
            )

    def look_for_trouble(self, records):
        findings, counts, when = {}, Counter(), {}
        for r in records:
            for finding in (*self.detector.check(r), *self.blocked(r)):
                findings[finding.key] = finding
                counts[finding.key] += 1
                when[finding.key] = moment(r.time)
        for key in list(findings)[:FINDINGS_AT_ONCE]:
            raise_alert(findings[key], when[key], counts[key])
        if len(findings) > FINDINGS_AT_ONCE:
            raise_alert(FLOOD, moment(records[-1].time))

    def blocked(self, r):
        for ours, theirs in ((r.source, r.destination), (r.destination, r.source)):
            if entry := self.blocklist.address(theirs):
                yield Finding(
                    Alert.Kind.BLOCKED,
                    f"blocked:{entry}:{ours}",
                    Severity.HIGH,
                    f"{ours} exchanged traffic with {theirs}",
                    f"Blocklist entry: {entry}",
                )
        if r.site and (entry := self.blocklist.domain(r.site[1])):
            yield Finding(
                Alert.Kind.BLOCKED,
                f"blocked:{entry}:{r.source}",
                Severity.HIGH,
                f"{r.source} asked for {r.site[1]}",
                f"Blocklist entry: {entry}",
            )

    # The machine itself

    def sample(self):
        """Reads the machine's load and network speed."""
        now = time.monotonic()
        wanted = self.capture.names if self.capture else interfaces()[:1]
        nics = psutil.net_io_counters(pernic=True)
        totals = [sum(getattr(nics[n], f) for n in wanted if n in nics) for f in ("bytes_recv", "bytes_sent")]
        rates = [0, 0]
        if self.counters and self.counters[0] == wanted:
            seconds = max(now - self.counters[1], 0.1)
            rates = [max(new - old, 0) / seconds for new, old in zip(totals, self.counters[2], strict=True)]
        self.counters = (wanted, now, totals)
        reading = {
            "cpu": psutil.cpu_percent(),
            "memory": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage(settings.DATA_DIR).percent,
            "download": rates[0],
            "upload": rates[1],
        }
        self.samples.append(reading)
        return reading

    def finish_minute(self, minute):
        """Files the average of the past minute, checks the rules against it and tidies up."""
        if self.samples:
            averages = {k: statistics.fmean(s[k] for s in self.samples) for k in self.samples[0]}
            SystemStat.objects.update_or_create(minute=minute, defaults=averages)
            self.samples = []
            self.check_rules(minute)
            self.check_spike(minute)
        self.detector.expire(time.time())
        self.added.clear()
        self.prune()
        find_default_interface()

    def check_rules(self, minute):
        for rule in Rule.objects.all():
            values = SystemStat.objects.filter(minute__gt=minute - rule.minutes, minute__lte=minute)
            values = list(values.values_list(rule.metric, flat=True))
            if rule.metric in (Rule.Metric.DOWNLOAD, Rule.Metric.UPLOAD):
                values = [v / MBIT for v in values]
            if len(values) == rule.minutes and min(values) >= rule.threshold:
                raise_alert(
                    Finding(Alert.Kind.RULE, f"rule:{rule.pk}", rule.severity, str(rule), f"Now at {values[-1]:.1f}.")
                )

    def check_spike(self, minute):
        rows = SystemStat.objects.filter(minute__gte=minute - 60, minute__lt=minute)
        before = [d + u for d, u in rows.values_list("download", "upload")]
        row = SystemStat.objects.get(minute=minute)
        now = row.download + row.upload
        if len(before) < 30 or now < 1_000_000:  # under 8 Mbit/s is never news
            return
        usual = statistics.fmean(before)
        if now > usual + 4 * statistics.pstdev(before) and now > 3 * usual:
            raise_alert(
                Finding(
                    Alert.Kind.SPIKE,
                    "spike",
                    Severity.LOW,
                    "Much more traffic than usual",
                    f"{now / MBIT:.0f} Mbit/s, against {usual / MBIT:.1f} over the past hour.",
                )
            )

    def prune(self):
        """Keeps every table within its limits and the history within the days asked for."""
        oldest_kept = Packet.objects.order_by("-id").values_list("id", flat=True)[self.config.max_packets :][:1]
        if oldest_kept:
            Packet.objects.filter(id__lte=oldest_kept[0]).delete()
        cutoff = moment(time.time()) - timedelta(days=self.config.keep_days)
        minute = int(cutoff.timestamp() // 60)
        Packet.objects.filter(time__lt=cutoff).delete()
        Site.objects.filter(last_seen__lt=cutoff).delete()
        Alert.objects.filter(status=Alert.Status.RESOLVED, last_seen__lt=cutoff).delete()
        # A muted alert stays: it is what keeps the problem quiet. So does a device you named or know.
        alerts = Alert.objects.exclude(status=Alert.Status.MUTED)
        unnamed = Device.objects.filter(name="")
        unnamed.filter(known=False, last_seen__lt=cutoff).delete()
        for rows, order, limit in (
            (Site.objects.all(), ["-last_seen"], MAX_SITES),
            (alerts, ["-last_seen"], MAX_ALERTS),
            (unnamed, ["-known", "-last_seen"], MAX_DEVICES),
        ):
            rows.filter(pk__in=list(rows.order_by(*order).values_list("pk", flat=True)[limit:])).delete()
        for model in (Traffic, DeviceTraffic, SystemStat):
            model.objects.filter(minute__lt=minute).delete()

    # Running

    def reload_blocklist(self):
        version = BlockEntry.objects.aggregate(t=Max("id"))["t"], BlockEntry.objects.count()
        if version != self.blocklist_version:
            self.blocklist = Blocklist(BlockEntry.objects.values_list("value", flat=True))
            self.blocklist_version = version

    def follow_config(self):
        """Starts, stops or restarts the capture to match what the web interface asks for."""
        self.config = Config.load()
        self.reload_blocklist()
        names = self.config.interfaces or interfaces()[:1]
        wanted = None if self.config.paused or not names else (names, self.config.bpf)
        running = self.capture and (self.capture.names, self.capture.bpf)
        failed = self.capture and not self.capture.is_alive()
        if wanted == running and not (failed and time.monotonic() > self.capture_retry):
            return
        if self.capture:
            self.capture.stop()
        self.capture = Capture(*wanted, self.queue) if wanted else None
        self.capture_retry = time.monotonic() + 30
        if self.capture:
            self.capture.start()

    def drain(self):
        records = []
        while len(records) < 20_000:
            try:
                records.append(self.queue.get_nowait())
            except queue.Empty:
                break
        return records

    def report(self, seconds):
        capture = self.capture
        alive = bool(capture and capture.is_alive())
        self.live = self.sample() | {
            "packets": self.packets / seconds,
            "dropped": capture.dropped if capture else 0,
        }
        self.packets = 0
        AgentStatus.objects.update_or_create(
            pk=1,
            defaults={
                "heartbeat": time.time(),
                "capturing": capture.names if alive else [],
                "available": interfaces(),
                "error": capture.error if capture else "",
                "live": self.live,
            },
        )

    def step(self):
        """One round of work, every couple of seconds."""
        self.follow_config()
        self.store_waiting()
        minute = int(time.time() // 60)
        if minute != self.minute:
            self.finish_minute(self.minute)
            self.minute = minute

    def store_waiting(self):
        """Stores what came in. When that fails the batch is kept and tried twice more."""
        if not self.batch:
            self.batch, self.tries = self.drain(), 3
            self.packets += len(self.batch)
        self.tries -= 1
        try:
            self.store(self.batch)
        except Exception:
            if self.tries:
                raise
            logger.exception("Giving up on %d packets", len(self.batch))
        self.batch = []

    def run(self):
        folder = os.open(settings.DATA_DIR, os.O_RDONLY)  # stays open, and so locked, until this process ends
        try:
            fcntl.flock(folder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Another agent is already running on this database.") from None
        for name in (signal.SIGINT, signal.SIGTERM):
            signal.signal(name, lambda *_: self.stopping.set())
        logger.info("Agent started")
        self.sample()
        reported = time.monotonic()
        while not self.stopping.wait(1):
            try:
                self.step()
                now = time.monotonic()
                self.report(now - reported)
                reported = now
            except Exception:
                logger.exception("This round failed, carrying on")
        if self.capture:
            self.capture.stop()
        while self.batch or not self.queue.empty():
            try:
                self.store_waiting()
            except Exception:
                logger.exception("Could not store the last packets, trying again")
        AgentStatus.objects.filter(pk=1).update(heartbeat=0, capturing=[])
        logger.info("Agent stopped")

    def read(self, path):
        """Imports a capture file. Returns how many packets it understood, and how many there were."""
        understood = total = 0
        batch = []
        for raw, when, size, link in frames(path):
            total += 1
            if record := parse(raw, when, size, link):
                batch.append(record)
            if len(batch) >= 5000:
                self.store(batch)
                understood, batch = understood + len(batch), []
        self.store(batch)
        return understood + len(batch), total
