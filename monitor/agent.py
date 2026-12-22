"""The background process that listens, counts, watches and tidies up. Run it with `manage.py agent`."""

import fcntl
import logging
import os
import queue
import signal
import statistics
import struct
import sys
import threading
import time
from collections import Counter
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address

import psutil
import scapy.layers.inet6  # noqa: F401 - registers the kinds of link, the interfaces and the capture socket
from django.conf import settings
from django.db import transaction
from django.db.models import F, Max, Min
from scapy.config import conf
from scapy.utils import RawPcapReader

from .alerts import finish_sending, opened, raise_alert, stretch
from .detect import Blocklist, Detector, Finding, flood, is_lan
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

sys.setrecursionlimit(5_000)  # on macOS Scapy goes one call deeper for each of up to 2,000 frames it reads at once

LEARNING = timedelta(hours=1)  # devices met this soon after the capture first began are taken as known
MBIT = 125_000  # bytes per second

# Addresses and names are easy to make up, so what they add to the database has limits. A network in ordinary use
# never reaches them, and what is over a limit this minute gets its turn in the next.
NEW_DEVICES, MAX_DEVICES = 100, 2_000  # a minute, in total
NEW_SITES, MAX_SITES = 1_000, 200_000
SITES_AT_ONCE = 2_000  # different names in one batch
FINDINGS_AT_ONCE = 100  # of one kind
MAX_ALERTS = 1_000  # of one kind
MAX_DEVICE_MINUTES = 5_000_000  # about 250 MB
TOTALS_KEPT = 61 * 1440  # minutes: a month and the month before it
FAILED_READS = 100  # in a row, about a second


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


def leads_somewhere(address):
    """Not the machine itself, nor an address that an interface gives itself without any network."""
    ip = ip_address(address.split("%")[0])
    return not (ip.is_loopback or ip.is_link_local)


def interfaces(connected=False):
    """Interfaces that are up and have an address, the default one first. Or only those connected to a network."""
    stats = psutil.net_if_stats()
    names = [
        name
        for name, addresses in psutil.net_if_addrs().items()
        if name in stats
        and stats[name].isup
        and any(
            a.family.name in ("AF_INET", "AF_INET6") and (not connected or leads_somewhere(a.address))
            for a in addresses
        )
    ]
    default = str(getattr(conf.iface, "name", conf.iface))
    return sorted(names, key=lambda name: (name != default, name))


def frames(path):
    """The frames of a capture file: bytes, time, full size and kind of link."""
    with RawPcapReader(path) as reader:
        if hasattr(reader, "interfaces"):  # pcapng: every section counts its interfaces from zero, which Scapy misses
            next_section = reader._read_block_shb
            reader._read_block_shb = lambda: (reader.interfaces.clear(), next_section())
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
        self.counted, self.failed = {}, Counter()

    def run(self):
        sockets, asked = [], time.monotonic()
        try:
            for name in self.names:
                sockets.append(conf.L2listen(iface=name, filter=self.bpf or None))
            logger.info("Capturing on %s", ", ".join(self.names))
            while not self.stopping.is_set():
                for sock in sockets[0].select(sockets, 0.5):
                    link, raw, when = sock.recv_raw()
                    self.failed[sock] = self.failed[sock] + 1 if raw is None else 0
                    if self.failed[sock] > FAILED_READS:
                        raise OSError(f"{self.names[sockets.index(sock)]} cannot be read any more.")
                    if raw is None:
                        time.sleep(0.01)  # on macOS Scapy hides that reading failed, and it would fail again at once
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
        self.missing = []  # chosen interfaces that are not connected right now
        self.live_since = AgentStatus.load().live_since
        self.stopping = False
        self.samples = []  # system readings since the last full minute
        self.minute = int(time.time() // 60)
        self.counters = None
        self.packets = 0
        self.live = {}
        self.batch, self.trouble, self.tries = [], [], 0  # taken from the queue, not stored yet
        self.added = Counter()  # new rows per table and minute
        self.hostnames = {}  # hardware address -> the name it gave, until the device is met
        self.reload_blocklist()

    # Storing what was captured

    def learning(self, when):
        """The first hour of capturing, when everything is new."""
        return self.live_since is None or abs(when - self.live_since) < LEARNING

    def room(self, table, limit, when):
        """False once `limit` new rows were added this minute."""
        minute = int(when.timestamp() // 60)
        self.added[table, minute] += 1
        count = self.added[table, minute]
        # In the first hour of capturing everything is new. A file is never read again, so there it matters.
        if count == limit + 1 and not (self.live_since and self.learning(when)):
            raise_alert(flood(table), when)
        return count <= limit

    def store(self, records, trouble=None):
        """Files one batch of records: packets, totals, devices, sites and alerts."""
        if not records:
            return
        if trouble is None:
            trouble = self.look_for_trouble(records)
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
            self.report_trouble(trouble)
        for mac in devices:  # only now: a batch that failed is tried again
            self.hostnames.pop(mac, None)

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
        sent, received, heard = Counter(), Counter(), {}
        for r in records:
            minute = int(r.time // 60)
            # ponytail: a public IPv6 address of a local machine is not credited to it, because behind a
            # router the same hardware address also carries everybody else's. Private addresses are.
            if r.source_mac and is_lan(r.source):
                sent[r.source_mac, minute] += r.size
                first, last, ip = heard.get(r.source_mac, (r.time, r.time, r.source))
                if "." in r.source or "." not in ip:  # most devices use both kinds, and know each other by IPv4
                    ip = r.source
                heard[r.source_mac] = min(first, r.time), max(last, r.time), ip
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
        for mac, (first, last, ip) in heard.items():
            first, last = moment(first), moment(last)
            device = devices.get(mac)
            if device is None:
                if not self.room("new device", NEW_DEVICES, first):
                    continue
                device = devices[mac] = self.meet(mac, ip, first)
            if not device.ip or ("." in ip and last >= device.last_seen):
                device.ip = ip
            device.first_seen, device.last_seen = min(device.first_seen, first), max(device.last_seen, last)
        for mac in self.hostnames.keys() & devices.keys():
            devices[mac].hostname = self.hostnames[mac]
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
            devices.values(), ["ip", "hostname", "first_seen", "last_seen", "bytes_in", "bytes_out"], batch_size=100
        )
        return devices

    def meet(self, mac, ip, seen):
        learning = self.learning(seen)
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
        counts, asked = Counter(), {}
        for r in records:
            if r.site:
                key = r.source, r.source_mac if is_lan(r.source) else "", r.site[1]
                counts[key] += 1
                first, last, _ = asked.get(key, (r.time, r.time, ""))
                asked[key] = min(first, r.time), max(last, r.time), r.site[0]
        for (client, mac, name), count in counts.most_common(SITES_AT_ONCE):
            first, last, seen_in = asked[client, mac, name]
            first, last, device = moment(first), moment(last), devices.get(mac)
            row = Site.objects.filter(client=client, device=device, name=name)
            if row.update(count=F("count") + count, **stretch(first, last)):
                continue
            if not self.room("new site", NEW_SITES, last):
                continue
            Site.objects.create(
                client=client,
                name=name,
                seen_in=seen_in,
                count=count,
                device=device,
                first_seen=first,
                last_seen=last,
            )

    def look_for_trouble(self, records):
        """What in these records is worth an alert: each finding once, with when it was last and first seen and how
        often."""
        found = {}
        for r in records:
            for finding in (*self.detector.check(r), *self.blocked(r)):
                _, last, first, count = found.get(finding.key, (finding, r.time, r.time, 0))
                found[finding.key] = finding, max(last, r.time), min(first, r.time), count + 1
        return [(finding, moment(last), moment(first), count) for finding, last, first, count in found.values()]

    def report_trouble(self, trouble):
        kinds = Counter()
        for finding, when, since, count in trouble:
            kinds[finding.kind] += 1
            if kinds[finding.kind] <= FINDINGS_AT_ONCE:
                raise_alert(finding, when, count, since)
            elif kinds[finding.kind] == FINDINGS_AT_ONCE + 1:
                raise_alert(flood(Alert.Kind(finding.kind).label.lower()), when)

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
        wanted = self.capture.names if self.capture else interfaces(connected=True)[:1]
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
        if self.capturing():  # a row even without traffic, or it looks like nobody listened
            Traffic.objects.get_or_create(minute=minute, protocol="TCP")
        if self.samples:
            averages = {k: statistics.fmean(s[k] for s in self.samples) for k in self.samples[0]}
            SystemStat.objects.update_or_create(minute=minute, defaults=averages)
            self.samples = []
            self.check_rules(minute)
            self.check_spike(minute)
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
        now = int(time.time() // 60)
        minute = now - self.config.keep_days * 1440
        cutoff = moment(minute * 60)
        Packet.objects.filter(time__lt=cutoff).delete()
        Site.objects.filter(last_seen__lt=cutoff).delete()
        Alert.objects.filter(status=Alert.Status.RESOLVED, last_seen__lt=cutoff).delete()
        # A muted alert stays: it is what keeps the problem quiet. So does a device you named or know.
        alerts = Alert.objects.exclude(status=Alert.Status.MUTED)
        unnamed = Device.objects.filter(name="")
        unnamed.filter(known=False, last_seen__lt=cutoff).delete()
        for rows, order, limit in (
            (Packet.objects.all(), ["-time", "-pk"], self.config.max_packets),
            (Site.objects.all(), ["-last_seen"], MAX_SITES),
            (unnamed, ["-known", "-last_seen"], MAX_DEVICES),
            *((alerts.filter(kind=kind), ["-last_seen"], MAX_ALERTS) for kind in Alert.Kind.values),
        ):
            rows.filter(pk__in=rows.order_by(*order).values("pk")[limit:]).delete()
        for model in (DeviceTraffic, SystemStat):
            model.objects.filter(minute__lt=minute).delete()
        Traffic.objects.filter(minute__lt=min(minute, now - TOTALS_KEPT)).delete()  # says nothing about anybody
        # Made-up devices can add a row a minute each. They lose their history first, then everybody the oldest day.
        history = DeviceTraffic.objects.all()
        oldest = history.aggregate(minute=Min("minute"))["minute"] or 0
        strangers = history.filter(device__known=False, device__name="", minute__lt=now - 1440)
        for rows in (strangers, history.filter(minute__lt=oldest + 1440)):
            if history.count() > MAX_DEVICE_MINUTES:
                rows.delete()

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
        present = psutil.net_if_stats()  # macOS calls a port up that has no cable in it
        self.missing = [name for name in self.config.interfaces if name not in present or not present[name].isup]
        names = [name for name in self.config.interfaces if name in present]
        names = names or ([] if self.missing else interfaces(connected=True)[:1])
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

    def capturing(self):
        """The interfaces it is listening on right now."""
        alive = self.capture and self.capture.is_alive()
        return [name for name in self.capture.names if name not in self.missing] if alive else []

    def report(self, seconds):
        capture = self.capture
        problems = [f"{name} is not connected." for name in self.missing]
        if capture and capture.error:
            problems.append(capture.error)
        elif not capture and not problems:
            problems.append("This machine has no network connection.")
        self.live = self.sample() | {
            "packets": self.packets / seconds,
            "dropped": capture.dropped if capture else 0,
        }
        self.packets = 0
        AgentStatus.objects.update_or_create(
            pk=1,
            defaults={
                "heartbeat": time.time(),
                "capturing": self.capturing(),
                "available": interfaces(),
                "error": "" if self.config.paused else " ".join(problems),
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
            # Once per batch, not per try: the detector remembers what it has seen.
            self.trouble = self.look_for_trouble(self.batch)
            if self.batch and not self.live_since:
                self.live_since = moment(self.batch[0].time)
                AgentStatus.objects.update_or_create(pk=1, defaults={"live_since": self.live_since})
        self.tries -= 1
        added, alerts = self.added.copy(), {kind: times.copy() for kind, times in opened.items()}
        try:
            self.store(self.batch, self.trouble)
        except Exception:
            self.added = added  # nothing of it was stored, so it used up none of the limits
            opened.clear()
            opened.update(alerts)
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
            # Not an Event: sudo passes signals on, and a second one while the first is setting it would wait forever.
            signal.signal(name, lambda *_: setattr(self, "stopping", True))
        logger.info("Agent started")
        self.sample()
        reported = time.monotonic()
        while True:
            time.sleep(1)
            if self.stopping:
                break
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
        finish_sending()
        logger.info("Agent stopped")

    def read(self, path):
        """Imports a capture file. Returns how many packets it understood, and how many there were."""
        understood = total = 0
        batch = []
        for raw, when, size, link in frames(path):
            total += 1
            # A damaged file can hold any time at all, and one in the future would never be tidied away.
            if 0 < when < time.time() + 86_400 and (record := parse(raw, when, size, link)):
                batch.append(record)
            if len(batch) >= 5000:
                self.store(batch)
                understood, batch = understood + len(batch), []
        self.store(batch)
        return understood + len(batch), total
