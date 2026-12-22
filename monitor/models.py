import time

from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.db.models import Q
from django.utils import timezone


class Severity(models.TextChoices):
    INFO = "info", "Info"
    LOW = "low", "Low"
    MEDIUM = "medium", "Medium"
    HIGH = "high", "High"
    CRITICAL = "critical", "Critical"


class Packet(models.Model):
    """One packet's headers. Contents are never stored. The oldest go first when the store is full."""

    time = models.DateTimeField(db_index=True)
    protocol = models.CharField(max_length=5)
    source = models.GenericIPAddressField()
    source_port = models.PositiveIntegerField(null=True)
    destination = models.GenericIPAddressField()
    destination_port = models.PositiveIntegerField(null=True)
    size = models.PositiveIntegerField()


class Traffic(models.Model):
    """Totals per minute and protocol. They outlive the packets, so long ranges stay cheap."""

    minute = models.PositiveIntegerField()  # minutes since 1970, so a bucket is a division
    protocol = models.CharField(max_length=5)
    packets = models.PositiveBigIntegerField(default=0)
    bytes = models.PositiveBigIntegerField(default=0)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["minute", "protocol"], name="one_traffic_row")]


class Device(models.Model):
    """Something with a hardware address on the local network."""

    mac = models.CharField(max_length=17, unique=True)
    ip = models.GenericIPAddressField(null=True)
    hostname = models.CharField(max_length=253, blank=True)
    vendor = models.CharField(max_length=100, blank=True)
    name = models.CharField(max_length=60, blank=True, help_text="Your own name for it")
    known = models.BooleanField(default=False)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    bytes_in = models.PositiveBigIntegerField(default=0)
    bytes_out = models.PositiveBigIntegerField(default=0)

    def __str__(self):
        return self.name or self.hostname or self.ip or self.mac

    @property
    def online(self):
        return (timezone.now() - self.last_seen).total_seconds() < 600


class DeviceTraffic(models.Model):
    minute = models.PositiveIntegerField()
    device = models.ForeignKey(Device, models.CASCADE)
    bytes_in = models.PositiveBigIntegerField(default=0)
    bytes_out = models.PositiveBigIntegerField(default=0)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["device", "minute"], name="one_device_traffic_row")]


class Site(models.Model):
    """A site name a client asked for, read from DNS queries, TLS handshakes and plain HTTP."""

    client = models.GenericIPAddressField()
    device = models.ForeignKey(Device, models.CASCADE, null=True)
    name = models.CharField(max_length=253)
    seen_in = models.CharField(max_length=4)
    count = models.PositiveBigIntegerField(default=0)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [
            # An address moves from one device to the next, so the device is part of it.
            models.UniqueConstraint(fields=["client", "device", "name"], name="one_site_row"),
            models.UniqueConstraint(
                fields=["client", "name"], condition=Q(device=None), name="one_deviceless_site_row"
            ),
        ]


class SystemStat(models.Model):
    """The machine the agent runs on, averaged over a minute. Rates are bytes per second."""

    minute = models.PositiveIntegerField(unique=True)
    cpu = models.FloatField()
    memory = models.FloatField()
    disk = models.FloatField()
    download = models.FloatField()
    upload = models.FloatField()


class Rule(models.Model):
    class Metric(models.TextChoices):
        CPU = "cpu", "CPU (%)"
        MEMORY = "memory", "Memory (%)"
        DISK = "disk", "Disk (%)"
        DOWNLOAD = "download", "Download (Mbit/s)"
        UPLOAD = "upload", "Upload (Mbit/s)"

    metric = models.CharField(max_length=10, choices=Metric, default=Metric.CPU)
    threshold = models.FloatField(validators=[MinValueValidator(0)])
    minutes = models.PositiveSmallIntegerField(
        default=5,
        validators=[MinValueValidator(1), MaxValueValidator(60)],
    )
    severity = models.CharField(max_length=8, choices=Severity, default=Severity.MEDIUM)

    def __str__(self):
        name, unit = self.get_metric_display().rstrip(")").split(" (")
        return f"{name} at {self.threshold:g}{'' if unit == '%' else ' '}{unit} or more for {self.minutes} min"


class BlockEntry(models.Model):
    """An address, a network or a domain nobody here should talk to."""

    value = models.CharField(max_length=253, unique=True)
    added = models.DateTimeField(auto_now_add=True)


class Alert(models.Model):
    class Status(models.TextChoices):
        OPEN = "open", "Open"
        ACKNOWLEDGED = "seen", "Acknowledged"
        MUTED = "muted", "Muted"
        RESOLVED = "resolved", "Resolved"

    class Kind(models.TextChoices):
        DEVICE = "device", "New device"
        SCAN = "scan", "Port scan"
        SWEEP = "sweep", "Network sweep"
        ARP = "arp", "Address conflict"
        BLOCKED = "blocked", "Blocklist"
        SPIKE = "spike", "Traffic spike"
        RULE = "rule", "Threshold"
        FLOOD = "flood", "Flood"

    key = models.CharField(max_length=400, db_index=True)  # the same problem has the same key
    kind = models.CharField(max_length=8, choices=Kind)
    severity = models.CharField(max_length=8, choices=Severity)
    title = models.CharField(max_length=400)
    detail = models.TextField(blank=True)
    status = models.CharField(max_length=8, choices=Status, default=Status.OPEN, db_index=True)
    count = models.PositiveIntegerField(default=1)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    handled_by = models.CharField(max_length=150, blank=True)
    handled_at = models.DateTimeField(null=True)
    notes = models.TextField(blank=True, max_length=2000)

    class Meta:
        ordering = ["-last_seen"]
        constraints = [
            models.UniqueConstraint(fields=["key"], condition=~Q(status="resolved"), name="one_active_alert"),
        ]


class Singleton(models.Model):
    class Meta:
        abstract = True

    @classmethod
    def load(cls):
        return cls.objects.get_or_create(pk=1)[0]


class Config(Singleton):
    """What the web interface asks the agent to do."""

    paused = models.BooleanField(default=False)
    interfaces = models.JSONField(default=list, blank=True)  # empty means the one with the internet
    bpf = models.CharField("Capture filter", max_length=200, blank=True)
    record_sites = models.BooleanField(default=True)
    max_packets = models.PositiveIntegerField(
        default=100_000, validators=[MinValueValidator(1_000), MaxValueValidator(1_000_000)]
    )
    keep_days = models.PositiveSmallIntegerField(default=30, validators=[MinValueValidator(1), MaxValueValidator(365)])


class AgentStatus(Singleton):
    """What the agent reports back."""

    heartbeat = models.FloatField(default=0)
    live_since = models.DateTimeField(null=True)  # the first packet ever captured here, not imported
    capturing = models.JSONField(default=list)
    available = models.JSONField(default=list)
    error = models.TextField(blank=True)
    live = models.JSONField(default=dict)

    @property
    def running(self):
        return time.time() - self.heartbeat < 15
