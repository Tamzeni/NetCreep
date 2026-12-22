import csv
import json
import time
from datetime import timedelta
from functools import wraps
from itertools import chain
from threading import BoundedSemaphore

from django.contrib import messages
from django.core.cache import cache
from django.core.exceptions import PermissionDenied
from django.core.paginator import Paginator
from django.db import IntegrityError, transaction
from django.db.models import Avg, Count, F, Max, Min, Q, Sum
from django.db.models.functions import Least
from django.http import Http404, JsonResponse, StreamingHttpResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST, require_safe

from netcreep import __version__

from .alerts import channels, notify
from .forms import AlertForm, BlockForm, ConfigForm, DeviceForm, PacketFilter, RuleForm
from .models import (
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
)
from .templatetags.netcreep import service

# Name: (minutes covered, minutes per point on a chart)
RANGES = {"1h": (60, 1), "24h": (1440, 15), "7d": (10080, 120), "30d": (43200, 480)}


def staff_only(view):
    """Everybody signed in may look. Only staff may change things."""

    @wraps(view)
    def guarded(request, *args, **kwargs):
        if not request.user.is_staff:
            raise PermissionDenied
        return view(request, *args, **kwargs)

    return require_POST(guarded)


def shell(request):
    """What every page's frame needs (a context processor)."""
    if not request.user.is_authenticated:
        return {}
    return {
        "agent": AgentStatus.load(),
        "config": Config.load(),
        "open_alerts": Alert.objects.filter(status=Alert.Status.OPEN).count(),
    }


def chosen_range(request):
    name = request.GET.get("range", "24h")
    return name if name in RANGES else "24h"


def device_names():
    """What to call an address. When several devices use it: the one seen last, but while the one you named or know is
    around, nobody else gets to put a name on its traffic."""
    found = Device.objects.exclude(ip=None)
    return {
        d.ip: str(d)
        for d in sorted(found, key=lambda d: (d.online and d.name != "", d.online and d.known, d.last_seen))
    }


def share(rows, field):
    """Adds each row's size next to the biggest, for the bars in the tables."""
    top = max((row[field] for row in rows), default=0) or 1
    for row in rows:
        row["share"] = round(100 * row[field] / top, 1)
    return rows


# Pages


@require_safe
def dashboard(request):
    start = int(time.time() // 60) - 60
    used = Sum("devicetraffic__bytes_in", default=0) + Sum("devicetraffic__bytes_out", default=0)
    busiest = Device.objects.filter(devicetraffic__minute__gte=start).annotate(used=used).order_by("-used")[:6]
    rows = share([{"device": d, "used": d.used} for d in busiest], "used")
    context = {
        "alerts": Alert.objects.filter(status=Alert.Status.OPEN)[:5],
        "busiest": rows,
        "devices_online": Device.objects.filter(last_seen__gte=timezone.now() - timedelta(minutes=10)).count(),
        "devices_total": Device.objects.count(),
    }
    return render(request, "dashboard.html", context)


@require_safe
def devices(request):
    page = Paginator(Device.objects.order_by("known", "-last_seen", "pk"), 100).get_page(request.GET.get("page"))
    return render(request, "devices.html", {"page": page})


def device(request, pk):
    item = get_object_or_404(Device, pk=pk)
    form = DeviceForm(request.POST or None, instance=item)
    if request.method == "POST":
        if not request.user.is_staff:
            raise PermissionDenied
        if form.is_valid():
            # Named fields only: the agent is adding to the counters of the same row.
            item.save(update_fields=form.cleaned_data)
            messages.success(request, "Saved.")
            return redirect("device", pk)
    mine = Q(source=item.ip) | Q(destination=item.ip)
    talks = (
        Packet.objects.filter(source=item.ip)
        .values("destination", "destination_port", "protocol")
        .annotate(bytes=Sum("size"), packets=Count("id"))
        .order_by("-bytes")[:10]
    )
    context = {
        "device": item,
        "device_key": str(pk),
        "form": form,
        "range": chosen_range(request),
        "ranges": RANGES,
        "sites": item.site_set.order_by("-last_seen")[:15],
        "talks": share(list(talks), "bytes"),
        "packets": Packet.objects.filter(mine).count(),
        "names": device_names(),
    }
    return render(request, "device.html", context)


@staff_only
def forget_device(request, pk):
    item = get_object_or_404(Device, pk=pk)
    item.delete()
    messages.success(request, f"{item} is forgotten. It counts as new if it comes back.")
    return redirect("devices")


@require_safe
def traffic(request):
    name = chosen_range(request)
    span = RANGES[name][0]
    now = int(time.time() // 60)

    def totals(start, end):
        rows = Traffic.objects.filter(minute__gt=start, minute__lte=end)
        return rows.aggregate(bytes=Sum("bytes", default=0), packets=Sum("packets", default=0))

    current, before = totals(now - span, now), totals(now - 2 * span, now - span)
    first = Traffic.objects.aggregate(minute=Min("minute"))["minute"]
    comparable = first is not None and first <= now - 2 * span + 1  # or it would be measured against a part
    change = {
        k: round(100 * (current[k] - before[k]) / before[k]) if comparable and before[k] else None for k in current
    }

    protocols = (
        Traffic.objects.filter(minute__gt=now - span, bytes__gt=0)
        .values("protocol")
        .annotate(bytes=Sum("bytes"), packets=Sum("packets"))
        .order_by("-bytes")
    )
    context = {
        "range": name,
        "ranges": RANGES,
        "current": current,
        "change": change,
        "protocols": share(list(protocols), "bytes"),
        "names": device_names(),
        # Going through a million packets takes seconds, so not more than once a minute.
        **cache.get_or_set(f"top-{name}", lambda: top_tables(span), 60),
    }
    return render(request, "traffic.html", context)


def top_tables(span):
    stored = Packet.objects.filter(time__gte=timezone.now() - timedelta(minutes=span))

    def top(rows, *fields):
        rows = rows.values(*fields).annotate(bytes=Sum("size"), packets=Count("id")).order_by("-bytes")[:10]
        return share(list(rows), "bytes")

    # The service sits on the lower of the two ports. The other one is made up for each connection.
    ports = stored.annotate(port=Least("source_port", "destination_port")).filter(port__isnull=False)
    return {
        "sources": top(stored, "source"),
        "destinations": top(stored, "destination"),
        "ports": top(ports, "port", "protocol"),
        "oldest": Packet.objects.aggregate(time=Min("time"))["time"],
        "stored": stored.count(),
    }


@require_safe
def sites(request):
    text = request.GET.get("q", "").strip().lower()[:253]
    found = Site.objects.filter(name__contains=text) if text else Site.objects.all()
    rows = (
        found.values("name")
        .annotate(total=Sum("count"), clients=Count("id"), last=Max("last_seen"))
        .order_by("-total", "name")
    )
    page = Paginator(rows, 50).get_page(request.GET.get("page"))
    who = {}
    for site in Site.objects.filter(name__in=[row["name"] for row in page]).select_related("device"):
        who.setdefault(site.name, []).append(site)
    for row in page:
        row["who"] = who.get(row["name"], [])[:4]
        row["more"] = row["clients"] - len(row["who"])
    return render(request, "sites.html", {"page": page, "q": text})


def filtered_packets(request):
    form = PacketFilter(request.GET)
    return form, form.apply(Packet.objects.order_by("-id"))


@require_safe
def packets(request):
    form, rows = filtered_packets(request)
    page = Paginator(rows, 100).get_page(request.GET.get("page"))
    return render(request, "packets.html", {"form": form, "page": page, "names": device_names()})


class Echo:
    def write(self, value):
        return value


exports = BoundedSemaphore(2)


class Export:
    """A file on its way out. It holds a server thread until the browser has taken all of it, and there are few threads,
    so no more than two at a time."""

    def __init__(self, lines):
        self.lines = lines

    def __iter__(self):
        return iter(self.lines)

    def close(self):
        exports.release()


def in_turns(rows, *fields):
    """Reads in short turns: SQLite cannot tidy up its log during a long one, however slow the browser."""
    last = None
    while turn := list((rows.filter(id__lt=last) if last else rows).values_list("id", *fields)[:2000]):
        yield from (row[1:] for row in turn)
        last = turn[-1][0]


@require_safe
def export_packets(request, kind):
    form, rows = filtered_packets(request)
    if not form.is_valid():
        raise Http404
    fields = ["time", "protocol", "source", "source_port", "destination", "destination_port", "size"]
    rows = ((row[0].isoformat(), *row[1:]) for row in in_turns(rows, *fields))
    if kind == "csv":
        lines, content_type = map(csv.writer(Echo()).writerow, chain([fields], rows)), "text/csv"
    elif kind == "json":
        lines, content_type = json_lines(fields, rows), "application/json"
    else:
        raise Http404
    if not exports.acquire(blocking=False):
        messages.error(request, "Two exports are still running. Try again when one of them has finished.")
        return redirect(f"{reverse('packets')}?{request.GET.urlencode()}")
    name = f"packets-{timezone.now():%Y%m%d-%H%M%S}.{kind}"
    return StreamingHttpResponse(
        Export(lines), content_type=content_type, headers={"Content-Disposition": f'attachment; filename="{name}"'}
    )


def json_lines(fields, rows):
    before = "[\n"
    for row in rows:
        yield before + json.dumps(dict(zip(fields, row, strict=True)))
        before = ",\n"
    yield "\n]\n" if before == ",\n" else "[]\n"


@require_safe
def alerts(request):
    status = request.GET.get("status", Alert.Status.OPEN)
    if status not in Alert.Status.values:
        status = Alert.Status.OPEN
    counts = dict(Alert.objects.order_by().values_list("status").annotate(Count("id")))
    tabs = [(value, label, counts.get(value, 0)) for value, label in Alert.Status.choices]
    page = Paginator(Alert.objects.filter(status=status), 25).get_page(request.GET.get("page"))
    return render(request, "alerts.html", {"page": page, "tabs": tabs, "status": status})


@staff_only
def alert_action(request, pk):
    alert = get_object_or_404(Alert, pk=pk)
    form = AlertForm(request.POST, instance=alert)
    before, status = alert.status, request.POST.get("status")
    back = redirect(f"{reverse('alerts')}?status={before}")
    if status not in Alert.Status.values or not form.is_valid():
        messages.error(request, "That could not be saved.")
        return back
    if status != before:
        alert.status = status
        alert.handled_by, alert.handled_at = request.user.get_username(), timezone.now()
    try:
        with transaction.atomic():
            alert.save(update_fields=["status", "notes", "handled_by", "handled_at"])
    except IntegrityError:  # one_active_alert
        messages.error(request, "The same thing has happened again since, so there already is an alert for it.")
        return back
    messages.success(request, f"{alert.get_status_display() if status != before else 'Note saved'}: {alert.title}")
    return back


@staff_only
def resolve_all(request):
    count = Alert.objects.filter(status=Alert.Status.OPEN).update(
        status=Alert.Status.RESOLVED, handled_by=request.user.get_username(), handled_at=timezone.now()
    )
    messages.success(request, f"Resolved {count} alert{'' if count == 1 else 's'}.")
    return redirect("alerts")


@require_safe
def system(request):
    context = {"range": chosen_range(request), "ranges": RANGES, "version": __version__}
    return render(request, "system.html", context)


def settings_page(request):
    config = Config.load()
    forms = {"config": ConfigForm(instance=config), "rule": RuleForm(), "block": BlockForm()}
    if request.method == "POST":
        if not request.user.is_staff:
            raise PermissionDenied
        which = request.POST.get("form")
        if which == "config":
            forms["config"] = form = ConfigForm(request.POST, instance=config)
        elif which == "rule":
            forms["rule"] = form = RuleForm(request.POST)
        elif which == "block":
            forms["block"] = form = BlockForm(request.POST)
        else:
            raise Http404
        if form.is_valid():
            if which == "block":
                rows = [BlockEntry(value=v) for v in form.cleaned_data["entries"]]
                BlockEntry.objects.bulk_create(rows, ignore_conflicts=True, batch_size=500)
            else:
                form.save()
            messages.success(request, "Saved. The agent follows within a few seconds.")
            return redirect("settings")
    entries = BlockEntry.objects.order_by("-id")
    context = {
        "forms": forms,
        "rules": Rule.objects.order_by("metric", "threshold"),
        "entries": entries[:50],
        "entry_count": entries.count(),
        "channels": channels(),
    }
    return render(request, "settings.html", context)


@staff_only
def pause(request):
    config = Config.load()
    config.paused = request.POST.get("paused") == "1"
    config.save(update_fields=["paused"])
    messages.success(request, "Capture paused." if config.paused else "Capture resumed.")
    return redirect("settings")


@staff_only
def delete_rule(request, pk):
    get_object_or_404(Rule, pk=pk).delete()
    messages.success(request, "Rule deleted.")
    return redirect("settings")


@staff_only
def delete_block(request, pk):
    entry = get_object_or_404(BlockEntry, pk=pk)
    entry.delete()
    messages.success(request, f"{entry.value} is off the blocklist.")
    return redirect("settings")


@staff_only
def test_notification(request):
    problems = notify("info", "Test notification", "If you can read this, alerts will reach you.")
    for problem in problems:
        messages.error(request, problem)
    if not channels():
        messages.error(request, "No webhook or email is set up. See .env.example.")
    elif not problems:
        messages.success(request, "Sent. Check that it arrived.")
    return redirect("settings")


# Data for the scripts in static/app.js


@require_safe
def live(request):
    status = AgentStatus.load()
    names = device_names()
    rows = Packet.objects.order_by("-id")[:12]
    return JsonResponse(
        {
            "running": status.running,
            "capturing": status.capturing,
            "error": status.error,
            "live": status.live if status.running else {},
            "open_alerts": Alert.objects.filter(status=Alert.Status.OPEN).count(),
            "packets": [
                {
                    "id": p.id,
                    "time": p.time.isoformat(),
                    "protocol": p.protocol,
                    "source": names.get(p.source, p.source),
                    "destination": names.get(p.destination, p.destination),
                    "service": service(p.destination_port) or service(p.source_port) or "",
                    "size": p.size,
                }
                for p in rows
            ],
        }
    )


def by_slot(rows, slots, field):
    found = dict(rows.values_list("slot", field))
    return [found.get(slot) for slot in slots]


@require_safe
def charts(request):
    """Evenly spaced points for the chosen range. Network figures are bytes per second. No value means that nothing
    was recorded then, which is not the same as no traffic."""
    span, step = RANGES[chosen_range(request)]
    end = int(time.time() // 60) - 1  # the last minute that is complete
    slots = range((end - span) // step + 1, end // step + 1)
    covered = {"minute__gte": slots[0] * step, "minute__lte": end}
    data = {"times": [slot * step * 60 for slot in slots], "step": step * 60}

    def slotted(model, **where):
        return model.objects.filter(**covered, **where).annotate(slot=F("minute") / step).values("slot")

    recorded = set(slotted(Traffic).values_list("slot", flat=True).distinct())  # it has a row for a quiet minute too

    def rate(rows, field):
        totals = by_slot(rows.annotate(total=Sum(field)), slots, "total")
        # The newest slot is still filling up: divide by the part of it that has passed.
        seconds = [60 * (min((slot + 1) * step - 1, end) - slot * step + 1) for slot in slots]
        parts = zip(slots, totals, seconds, strict=True)
        return [(total or 0) / s if total is not None or slot in recorded else None for slot, total, s in parts]

    if pk := request.GET.get("device"):
        # Totals by protocol stay longer than the history of devices.
        recorded = {slot for slot in recorded if slot * step >= end - Config.load().keep_days * 1440}
        rows = slotted(DeviceTraffic, device_id=int(pk) if pk.isdecimal() and len(pk) < 19 else 0)
        return JsonResponse(data | {"down": rate(rows, "bytes_in"), "up": rate(rows, "bytes_out")})

    for field in ("cpu", "memory", "disk", "download", "upload"):
        data[field] = by_slot(slotted(SystemStat).annotate(mean=Avg(field)), slots, "mean")
    data["tcp"] = rate(slotted(Traffic, protocol="TCP"), "bytes")
    data["udp"] = rate(slotted(Traffic, protocol="UDP"), "bytes")
    data["other"] = rate(slotted(Traffic, protocol__in=("ICMP", "ARP", "OTHER")), "bytes")
    return JsonResponse(data)
