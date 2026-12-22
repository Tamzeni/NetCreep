import contextlib
import json
import logging
import urllib.request
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import BoundedSemaphore

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import F, Value
from django.db.models.functions import Greatest, Least
from django.utils import timezone

from .detect import flood
from .models import Alert, Severity

logger = logging.getLogger(__name__)
sender = ThreadPoolExecutor(1)  # a slow mail server must not hold up the capture
waiting = BoundedSemaphore(200)  # nor collect notifications without end. Fits a minute of every kind at its limit

MAX_NEW = 20  # alerts of one kind opened within a minute; what comes on top is summed up in one
opened = defaultdict(lambda: deque(maxlen=MAX_NEW))  # per kind, so that noise of one kind cannot hide another


def stretch(first, last):
    """For an update: first and last seen, widened to hold these. An imported file may be older than both."""
    return {"first_seen": Least("first_seen", Value(first)), "last_seen": Greatest("last_seen", Value(last))}


def raise_alert(finding, when=None, count=1, since=None):
    """Opens an alert, or counts one more on the alert already open for the same thing."""
    when = when or timezone.now()
    since = since or when
    current = Alert.objects.filter(key=finding.key).exclude(status=Alert.Status.RESOLVED)
    if current.update(count=F("count") + count, detail=finding.detail, **stretch(since, when)):
        return None
    if finding.kind != Alert.Kind.FLOOD:
        recent = opened[finding.kind]
        if len(recent) == MAX_NEW and timedelta(0) <= when - recent[0] < timedelta(minutes=1):
            return raise_alert(flood(Alert.Kind(finding.kind).label.lower()), when)
        recent.append(when)
    alert = Alert.objects.create(**finding._asdict(), first_seen=since, last_seen=when, count=count)
    logger.info("Alert: %s", alert.title)
    fresh = timezone.now() - when < timedelta(hours=1)  # an imported file is no reason to wake anybody
    if fresh and Severity.values.index(alert.severity) >= Severity.values.index(settings.NOTIFY_MIN):
        transaction.on_commit(lambda: send(alert.severity, alert.title, alert.detail))
    return alert


def send(*message):
    """Notifies in the background."""
    if waiting.acquire(blocking=False):
        sender.submit(notify, *message).add_done_callback(lambda _: waiting.release())
    else:
        logger.error("Too many notifications are waiting. Dropped: %s", message[1])


def finish_sending(seconds=5):
    """Lets the last notifications go out, but a mail server that does not answer must not hold up stopping."""
    with contextlib.suppress(TimeoutError):
        sender.submit(int).result(seconds)
    sender.shutdown(wait=False, cancel_futures=True)


def channels():
    """Where notifications go, for the settings page."""
    return [name for name, on in (("webhook", settings.WEBHOOK_URL), ("email", settings.ALERT_EMAILS)) if on]


def notify(severity, title, detail):
    """Tells every configured channel. Returns the problems, one line each."""
    problems = []
    if settings.ALERT_EMAILS:
        try:
            send_mail(
                f"[NetCreep] {title}", f"{title}\n\n{detail}\n\nSeverity: {severity}", None, settings.ALERT_EMAILS
            )
        except Exception as error:
            problems.append(f"Email: {error}")
    if settings.WEBHOOK_URL:
        try:
            _webhook(f"NetCreep, {severity}: {title}\n{detail}")
        except Exception as error:
            problems.append(f"Webhook: {error}")
    for problem in problems:
        logger.error("Notification failed. %s", problem)
    return problems


def _webhook(text):
    if "discord" in settings.WEBHOOK_URL:
        body = {"content": text[:2000], "allowed_mentions": {"parse": []}}
    else:
        body = {"text": text}
    request = urllib.request.Request(  # noqa: S310 - the address comes from .env, never from a page
        settings.WEBHOOK_URL,
        json.dumps(body).encode(),
        {"Content-Type": "application/json", "User-Agent": "NetCreep"},
    )
    urllib.request.urlopen(request, timeout=10).close()  # noqa: S310
