import json
import logging
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.core.mail import send_mail
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from .models import Alert, Severity

logger = logging.getLogger(__name__)
sender = ThreadPoolExecutor(1)  # a slow mail server must not hold up the capture


def raise_alert(finding, when=None, count=1):
    """Opens an alert, or counts one more on the alert already open for the same thing."""
    when = when or timezone.now()
    current = Alert.objects.filter(key=finding.key).exclude(status=Alert.Status.RESOLVED)
    if current.update(count=F("count") + count, last_seen=when, detail=finding.detail):
        return None
    alert = Alert.objects.create(**finding._asdict(), first_seen=when, last_seen=when, count=count)
    logger.info("Alert: %s", alert.title)
    if Severity.values.index(alert.severity) >= Severity.values.index(settings.NOTIFY_MIN):
        transaction.on_commit(lambda: sender.submit(notify, alert.severity, alert.title, alert.detail))
    return alert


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
