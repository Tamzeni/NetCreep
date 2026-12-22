from django import template
from django.utils.html import format_html

register = template.Library()

SERVICES = {
    20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
    80: "HTTP", 110: "POP3", 123: "NTP", 137: "NetBIOS", 138: "NetBIOS", 139: "SMB", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTP", 514: "Syslog", 546: "DHCP",
    547: "DHCP", 554: "RTSP", 587: "SMTP", 631: "Printing", 853: "DNS", 993: "IMAP", 995: "POP3",
    1194: "OpenVPN", 1433: "SQL Server", 1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "Remote Desktop",
    3478: "STUN", 5060: "SIP", 5222: "XMPP", 5223: "Apple push", 5228: "Google push", 5353: "mDNS",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 8883: "MQTT",
    9100: "Printing", 32400: "Plex", 51820: "WireGuard",
}  # fmt: skip


@register.filter
def service(port):
    return SERVICES.get(port, "")


@register.filter
def amount(size):
    """1234567 -> 1.2 MB, counted in thousands like the charts."""
    size = float(size or 0)
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if size < 1000 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" or size >= 100 else f"{size:.1f} {unit}"
        size /= 1000


@register.filter
def short(number):
    """12345 -> 12.3K"""
    for unit in ("", "K", "M", "B"):
        if number < 1000 or unit == "B":
            return f"{number:.0f}{unit}" if not unit or number >= 100 else f"{number:.1f}{unit}"
        number /= 1000


@register.filter
def when(moment):
    """A time the browser rewrites in its own time zone (static/app.js)."""
    if not moment:
        return "never"
    return format_html('<time datetime="{}">{}</time>', moment.isoformat(), moment.strftime("%Y-%m-%d %H:%M UTC"))


@register.simple_tag
def endpoint(address, port, names):
    """An address the way people read it: the device's name when it has one, and the port."""
    name = names.get(address)
    text = f"[{address}]" if port is not None and ":" in address else address
    if port is not None:
        text += f":{port}"
    if name and name != address:
        return format_html('<span title="{}">{}</span>', text, name if port is None else f"{name}:{port}")
    return text
