"""Opens every page in a real browser on made-up data, photographs it, and fails on script errors, blocked
content or a page wider than the screen. Usage: scripts/shots.py [folder], with NetCreep's packages and
requirements-dev.txt installed."""

import os
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "shots")
URL = "http://127.0.0.1:8124"
PASSWORD = "only-for-this-run"  # noqa: S105 - of an account in a throwaway database
PAGES = {
    "dashboard": "/", "devices": "/devices/", "device": "/devices/2/", "traffic": "/traffic/", "sites": "/sites/",
    "packets": "/packets/", "alerts": "/alerts/", "system": "/system/", "settings": "/settings/",
    "password": "/password/", "missing": "/nothing/", "users": "/admin/auth/user/",
}  # fmt: skip


def manage(*args):
    subprocess.run([sys.executable, "manage.py", *args], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)  # noqa: S603


def main():
    problems = []
    with tempfile.TemporaryDirectory() as folder:
        os.environ |= {
            "NETCREEP_DATA_DIR": folder,
            "DJANGO_SUPERUSER_USERNAME": "owner",
            "DJANGO_SUPERUSER_PASSWORD": PASSWORD,
        }
        manage("migrate")
        manage("demo")
        manage("createsuperuser", "--noinput", "--email=")
        command = [sys.executable, "-m", "waitress", "--listen=127.0.0.1:8124", "netcreep.wsgi:application"]
        server = subprocess.Popen(command, cwd=ROOT)  # noqa: S603
        try:
            for _ in range(50):
                try:
                    urllib.request.urlopen(URL + "/login/").close()  # noqa: S310
                    break
                except OSError:
                    time.sleep(0.2)
            with sync_playwright() as p:
                browser = p.chromium.launch(channel="chrome")
                for theme in ("light", "dark"):
                    for size, width, height in (("desktop", 1280, 800), ("phone", 390, 844)):
                        problems += tour(browser, theme, size, {"width": width, "height": height})
                browser.close()
        finally:
            server.terminate()
            server.wait()
    print("\n".join(problems) or f"Every page is fine. Pictures are in {OUT}")
    return bool(problems)


def tour(browser, theme, size, viewport):
    problems = []
    folder = OUT / f"{size}-{theme}"
    folder.mkdir(parents=True, exist_ok=True)
    page = browser.new_context(viewport=viewport, color_scheme=theme, device_scale_factor=2).new_page()
    here = "login"

    def note(text):
        if here != "missing":  # that one is supposed to be a 404
            problems.append(f"{size} {theme} {here}: {text}")

    page.on("console", lambda m: note(m.text) if m.type in ("error", "warning") else None)
    page.on("pageerror", lambda e: note(str(e)))

    def shoot(name, full=True):
        wide = page.evaluate("document.documentElement.scrollWidth - innerWidth")
        if wide > 0 and name != "users":  # the accounts pages are Django's own
            note(f"{wide} pixels too wide")
        page.screenshot(path=folder / f"{name}.png", full_page=full)

    page.goto(URL + "/login/")
    shoot("login")
    page.fill("[name=username]", "owner")
    page.fill("[name=password]", PASSWORD)
    page.click("main button")
    page.wait_for_url(URL + "/")
    for here, path in PAGES.items():
        page.goto(URL + path)
        page.wait_for_load_state("networkidle")
        for chart in page.query_selector_all(".chart"):
            if not chart.query_selector("path.stroke"):
                note("a chart did not draw")
        shoot(here)

    here = "chart tooltip"
    page.goto(URL + "/traffic/")
    page.wait_for_selector("path.stroke")
    page.hover(".plot")
    if not page.is_visible(".tip"):
        note("hovering shows nothing")
    page.focus(".plot")
    page.keyboard.press("Home")
    first = page.inner_text(".tip")
    page.keyboard.press("ArrowRight")
    if page.inner_text(".tip") == first:
        note("the arrow keys do not move")
    shoot("tooltip", full=False)

    here = "theme switch"
    paint = "getComputedStyle(document.body).backgroundColor"
    before = page.evaluate(paint)
    page.click("[data-theme-toggle]")
    after = page.evaluate(paint)
    page.reload()
    if before == after or page.evaluate(paint) != after:
        note("the choice does not change the page or is not kept")
    page.context.close()
    return problems


if __name__ == "__main__":
    sys.exit(main())
