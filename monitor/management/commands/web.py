from django.conf import settings
from django.core.management.base import BaseCommand
from waitress import serve

from netcreep.wsgi import application

from ._ready import check_database


class Command(BaseCommand):
    help = "Serves the web interface. Needs no administrator rights."

    def handle(self, *args, **options):
        check_database()
        proxy = {}
        if settings.TRUSTED_PROXY:  # otherwise Waitress removes these headers, since anybody can send them
            proxy = {
                "trusted_proxy": settings.TRUSTED_PROXY,
                "trusted_proxy_headers": {"x-forwarded-for", "x-forwarded-proto"},
            }
        self.stdout.write(f"NetCreep is on http://{settings.LISTEN}")
        serve(application, listen=settings.LISTEN, _quiet=True, **proxy)
