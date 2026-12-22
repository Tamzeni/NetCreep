import re

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from waitress import create_server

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
        try:
            if not re.search(r":\d+$", settings.LISTEN):
                raise ValueError("it needs a port, as in 127.0.0.1:8000")
            server = create_server(application, listen=settings.LISTEN, **proxy)
        except (OSError, ValueError) as error:
            raise CommandError(
                f"Cannot listen on {settings.LISTEN}: {error}. NETCREEP_LISTEN in .env sets it."
            ) from error
        self.stdout.write(f"NetCreep is on http://{settings.LISTEN}")
        server.run()
