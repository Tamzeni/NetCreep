from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import connection

from monitor.agent import Agent
from monitor.models import Device


class Command(BaseCommand):
    help = "Captures and analyses traffic in the background. Needs administrator rights to capture."

    def add_arguments(self, parser):
        parser.add_argument("--read", metavar="FILE", help="import a .pcap or .pcapng file and exit")

    def handle(self, *args, read=None, **options):
        # Checked first: a database that root creates here would lock the web interface out.
        database = settings.DATABASES["default"]["NAME"]
        if not Path(database).exists() or Device._meta.db_table not in connection.introspection.table_names():
            raise CommandError("There is no database yet. Run `manage.py migrate` first, without sudo.")
        if not read:
            Agent().run()
            return
        try:
            count = Agent().read(read)
        except Exception as error:
            raise CommandError(f"Could not read {read}: {error}") from error
        self.stdout.write(f"Imported {count} packets from {read}")
