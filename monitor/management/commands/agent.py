from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db.models import Min
from django.utils import timezone

from monitor.agent import Agent
from monitor.models import Config, Packet

from ._ready import check_database


class Command(BaseCommand):
    help = "Captures and analyses traffic in the background. Needs administrator rights to capture."

    def add_arguments(self, parser):
        parser.add_argument("--read", metavar="FILE", help="import a .pcap or .pcapng file and exit")

    def handle(self, *args, read=None, **options):
        check_database()
        if not read:
            Agent().run()
            return
        try:
            understood, total = Agent().read(read)
        except Exception as error:
            raise CommandError(f"Could not read {read}: {error}") from error
        if total and not understood:
            raise CommandError(
                f"None of the {total} packets in {read} could be read. NetCreep knows Ethernet, Linux cooked "
                "(tcpdump -i any), loopback and plain IP captures."
            )
        self.stdout.write(f"Imported {understood} of {total} packets from {read}")
        config, oldest = Config.load(), Packet.objects.aggregate(time=Min("time"))["time"]
        old = oldest and oldest < timezone.now() - timedelta(days=config.keep_days)
        if old or Packet.objects.count() > config.max_packets:
            self.stdout.write(
                f"Not all of it will stay. When the agent runs it keeps the newest {config.max_packets} packets, and "
                f"nothing older than {config.keep_days} days. To study a file, import it into an empty folder with "
                "NETCREEP_DATA_DIR, or raise both on the Settings page first."
            )
