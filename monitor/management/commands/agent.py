from django.core.management.base import BaseCommand, CommandError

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
        limit = Config.load().max_packets
        if Packet.objects.count() > limit:
            self.stdout.write(
                f"That makes more than the {limit} packets to keep. The agent soon removes the oldest, which may be "
                "these. Totals, devices, sites and alerts stay. To study a file, raise the limit on the Settings page "
                "first, or import it into an empty folder with NETCREEP_DATA_DIR."
            )
